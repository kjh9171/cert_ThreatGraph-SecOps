/**
 * [통합 보안 관제 파이프라인] 6단계 End-to-End 검증 테스트.
 *
 * 실행: `npm test` (node --import tsx --test tests/*.test.ts)
 *
 * 검증 항목:
 * 1. 킬체인 상관 승격 — 동일 srcIp+대상 자산, 서로 다른 전술 2단계(SQLi TA0001 +
 *    명령주입 TA0002) 웹훅 인제스트 → GET /api/v1/incidents 자동 승격.
 *    단일 전술 반복 흐름은 승격 억제(인시던트 없음).
 * 2. 보안 온톨로지 — GET /api/v1/ontology/trace(카탈로그+관측+STIX 2.1),
 *    GET /api/v1/ontology/chain/:eventId(5단계 체인 + CAPEC/CVE/STIX 부분집합),
 *    미존재/교차 테넌트 이벤트 404(열거 방지).
 * 3. DevSecOps 위협 모델링 게이트 — PASS(CWE-89: Sigma+SAST 모두 파생) /
 *    FAIL(CWE-306: Sigma 공백) / 경계 검증 400.
 * 4. SOAR 이중 승인(4-eyes) — PENDING_L1 → approve-l1 → PENDING_L2 →
 *    approve-l2(동일인 403, 타인 EXECUTED) / 반려 / 상태 전이 409 / 역할 게이트 403.
 * 5. 파이프라인 상태 — incidents/soarApprovals 집계 필드.
 * 6. 테넌트 격리 — 인시던트·승인 요청 목록은 세션 테넌트만 반환.
 *
 * 모든 요청은 로컬 임시 포트(127.0.0.1)의 프로세스 내 Express 앱으로만 보낸다.
 * 운영 서버(soc.certlab.work, localhost:13100)에 대한 테스트가 아니다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import { resetPersistStore } from '../server/db/persistStore.ts';
import {
  stopIngestionConsumer,
  resetIngestionQueueForTests,
} from '../server/ingestion/queueAdapter.ts';
import { resetIngestRouterForTests } from '../server/ingestion/ingestRouter.ts';
import { resetIngestionStatsForTests } from '../server/ingestion/pipeline.ts';
import { resetKillChainCorrelationForTests } from '../server/detection/killChainCorrelator.ts';
import type {
  KillChainIncidentRecord,
  OntologyChainResponse,
  OntologyTraceResponse,
  PipelineStatusResponse,
  SoarRequestRecord,
  ThreatModelingGateResponse,
} from '../src/types/security.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

// --- 환경 고정 (local-dev 모드 + 결정론적 탐지 + 외부 전송 차단) ---
delete process.env.DATABASE_URL; // local-dev HMAC 세션 모드 강제
delete process.env.GEMINI_API_KEY;
delete process.env.REDIS_URL; // 인메모리 큐 강제
delete process.env.SOAR_WEBHOOK_URL; // SOAR 웹훅 외부 전송 차단
delete process.env.TELEGRAM_BOT_TOKEN; // Telegram 실발송 차단
delete process.env.TELEGRAM_CHAT_ID;
process.env.LLM_ANOMALY_ENABLED = 'false'; // LLM 리뷰 게이트 비활성 — 결정론적 탐지만 검증
process.env.API_RATE_LIMIT_MAX = '100000'; // 비동기 폴링이 rate limiter에 저촉되지 않도록 상향
process.env.INGEST_BATCH_MAX = '50';
delete process.env.INGEST_RATE_LIMIT_PER_MIN; // 기본값(600/min) 사용
useTempDataDir(); // DEV_DATA_DIR 임시 격리 + persistStore 리셋

const API_KEY = 'integrated-pipeline-key';
/** 웹훅 키 → 테넌트 매핑. admin@piptest.local 세션 테넌트와 동일하게 맞춘다. */
const TENANT = 'piptest';
const WEBHOOK = '/api/v1/ingest/webhook';

process.env.INGEST_API_KEYS = JSON.stringify({
  [createHash('sha256').update(API_KEY, 'utf8').digest('hex')]: TENANT,
});

// 2전술 체인용 공격자(동일 srcIp·동일 dstIp → 동일 대상 자산 키 `ip:<dstIp>`)
const ATTACKER_IP = '203.0.113.210';
const TARGET_IP = '10.20.0.55';
// 단일 전술(승격 억제 검증)용 별도 공격자
const NOISY_IP = '203.0.113.211';

const CHAIN_LOGS = [
  // TA0001(초기 접근) — TG-SQLI-001/T1190/CWE-89
  {
    raw: JSON.stringify({
      timestamp: '2026-12-31T08:00:10Z',
      src_ip: ATTACKER_IP,
      dst_ip: TARGET_IP,
      user: 'webapp',
      message: "blocked request: id=1' UNION SELECT password FROM users--",
    }),
  },
  // TA0002(실행) — TG-CMDINJECT-001/T1059/CWE-78 (`; whoami` 명령 주입)
  {
    raw: JSON.stringify({
      timestamp: '2026-12-31T08:02:40Z',
      src_ip: ATTACKER_IP,
      dst_ip: TARGET_IP,
      user: 'webapp',
      message: 'cmd=diagnostics ping 127.0.0.1; whoami',
    }),
  },
  // 단일 전술 노이즈 — TA0001만 반복(별도 공격자) → 인시던트 승격되어선 안 됨
  {
    raw: JSON.stringify({
      timestamp: '2026-12-31T08:03:10Z',
      src_ip: NOISY_IP,
      dst_ip: TARGET_IP,
      message: 'blocked request: id=2 UNION SELECT username FROM accounts--',
    }),
  },
];

interface PersistedEventRow {
  id: string;
  payload: Record<string, unknown>;
}

async function waitFor<T>(
  fn: () => Promise<T>,
  predicate: (value: T) => boolean,
  timeoutMs = 20_000,
  diagnostics?: () => Promise<string>
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: T | undefined;
  while (Date.now() < deadline) {
    last = await fn();
    if (predicate(last)) return last;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  const diag = diagnostics ? `\n진단 스냅샷: ${await diagnostics()}` : '';
  throw new Error(`waitFor timeout — last=${JSON.stringify(last)}${diag}`);
}

async function getJson<T>(origin: string, path: string, cookie: string): Promise<T> {
  const res = await fetch(`${origin}${path}`, { headers: authHeaders(cookie) });
  if (res.status === 429) throw new Error('rate limited');
  assert.equal(res.status, 200, `GET ${path} → 200`);
  return (await res.json()) as T;
}

let server: Server | null = null;

test('통합 파이프라인: 킬체인 승격 · 온톨로지 · 모델링 게이트 · 4-eyes 이중 승인', async () => {
  const app: Express = createApiApp();
  server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server?.once('listening', resolve));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const origin = `http://127.0.0.1:${(address as AddressInfo).port}`;

  try {
    const adminCookie = await signInDev(origin, `admin@${TENANT}.local`);
    const analystCookie = await signInDev(origin, `analyst@${TENANT}.local`);
    const responderCookie = await signInDev(origin, `responder@${TENANT}.local`);
    const viewerCookie = await signInDev(origin, `viewer@${TENANT}.local`);
    const otherCookie = await signInDev(origin, `admin@othertenant.local`);

    // =========================================================================
    // 0) 인증 게이트 — 보호 API는 세션 없으면 401
    // =========================================================================
    {
      const anon = await fetch(`${origin}/api/v1/incidents`);
      assert.equal(anon.status, 401, '인시던트 목록은 세션 인증 필요');
      const anonReq = await fetch(`${origin}/api/v1/soar/requests`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action: 'block_ip', target: '1.2.3.4' }),
      });
      assert.equal(anonReq.status, 401, 'SOAR 요청 생성도 세션 인증 필요');
    }

    // =========================================================================
    // 1) 웹훅 인제스트 — 2전술 체인 + 단일 전술 노이즈 3건 수락
    // =========================================================================
    const postResp = await fetch(`${origin}${WEBHOOK}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ logs: CHAIN_LOGS }),
    });
    assert.equal(postResp.status, 202, '배치는 202 Accepted');
    const postBody = (await postResp.json()) as { accepted?: number };
    assert.equal(postBody.accepted, CHAIN_LOGS.length);

    // =========================================================================
    // 2) 킬체인 상관 승격 — 동일 srcIp+자산, 전술 2단계 → 인시던트 자동 승격.
    //    상관분석기는 인제스트 후 비차단 후처리로 돌므로 폴링으로 기다린다.
    // =========================================================================
    const incidents = await waitFor(
      async () =>
        getJson<{ incidents: KillChainIncidentRecord[] }>(origin, '/api/v1/incidents', adminCookie),
      (body) => body.incidents.some((inc) => inc.sourceIp === ATTACKER_IP),
      20_000,
      async () => {
        const { getPersistStore } = await import('../server/db/persistStore.ts');
        const direct = await getPersistStore().loadAudit(TENANT, {
          limit: 100,
          actionPrefix: 'kill_chain_incident',
        });
        return JSON.stringify({ auditRows: direct.length });
      }
    );

    const chainIncident = incidents.incidents.find((inc) => inc.sourceIp === ATTACKER_IP);
    assert.ok(chainIncident, 'ATTACKER_IP 인시던트가 승격되어야 함');
    assert.equal(chainIncident.sourceIp, ATTACKER_IP);
    assert.ok(chainIncident.stages.length >= 2, '스테이지 2건 이상');
    const tacticSet = new Set(chainIncident.tacticIds);
    assert.ok(tacticSet.has('TA0001'), 'TA0001(초기 접근) 포함');
    assert.ok(tacticSet.has('TA0002'), 'TA0002(실행) 포함');
    assert.ok(tacticSet.size >= 2, '고유 전술 2단계 이상');
    assert.ok(
      chainIncident.riskScore > 0 && chainIncident.riskScore <= 100,
      `riskScore는 0~100: ${chainIncident.riskScore}`
    );
    assert.equal(chainIncident.compositeScore, chainIncident.riskScore);
    assert.ok(['Active', 'Investigating', 'Contained'].includes(chainIncident.status));
    assert.ok(chainIncident.eventIds.length >= 2);
    assert.ok(chainIncident.version >= 1);
    assert.match(chainIncident.titleKo, /연쇄|체인/);

    // 단일 전술 반복(노이즈)은 승격 억제 — NOISY_IP 인시던트가 없어야 한다.
    // 상관분석은 배치 후 즉시 도므로 인시던트 폴링 완료 후 재확인한다.
    {
      const after = await getJson<{ incidents: KillChainIncidentRecord[] }>(
        origin,
        '/api/v1/incidents',
        adminCookie
      );
      assert.ok(
        !after.incidents.some((inc) => inc.sourceIp === NOISY_IP),
        '단일 전술 노이즈는 인시던트로 승격되어선 안 됨'
      );
    }

    // =========================================================================
    // 3) 영속 이벤트 — 온톨로지 체인 테스트용 SQLi 이벤트 ID 확보
    // =========================================================================
    const eventRows = await waitFor(
      async () =>
        getJson<{ events: PersistedEventRow[] }>(origin, '/api/persist/events', adminCookie),
      (body) => body.events.length >= CHAIN_LOGS.length
    );
    const sqliEvent = eventRows.events.find((row) =>
      String(row.payload.rawLog ?? '').includes('UNION SELECT')
    );
    assert.ok(sqliEvent, 'SQLi 이벤트가 영속화되어야 함');
    assert.equal(sqliEvent.payload.attackId, 'T1190');
    assert.equal(sqliEvent.payload.cweId, 'CWE-89');

    // =========================================================================
    // 4) 보안 온톨로지 추적 — GET /api/v1/ontology/trace
    // =========================================================================
    {
      const trace = await getJson<OntologyTraceResponse>(origin, '/api/v1/ontology/trace', adminCookie);
      assert.equal(trace.specVersion, '2.1');
      assert.ok(trace.catalog.tactics > 0 && trace.catalog.techniques > 0);
      assert.ok(trace.catalog.capec > 0 && trace.catalog.cwe > 0);
      assert.ok(trace.catalog.cve > 0 && trace.catalog.sigma > 0);
      const observedTa0001 = trace.observed.tactics.find((item) => item.id === 'TA0001');
      assert.ok(observedTa0001 && observedTa0001.eventCount >= 1, 'TA0001 관측 >= 1건');
      const observedT1190 = trace.observed.techniques.find((item) => item.id === 'T1190');
      assert.ok(observedT1190 && observedT1190.eventCount >= 1, 'T1190 관측 >= 1건');
      assert.equal(trace.stix.specVersion, '2.1');
      assert.ok(trace.stix.totalObjects > 0, 'STIX 번들 개체 존재');
      assert.equal(trace.stix.validationErrors.length, 0, 'STIX 번들 검증 오류 없음');
      // 교차 테넌트 — 카탈로그는 공유되지만 관측 집계는 0(테넌트 스코프).
      const otherTrace = await getJson<OntologyTraceResponse>(
        origin,
        '/api/v1/ontology/trace',
        otherCookie
      );
      const otherTa0001 = otherTrace.observed.tactics.find((item) => item.id === 'TA0001');
      assert.ok(otherTa0001 && otherTa0001.eventCount === 0, '교차 테넌트 관측 0건');
    }

    // =========================================================================
    // 5) 5단계 공격 체인 — GET /api/v1/ontology/chain/:eventId
    // =========================================================================
    {
      const chain = await getJson<OntologyChainResponse>(
        origin,
        `/api/v1/ontology/chain/${encodeURIComponent(sqliEvent.id)}`,
        adminCookie
      );
      assert.equal(chain.eventId, sqliEvent.id);
      assert.equal(chain.chain.length, 5, '체인은 5단계');
      assert.deepEqual(
        chain.chain.map((step) => step.kind),
        ['source_ip', 'target_asset', 'user', 'attack_technique', 'weakness']
      );
      assert.equal(chain.chain[0].value, ATTACKER_IP);
      assert.ok(chain.chain[2].value.length > 0, 'userName 노드는 비어 있지 않음(미추출 시 "미추출")');
      assert.equal(chain.chain[4].value, 'CWE-89');
      // CAPEC 매핑 — SQLi는 CAPEC-66
      assert.ok(chain.capec.some((item) => item.id === 'CAPEC-66'), 'CAPEC-66 매핑');
      // CVE 역방향 매핑 — CWE-89 관련 CVE 존재
      assert.ok(chain.cve.some((item) => item.id === 'CVE-2023-34362'), 'CVE-2023-34362 매핑');
      // STIX 2.1 부분 집합 — 개체가 1건 이상이고 spec_version을 보존
      assert.equal(chain.stix.specVersion, '2.1');
      assert.ok(chain.stix.objects.length > 0);
      assert.ok(chain.stix.objects.every((obj) => obj.spec_version === '2.1'));

      // 미존재 이벤트 → 404
      const missing = await fetch(
        `${origin}/api/v1/ontology/chain/NEVT-00000000-0000-0000-0000-000000000000`,
        { headers: authHeaders(adminCookie) }
      );
      assert.equal(missing.status, 404, '미존재 이벤트는 404');
      // 교차 테넌트 IDOR 차단 — 남의 테넌트 이벤트도 404(열거 방지)
      const crossTenant = await fetch(
        `${origin}/api/v1/ontology/chain/${encodeURIComponent(sqliEvent.id)}`,
        { headers: authHeaders(otherCookie) }
      );
      assert.equal(crossTenant.status, 404, '교차 테넌트 이벤트는 404');
    }

    // =========================================================================
    // 6) DevSecOps 위협 모델링 게이트 — POST /api/v1/threat-modeling/gate
    // =========================================================================
    {
      // 인증 게이트
      const anon = await fetch(`${origin}/api/v1/threat-modeling/gate`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ techStack: ['Node.js'], cweIds: ['CWE-89'] }),
      });
      assert.equal(anon.status, 401, '게이트는 세션 인증 필요');

      // PASS — CWE-89은 Sigma 규칙과 CWE weakness 모두 존재
      const pass = await fetch(`${origin}/api/v1/threat-modeling/gate`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...authHeaders(analystCookie) },
        body: JSON.stringify({ techStack: ['Node.js', 'PostgreSQL'], cweIds: ['CWE-89'] }),
      });
      assert.equal(pass.status, 200);
      const passBody = (await pass.json()) as ThreatModelingGateResponse;
      assert.equal(passBody.result, 'PASS');
      assert.deepEqual(passBody.cweIds, ['CWE-89']);
      assert.equal(passBody.gaps.length, 0, 'PASS면 공백 없음');
      assert.ok(
        passBody.rules.some((rule) => rule.kind === 'sigma' && rule.sourceId === 'SIG-WAF-001'),
        'Sigma 규칙 파생(CWE-89 → SIG-WAF-001)'
      );
      assert.ok(
        passBody.rules.some((rule) => rule.kind === 'sast' && rule.sourceId === 'CWE-89'),
        'SAST 게이트 규칙 파생(SAST-CWE-89)'
      );
      assert.ok(passBody.summaryKo.includes('PASS'));

      // FAIL — CWE-306은 weakness만 존재(Sigma 공백)
      const fail = await fetch(`${origin}/api/v1/threat-modeling/gate`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...authHeaders(adminCookie) },
        body: JSON.stringify({ techStack: ['Node.js'], cweIds: ['CWE-306'] }),
      });
      assert.equal(fail.status, 200);
      const failBody = (await fail.json()) as ThreatModelingGateResponse;
      assert.equal(failBody.result, 'FAIL');
      assert.ok(failBody.gaps.length >= 1, 'FAIL이면 공백 1건 이상');
      assert.ok(failBody.gaps.every((gap) => gap.cweId === 'CWE-306'));
      assert.ok(
        !failBody.rules.some((rule) => rule.kind === 'sigma'),
        'Sigma 공백 CWE는 sigma 규칙이 파생되지 않음'
      );
      assert.ok(
        failBody.rules.some((rule) => rule.kind === 'sast' && rule.sourceId === 'CWE-306'),
        'SAST는 weakness 존재로 파생'
      );

      // 경계 검증 — 형식 오류는 400(추측 기본값 금지)
      const badCwe = await fetch(`${origin}/api/v1/threat-modeling/gate`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...authHeaders(adminCookie) },
        body: JSON.stringify({ techStack: ['Node.js'], cweIds: ['not-a-cwe'] }),
      });
      assert.equal(badCwe.status, 400, '잘못된 CWE 형식은 400');
      const emptyStack = await fetch(`${origin}/api/v1/threat-modeling/gate`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...authHeaders(adminCookie) },
        body: JSON.stringify({ techStack: [], cweIds: ['CWE-89'] }),
      });
      assert.equal(emptyStack.status, 400, '빈 techStack은 400');
      // viewer는 게이트 호출 불가(analyst/admin 전용)
      const viewerGate = await fetch(`${origin}/api/v1/threat-modeling/gate`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...authHeaders(viewerCookie) },
        body: JSON.stringify({ techStack: ['Node.js'], cweIds: ['CWE-89'] }),
      });
      assert.equal(viewerGate.status, 403, 'viewer는 게이트 호출 불가');
    }

    // =========================================================================
    // 7) SOAR 이중 승인(4-eyes) 워크플로
    // =========================================================================
    let requestIdA = '';
    let requestIdB = '';
    {
      // 7-1) 요청 생성 — 모든 인증 역할 가능(제안은 넓게, 실행은 승인 게이트로 통제)
      const create = await fetch(`${origin}/api/v1/soar/requests`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...authHeaders(analystCookie) },
        body: JSON.stringify({
          action: 'block_ip',
          target: ATTACKER_IP,
          detectionId: 'TG-SQLI-001',
          note: '통합 파이프라인 테스트 요청 A',
        }),
      });
      assert.equal(create.status, 201, '요청 생성 201');
      const createBody = (await create.json()) as { ok: boolean; request: SoarRequestRecord };
      assert.equal(createBody.ok, true);
      assert.equal(createBody.request.status, 'PENDING_L1');
      assert.equal(createBody.request.version, 1);
      assert.equal(createBody.request.action, 'block_ip');
      requestIdA = createBody.request.requestId;
      assert.match(requestIdA, /^soarreq-/);

      // 7-2) 잘못된 입력은 400
      const badAction = await fetch(`${origin}/api/v1/soar/requests`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...authHeaders(analystCookie) },
        body: JSON.stringify({ action: 'rm_rf', target: 'x' }),
      });
      assert.equal(badAction.status, 400, '허용목록 외 action은 400');
      const badTarget = await fetch(`${origin}/api/v1/soar/requests`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...authHeaders(analystCookie) },
        body: JSON.stringify({ action: 'block_ip', target: 'not an ip; rm -rf /' }),
      });
      assert.equal(badTarget.status, 400, 'block_ip 타깃 IP/CIDR 검증 400');

      // 7-3) 대기열 조회에 포함
      const queue = await getJson<{ requests: SoarRequestRecord[] }>(
        origin,
        '/api/v1/soar/requests',
        adminCookie
      );
      assert.ok(queue.requests.some((item) => item.requestId === requestIdA));

      // 7-4) viewer는 L1 승인 불가(역할 게이트 403)
      const viewerL1 = await fetch(
        `${origin}/api/v1/soar/requests/${encodeURIComponent(requestIdA)}/approve-l1`,
        { method: 'POST', headers: authHeaders(viewerCookie) }
      );
      assert.equal(viewerL1.status, 403, 'viewer는 L1 승인 불가');

      // 7-5) L1 승인(analyst) → PENDING_L2
      const l1 = await fetch(
        `${origin}/api/v1/soar/requests/${encodeURIComponent(requestIdA)}/approve-l1`,
        { method: 'POST', headers: authHeaders(analystCookie) }
      );
      assert.equal(l1.status, 200);
      const l1Body = (await l1.json()) as { ok: boolean; request: SoarRequestRecord };
      assert.equal(l1Body.request.status, 'PENDING_L2');
      assert.equal(l1Body.request.version, 2);
      assert.equal(l1Body.request.firstApproverEmail, `analyst@${TENANT}.local`);
      assert.ok(l1Body.request.firstApproverId.length > 0);

      // 7-6) 이미 L1 승인된 요청의 중복 L1 → 409
      const l1Again = await fetch(
        `${origin}/api/v1/soar/requests/${encodeURIComponent(requestIdA)}/approve-l1`,
        { method: 'POST', headers: authHeaders(adminCookie) }
      );
      assert.equal(l1Again.status, 409, 'PENDING_L2에서의 중복 L1 승인은 409');

      // 7-7) 4-eyes 테스트용 요청 B — L1을 admin이 맡는다(responder/admin만 L2 가능)
      const createB = await fetch(`${origin}/api/v1/soar/requests`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...authHeaders(adminCookie) },
        body: JSON.stringify({ action: 'block_ip', target: NOISY_IP, note: '4-eyes 검증 요청 B' }),
      });
      assert.equal(createB.status, 201);
      const createBBody = (await createB.json()) as { request: SoarRequestRecord };
      requestIdB = createBBody.request.requestId;

      const l1B = await fetch(
        `${origin}/api/v1/soar/requests/${encodeURIComponent(requestIdB)}/approve-l1`,
        { method: 'POST', headers: authHeaders(adminCookie) }
      );
      assert.equal(l1B.status, 200);

      // 7-8) [4-eyes] L1 승인자 본인이 L2 승인 시도 → 403
      const l2Self = await fetch(
        `${origin}/api/v1/soar/requests/${encodeURIComponent(requestIdB)}/approve-l2`,
        { method: 'POST', headers: authHeaders(adminCookie) }
      );
      assert.equal(l2Self.status, 403, '4-eyes: L1 승인자本人的 L2 승인은 403');
      // 403 후에도 상태는 PENDING_L2 유지(재시도 가능)
      const queueAfter403 = await getJson<{ requests: SoarRequestRecord[] }>(
        origin,
        '/api/v1/soar/requests',
        adminCookie
      );
      const reqB = queueAfter403.requests.find((item) => item.requestId === requestIdB);
      assert.ok(reqB && reqB.status === 'PENDING_L2', '403 후에도 PENDING_L2 유지');

      // 7-9) 다른 인원의 L2 승인(responder) → 실행 + EXECUTED
      const l2Other = await fetch(
        `${origin}/api/v1/soar/requests/${encodeURIComponent(requestIdB)}/approve-l2`,
        { method: 'POST', headers: authHeaders(responderCookie) }
      );
      assert.equal(l2Other.status, 200, '타인 L2 승인 성공');
      const l2Body = (await l2Other.json()) as { ok: boolean; request: SoarRequestRecord };
      assert.equal(l2Body.request.status, 'EXECUTED');
      assert.equal(l2Body.request.version, 3);
      assert.ok(l2Body.request.execution, '실행 기록 동봉');
      assert.equal(l2Body.request.execution.action, 'block_ip');
      assert.equal(l2Body.request.execution.status, 'executed');
      // 이미 EXECUTED — L2 재승인/반려 모두 409
      const l2Again = await fetch(
        `${origin}/api/v1/soar/requests/${encodeURIComponent(requestIdB)}/approve-l2`,
        { method: 'POST', headers: authHeaders(responderCookie) }
      );
      assert.equal(l2Again.status, 409, 'EXECUTED 상태 재승인 409');
      const rejectExecuted = await fetch(
        `${origin}/api/v1/soar/requests/${encodeURIComponent(requestIdB)}/reject`,
        { method: 'POST', headers: authHeaders(adminCookie) }
      );
      assert.equal(rejectExecuted.status, 409, 'EXECUTED 상태 반려는 409');

      // 7-10) 요청 A는 반려로 종료(analyst L1 승인 후 admin 반려)
      const rejectA = await fetch(
        `${origin}/api/v1/soar/requests/${encodeURIComponent(requestIdA)}/reject`,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json', ...authHeaders(adminCookie) },
          body: JSON.stringify({ reason: '테스트 반려 — 오탐 검증' }),
        }
      );
      assert.equal(rejectA.status, 200);
      const rejectABody = (await rejectA.json()) as { request: SoarRequestRecord };
      assert.equal(rejectABody.request.status, 'REJECTED');
      assert.equal(rejectABody.request.rejectReason, '테스트 반려 — 오탐 검증');
      assert.ok(typeof rejectABody.request.rejectedAt === 'string' && rejectABody.request.rejectedAt.length > 0);

      // 7-11) 존재하지 않는 요청 → 404
      const missingReq = await fetch(
        `${origin}/api/v1/soar/requests/soarreq-nonexistent/approve-l1`,
        { method: 'POST', headers: authHeaders(adminCookie) }
      );
      assert.equal(missingReq.status, 404, '미존재 요청 L1 승인은 404');
    }

    // =========================================================================
    // 8) 파이프라인 상태 — incidents/soarApprovals 집계
    // =========================================================================
    {
      const status = await getJson<PipelineStatusResponse>(
        origin,
        '/api/v1/pipeline/status',
        adminCookie
      );
      assert.ok(status.incidents && status.incidents.total >= 1, '인시던트 집계 >= 1');
      assert.equal(typeof status.soarApprovals?.pendingL1, 'number');
      assert.equal(typeof status.soarApprovals?.pendingL2, 'number');
      // 요청 A/B는 각각 REJECTED/EXECUTED로 종료 → 대기 0건
      assert.equal(status.soarApprovals?.pendingL1, 0);
      assert.equal(status.soarApprovals?.pendingL2, 0);
    }

    // =========================================================================
    // 9) 테넌트 격리 — 교차 테넌트는 인시던트·승인 요청 모두 빈 목록
    // =========================================================================
    {
      const otherIncidents = await getJson<{ incidents: KillChainIncidentRecord[] }>(
        origin,
        '/api/v1/incidents',
        otherCookie
      );
      assert.equal(otherIncidents.incidents.length, 0, '교차 테넌트 인시던트 없음');
      const otherRequests = await getJson<{ requests: SoarRequestRecord[] }>(
        origin,
        '/api/v1/soar/requests',
        otherCookie
      );
      assert.equal(otherRequests.requests.length, 0, '교차 테넌트 승인 요청 없음');
    }
  } finally {
    await stopIngestionConsumer();
    await resetIngestionQueueForTests();
    resetIngestRouterForTests();
    resetIngestionStatsForTests();
    resetKillChainCorrelationForTests();
    resetPersistStore();
    if (server) {
      await new Promise<void>((resolve) => server?.close(() => resolve()));
      server = null;
    }
  }
});
