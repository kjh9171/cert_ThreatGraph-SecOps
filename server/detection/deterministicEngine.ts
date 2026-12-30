/**
 * Step 3-① 결정론적 탐지 엔진 — 블랙리스트 + Sigma 스타일 페이로드 규칙 + 슬라이딩 윈도우.
 *
 * 설계 원칙:
 * - 외부 입력은 모두 NormalizedSecurityEvent(Step 2 파서 산출물)로 수신되므로
 *   여기서는 원본 재파싱 없이 정규화 필드 + 원문(raw)에 대해 규칙만 평가한다.
 * - 규칙 점수는 0~1(ruleScore)이며, 복수 적중 시 최댓값을 채택한다(중복 가산 방지).
 * - 슬라이딩 윈도우(60초)는 테넌트별 프로세스 메모리에 유지한다. Serverless 환경에서는
 *   인스턴스 간 미공유이므로 best-effort 가드다(llmQuota/verdictWorker와 동일 한계).
 *   엄격한 분산 카운팅이 필요하면 Redis Stream 카운터로 이관한다(아키텍처 로드맵).
 * - 블랙리스트는 테넌트 스코프다: 테넌트별 설정이 없으면 전역 env 기본값을 사용한다.
 * - ATT&CK/CAPEC/CWE ID는 src/data/knowledgeBase.ts 카탈로그에 실재하는 값만 사용한다
 *   (T1046은 generated/attackCatalog.ts 기준 공식 ID — knowledgeBase.ts 미등재로
 *   프론트에서 '미분류'로 표시되는 것은 의도된 동작이며 F04 UNKNOWN 정책과 무관하다).
 *
 * 테스트: tests/detection-engine.test.ts
 */
import type { NormalizedSecurityEvent } from '../parser/normalizer.ts';
import { maskPII } from '../utils/piiMasker.ts';

// ---------------------------------------------------------------------------
// 타입
// ---------------------------------------------------------------------------

export interface DetectionRuleMatch {
  /** 규칙 ID (예: 'TG-SQLI-001', 'TG-BLACKLIST-IP') */
  ruleId: string;
  ruleNameKo: string;
  attackId: string;
  tacticId: string;
  capecId: string;
  cweId: string;
  /** 규칙별 확신도 0~1 */
  score: number;
  /** 적중 근거 — 원문에서 잘라낸 최대 160자(PII 마스킹 완료) */
  evidence: string;
}

export interface DeterministicResult {
  /** 복수 적중 중 최댓값, 없으면 0 */
  ruleScore: number;
  matchedRules: DetectionRuleMatch[];
}

export interface DeterministicContext {
  tenantId: string;
  /** 이벤트 수신 시각(ms) — 슬라이딩 윈도우는 수신 기준이다(로그 타임스탬프는 클록 skew 가능). */
  nowMs: number;
}

// ---------------------------------------------------------------------------
// 규칙 카탈로그 (정적 — 카탈로그 ID는 knowledgeBase.ts로 검증 완료)
// ---------------------------------------------------------------------------

interface PayloadRule {
  ruleId: string;
  ruleNameKo: string;
  pattern: RegExp;
  attackId: string;
  tacticId: string;
  capecId: string;
  cweId: string;
  score: number;
}

/**
 * 페이로드 규칙(Sigma 스타일) — 원문+메시지에 대해 평가한다.
 * 오탐 방지를 위해 넓은 패턴(`--`, `on\w+=`, 단어 단위 `id` 등)은 의도적으로 배제했다.
 *
 * [P2 백테스트 수정 2026-12-30] 스택 쿼리 절은 따옴표 앵커(`['"]\s*;`)로 강제한다 —
 * 따옴표 없는 `; DELETE`가 정상 트랜잭션 감사 로그(`BEGIN; DELETE FROM t; COMMIT;`)에
 * 오탐하던 버그(P2 진입 게이트 백테스트 ben-dbx-07, combined 0.54)를 근절한다.
 * 따옴표 escape 스택 인젝션(`'; DROP TABLE`)은 계속 적중한다.
 */
const PAYLOAD_RULES: readonly PayloadRule[] = [
  {
    ruleId: 'TG-SQLI-001',
    ruleNameKo: 'SQL 인젝션 시도',
    pattern:
      /(\bunion\b\s+(?:all\s+)?\bselect\b)|(?:\bselect\b[\s\S]{0,120}\bfrom\b\s+information_schema\.)|(?:\bor\b\s+1\s*=\s*1\b)|(?:\bor\b\s+['"][^'"]*['"]\s*=\s*['"]\w)|(?:\band\b\s+\d+\s*=\s*\d+\b)|(?:['"]\s*;\s*(?:drop|delete|update|insert|truncate|alter)\b\s)|(?:\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d)|(?:waitfor\s+delay)|(?:xp_cmdshell)/i,
    attackId: 'T1190',
    tacticId: 'TA0001',
    capecId: 'CAPEC-66',
    cweId: 'CWE-89',
    score: 0.9,
  },
  {
    ruleId: 'TG-XSS-001',
    ruleNameKo: '크로스 사이트 스크립팅(XSS) 시도',
    pattern:
      /(<\s*script\b)|(?:%3[cC]\s*script)|(?:&#x?3[cC]\s*script)|(?:javascript\s*:)|(?:on(?:error|load|click|mouseover|focus|toggle|animationstart|begin)\s*=)|(<\s*img\b[^>]*\bsrc\s*=)|(?:document\s*\.\s*(?:cookie|location))|(?:alert\s*\(\s*['"\d])|(<\s*iframe\b)/i,
    attackId: 'T1190',
    tacticId: 'TA0001',
    capecId: 'CAPEC-63',
    cweId: 'CWE-79',
    score: 0.85,
  },
  {
    ruleId: 'TG-SSRF-001',
    ruleNameKo: '서버 측 요청 위조(SSRF) 시도',
    pattern:
      /(169\.254\.169\.254)|(metadata\.google\.internal)|(169\.254\.16\.169)|(fd00:ec2::254)|(file\s*:\/\/)|(gopher\s*:\/\/)|(dict\s*:\/\/)|(?:(?:url|uri|target|dest|redirect|callback|webhook|next)\s*=\s*['"]?(?:https?:\/\/)?(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[?::1\]?|localhost|0\.0\.0\.0))/i,
    attackId: 'T1190',
    tacticId: 'TA0001',
    capecId: 'CAPEC-664',
    cweId: 'CWE-918',
    score: 0.85,
  },
  {
    ruleId: 'TG-PATHTRAVERSAL-001',
    ruleNameKo: '경로 탐색(Path Traversal) 시도',
    pattern:
      /(\.\.\/)|(\.\.\\)|(%2e%2e%2f)|(\.\.%2f)|(\/etc\/(?:passwd|shadow|hosts|issue|crontab)\b)|(\/proc\/self\/environ\b)|(win\.ini\b)|(boot\.ini\b)|(system32\\)|(\.ssh\/(?:id_rsa|authorized_keys))|(WEB-INF\/web\.xml)/i,
    attackId: 'T1083',
    tacticId: 'TA0007',
    capecId: 'CAPEC-126',
    cweId: 'CWE-22',
    score: 0.8,
  },
  {
    ruleId: 'TG-FILEUPLOAD-001',
    ruleNameKo: '악성 파일(웹셸) 업로드 시도',
    pattern:
      /(filename\s*=\s*['"]?[^'"\s]*\.(?:php\d?|phtml|jsp|jspx|asp|aspx|ashx|war|ear|sh|exe)\b)|(?:\.(?:php\d?|phtml|jsp|jspx|asp|aspx)\b[\s\S]{0,60}(?:upload|multipart|file_?name))|(webshell)|(web\s*shell)|(\<\?php\s*(?:eval|system|exec|passthru|shell_exec)\s*\()/i,
    attackId: 'T1505',
    tacticId: 'TA0003',
    capecId: 'CAPEC-650',
    cweId: 'CWE-434',
    score: 0.8,
  },
  {
    ruleId: 'TG-CMDINJECT-001',
    ruleNameKo: 'OS 명령어 주입 시도',
    pattern:
      /(?:[;|`$]\s*(?:\|\s*)?|\|\||&&|\$\()\s*(?:\/?(?:usr\/)?(?:s?bin)\/)?(?:bash|sh|zsh|ksh|csh|powershell|pwsh|cmd(?:\.exe)?|nc|ncat|netcat|wget|curl|whoami|uname|chmod|chown|ping|nslookup|telnet|ssh|scp|python[23]?|perl|ruby)\b|(?:;\s*(?:id|ls|cat|rm|mv|cp|kill|ps|env|export)\b\s)|(?:\|\s*(?:id|ls|cat|rm|wget|curl)\b)/i,
    attackId: 'T1059',
    tacticId: 'TA0002',
    capecId: 'CAPEC-88',
    cweId: 'CWE-78',
    score: 0.9,
  },
];

/** 로그인 실패 판별 텍스트 — WELF 4625/syslog sshd/CEF 등 포맷 무관 신호를 모은다. */
const LOGIN_FAILURE_TEXT_RE =
  /(failed (password|logon|login|authentication|credential)|logon failure|login failed|authentication (failed|failure)|invalid user|befehligt|incorrect password|access denied|account (lockout|locked)|4625\b)/i;

const LOGIN_ACTION_RE = /^(login|logon|auth(entication)?|sign-?in)\b/i;

// ---------------------------------------------------------------------------
// 슬라이딩 윈도우 상태 (테넌트 스코프, 프로세스 메모리)
// ---------------------------------------------------------------------------

const WINDOW_MS = 60_000;
/** 테넌트당 추적 IP 상한 — 초과 시 가장 오래된 항목부터 제거(메모리 가드레일). */
const MAX_TRACKED_IPS = 2_000;
/** IP당 윈도우 내 최대 항목 수(브루트포스 타임스탬프/엔드포인트 키). */
const MAX_ENTRIES_PER_IP = 500;

/** 로그인 실패 시각 로그: tenantId -> srcIp -> [ts, ...] */
const loginFailureLog = new Map<string, Map<string, number[]>>();
/** 포트 스캔 항목: tenantId -> srcIp -> [{ts, port}, ...] (중복 포트는 distinct 계산 시 제거) */
const portScanLog = new Map<string, Map<string, Array<{ ts: number; port: number }>>>();

function pruneExpired(list: number[], nowMs: number): number[] {
  const cutoff = nowMs - WINDOW_MS;
  let i = 0;
  while (i < list.length && list[i] < cutoff) i += 1;
  return i === 0 ? list : list.slice(i);
}

function pruneExpiredEntries<T extends { ts: number }>(list: T[], nowMs: number): T[] {
  const cutoff = nowMs - WINDOW_MS;
  let i = 0;
  while (i < list.length && list[i].ts < cutoff) i += 1;
  return i === 0 ? list : list.slice(i);
}

function evictOverflow(map: Map<string, unknown>): void {
  while (map.size > MAX_TRACKED_IPS) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

/** 테스트 격리용 — 윈도우 상태 전체 초기화. */
export function resetDeterministicForTests(): void {
  loginFailureLog.clear();
  portScanLog.clear();
}

// ---------------------------------------------------------------------------
// 블랙리스트 (테넌트 스코프 + 전역 env 기본값)
// ---------------------------------------------------------------------------

export interface BlacklistConfig {
  ips: Set<string>;
  domains: Set<string>;
}

function parseCsvSet(raw: string | undefined): Set<string> {
  const out = new Set<string>();
  for (const part of (raw ?? '').split(',')) {
    const value = part.trim().toLowerCase();
    if (value) out.add(value);
  }
  return out;
}

function envBlacklist(): BlacklistConfig {
  return {
    ips: parseCsvSet(process.env.TG_DETECTION_BLACKLIST_IPS),
    domains: parseCsvSet(process.env.TG_DETECTION_BLACKLIST_DOMAINS),
  };
}

/** 테넌트별 블랙리스트 오버라이드 — 전역 env 기본값과 병합되어 평가된다. */
const tenantBlacklists = new Map<string, BlacklistConfig>();

export function setTenantBlacklist(tenantId: string, ips: string[], domains: string[]): void {
  tenantBlacklists.set(tenantId, {
    ips: new Set(ips.map((v) => v.trim().toLowerCase()).filter(Boolean)),
    domains: new Set(domains.map((v) => v.trim().toLowerCase()).filter(Boolean)),
  });
}

export function clearTenantBlacklist(tenantId: string): void {
  tenantBlacklists.delete(tenantId);
}

/** 테스트 격리용. */
export function resetBlacklistForTests(): void {
  tenantBlacklists.clear();
}

function effectiveBlacklist(tenantId: string): BlacklistConfig {
  const global = envBlacklist();
  const tenant = tenantBlacklists.get(tenantId);
  if (!tenant) return global;
  return {
    ips: new Set([...global.ips, ...tenant.ips]),
    domains: new Set([...global.domains, ...tenant.domains]),
  };
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** 도메인이 원문 안에 독립 토큰으로 포함되는지 판정한다(부분 문자열 오탐 방지). */
function containsDomain(raw: string, domain: string): boolean {
  const re = new RegExp(`(^|[^a-z0-9.-])${escapeRegExp(domain)}($|[^a-z0-9.-])`, 'i');
  return re.test(raw);
}

// ---------------------------------------------------------------------------
// 규칙 평가
// ---------------------------------------------------------------------------

function makeMatch(rule: PayloadRule, snippet: string): DetectionRuleMatch {
  return {
    ruleId: rule.ruleId,
    ruleNameKo: rule.ruleNameKo,
    attackId: rule.attackId,
    tacticId: rule.tacticId,
    capecId: rule.capecId,
    cweId: rule.cweId,
    score: rule.score,
    evidence: maskPII(snippet).slice(0, 160),
  };
}

function evaluatePayloadRules(event: NormalizedSecurityEvent): DetectionRuleMatch[] {
  const scanText = `${event.raw}\n${event.message}`;
  const matches: DetectionRuleMatch[] = [];
  for (const rule of PAYLOAD_RULES) {
    const found = rule.pattern.exec(scanText);
    if (found) matches.push(makeMatch(rule, found[0]));
  }
  return matches;
}

function evaluateBlacklist(
  event: NormalizedSecurityEvent,
  blacklist: BlacklistConfig
): DetectionRuleMatch[] {
  const matches: DetectionRuleMatch[] = [];
  if (blacklist.ips.has(event.sourceIp)) {
    matches.push({
      ruleId: 'TG-BLACKLIST-IP',
      ruleNameKo: `블랙리스트 IP에서 유입: ${event.sourceIp}`,
      attackId: 'UNKNOWN',
      tacticId: 'UNKNOWN',
      capecId: 'UNKNOWN',
      cweId: 'UNKNOWN',
      score: 1,
      evidence: maskPII(event.raw).slice(0, 160),
    });
  }
  for (const domain of blacklist.domains) {
    if (containsDomain(event.raw, domain)) {
      matches.push({
        ruleId: 'TG-BLACKLIST-DOMAIN',
        ruleNameKo: `블랙리스트 도메인 참조: ${domain}`,
        attackId: 'UNKNOWN',
        tacticId: 'UNKNOWN',
        capecId: 'UNKNOWN',
        cweId: 'UNKNOWN',
        score: 1,
        evidence: maskPII(domain).slice(0, 160),
      });
      break;
    }
  }
  return matches;
}

/**
 * 슬라이딩 윈도우 평가 — 로그인이 실패한 src_ip이 60초 내 10회 이상이면 브루트포스,
 * 동일 src_ip가 60초 내 서로 다른 목적지 포트에 5회 이상 접근하면 포트 스캔으로 본다.
 * 윈도우는 수신 시각(nowMs) 기준이며 로그 타임스탬프와 무관하다(순서 역전 내성).
 */
function evaluateWindows(
  event: NormalizedSecurityEvent,
  ctx: DeterministicContext
): DetectionRuleMatch[] {
  const matches: DetectionRuleMatch[] = [];
  const ip = event.sourceIp;
  if (ip === 'Unknown') return matches;
  const text = `${event.action} ${event.message} ${event.userName} ${event.raw}`;
  const isLoginFailure =
    event.outcome === 'failure' &&
    (LOGIN_FAILURE_TEXT_RE.test(text) || LOGIN_ACTION_RE.test(event.action));

  // --- 브루트포스: 실패 로그인 카운터 ---
  let tenantLog = loginFailureLog.get(ctx.tenantId);
  if (!tenantLog) {
    tenantLog = new Map();
    loginFailureLog.set(ctx.tenantId, tenantLog);
  }
  if (isLoginFailure) {
    let stamps = tenantLog.get(ip) ?? [];
    stamps = pruneExpired([...stamps, ctx.nowMs], ctx.nowMs);
    if (stamps.length > MAX_ENTRIES_PER_IP) stamps = stamps.slice(stamps.length - MAX_ENTRIES_PER_IP);
    tenantLog.set(ip, stamps);
  } else {
    // 실패가 아닌 이벤트도 해당 IP의 만료 항목은 정리한다(메모리 회수).
    const stamps = tenantLog.get(ip);
    if (stamps) {
      const pruned = pruneExpired(stamps, ctx.nowMs);
      if (pruned.length === 0) tenantLog.delete(ip);
      else if (pruned.length !== stamps.length) tenantLog.set(ip, pruned);
    }
  }
  const failures = tenantLog.get(ip)?.length ?? 0;
  if (failures >= 10) {
    matches.push({
      ruleId: 'TG-BRUTEFORCE-001',
      ruleNameKo: `브루트포스 의심 — 60초 내 로그인 실패 ${failures}회 (${ip})`,
      attackId: 'T1110',
      tacticId: 'TA0006',
      capecId: 'CAPEC-49',
      cweId: 'CWE-307',
      score: Math.min(1, 0.7 + (failures - 10) * 0.02),
      evidence: maskPII(event.raw).slice(0, 160),
    });
  }

  // --- 포트 스캔: distinct 목적지 포트 카운터 ---
  let scanLog = portScanLog.get(ctx.tenantId);
  if (!scanLog) {
    scanLog = new Map();
    portScanLog.set(ctx.tenantId, scanLog);
  }
  if (event.destinationPort > 0) {
    let entries = scanLog.get(ip) ?? [];
    entries = pruneExpiredEntries(
      [...entries, { ts: ctx.nowMs, port: event.destinationPort }].sort((a, b) => a.ts - b.ts),
      ctx.nowMs
    );
    if (entries.length > MAX_ENTRIES_PER_IP) entries = entries.slice(entries.length - MAX_ENTRIES_PER_IP);
    scanLog.set(ip, entries);
  }
  const entries = scanLog.get(ip);
  if (entries && entries.length > 0) {
    const distinctPorts = new Set(entries.map((entry) => entry.port));
    if (distinctPorts.size >= 5) {
      matches.push({
        ruleId: 'TG-PORTSCAN-001',
        ruleNameKo: `포트 스캔 의심 — 60초 내 ${distinctPorts.size}개 포트 접근 (${ip})`,
        attackId: 'T1046',
        tacticId: 'TA0007',
        capecId: 'UNKNOWN',
        cweId: 'UNKNOWN',
        score: Math.min(1, 0.7 + (distinctPorts.size - 5) * 0.05),
        evidence: maskPII(
          Array.from(distinctPorts)
            .sort((a, b) => a - b)
            .map((port) => `${ip}:${port}`)
            .join(' ')
        ).slice(0, 160),
      });
    }
  }

  evictOverflow(tenantLog);
  evictOverflow(scanLog);
  return matches;
}

// ---------------------------------------------------------------------------
// 공개 엔트리포인트
// ---------------------------------------------------------------------------

/**
 * 결정론적 규칙 평가를 수행한다.
 * @returns ruleScore(0~1, 적중 규칙 중 최댓값)와 matchedRules[]
 */
export function evaluateDeterministic(
  event: NormalizedSecurityEvent,
  ctx: DeterministicContext
): DeterministicResult {
  const blacklist = effectiveBlacklist(ctx.tenantId);
  const matchedRules = [
    ...evaluateBlacklist(event, blacklist),
    ...evaluatePayloadRules(event),
    ...evaluateWindows(event, ctx),
  ];
  const ruleScore = matchedRules.reduce((max, rule) => Math.max(max, rule.score), 0);
  return { ruleScore, matchedRules };
}