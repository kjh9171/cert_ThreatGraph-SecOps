/**
 * XAI 기반 위험 판정 근거 생성 엔진.
 *
 * `risk_explainer.py` 설계의 TypeScript 포트로, 단일 탐지 이벤트에 대해
 * ① 점수 분해(breakdown) ② 자연어 판정 요약 ③ 원본 페이로드 내 키워드
 * 기여도(위치 좌표 포함) ④ 도표용 데이터 ⑤ 권고 조치를 한 번에 생성한다.
 *
 * 키워드 중요도는 휴리스틱 서명 가중치(1~5) × AI 신뢰도로 산출한다.
 * 운영 환경에서는 SHAP/LIME 워커의 `xai_explanations.keywords` 결과를
 * 동일 스키마(score/start/end)로 대체 끼워 넣으면 된다.
 */
// [G7] 서버(server/app.ts v1 API)에서도 reachable하다 — Vercel 서버리스 ESM
// 해석 요건상 상대 import는 .ts 확장을 명시해야 한다(P6 감사 테스트 참조).
import type {
  AnomalyReasonInfo,
  DetectionRuleMatchInfo,
  EnrichedSecurityEvent,
  LlmReviewInfo,
  ThreatLevel,
} from '../types/security.ts';
import {
  computeEventRisk,
  resolveRiskLevel,
  RISK_LEVEL_META,
  type EventRiskBreakdown,
  type EventRiskOptions,
} from './riskScore.ts';

export interface KeywordAttribution {
  token: string;
  /** 휴리스틱 기여도 점수(0~100): 서명 가중치 × AI 신뢰도 */
  score: number;
  /** 원본(마스크드) 페이로드 내 시작 인덱스 */
  start: number;
  /** 원본(마스크드) 페이로드 내 끝 인덱스(배타) */
  end: number;
  /** 서명 가중치 1~5 */
  weight: number;
  /** 공격 패밀리 라벨(권고 조치 생성에 사용) */
  family: ThreatFamily;
}

export type ThreatFamily =
  | 'SQLI'
  | 'XSS'
  | 'COMMAND'
  | 'SSRF'
  | 'TRAVERSAL'
  | 'UPLOAD'
  | 'AUTH'
  | 'PRIVILEGE'
  | 'SCAN'
  | 'EXFIL'
  | 'GENERIC';

interface SignatureToken {
  pattern: RegExp;
  weight: number;
  family: ThreatFamily;
}

const SIGNATURES: SignatureToken[] = [
  // SQL Injection (CWE-89)
  { pattern: /\bUNION\b/i, weight: 4, family: 'SQLI' },
  { pattern: /\bSELECT\b/i, weight: 3, family: 'SQLI' },
  { pattern: /\bINSERT\s+INTO\b/i, weight: 4, family: 'SQLI' },
  { pattern: /\bDROP\s+TABLE\b/i, weight: 5, family: 'SQLI' },
  { pattern: /\bDELETE\s+FROM\b/i, weight: 4, family: 'SQLI' },
  { pattern: /\bxp_cmdshell\b/i, weight: 5, family: 'SQLI' },
  { pattern: /\bsleep\s*\(/i, weight: 4, family: 'SQLI' },
  { pattern: /\bpg_sleep\s*\(/i, weight: 4, family: 'SQLI' },
  { pattern: /\bbenchmark\s*\(/i, weight: 4, family: 'SQLI' },
  { pattern: /\binformation_schema\b/i, weight: 4, family: 'SQLI' },
  { pattern: /'\s*OR\s+'?/i, weight: 5, family: 'SQLI' },
  { pattern: /\bOR\s+1\s*=\s*1\b/i, weight: 5, family: 'SQLI' },
  { pattern: /\bload_file\s*\(/i, weight: 5, family: 'SQLI' },
  { pattern: /\bINTO\s+OUTFILE\b/i, weight: 5, family: 'SQLI' },
  { pattern: /\bversion\s*\(\s*\)/i, weight: 3, family: 'SQLI' },
  { pattern: /\buser\s*\(\s*\)/i, weight: 3, family: 'SQLI' },
  // XSS (CWE-79)
  { pattern: /<\s*script/i, weight: 5, family: 'XSS' },
  { pattern: /\bonerror\s*=/i, weight: 4, family: 'XSS' },
  { pattern: /\bonload\s*=/i, weight: 4, family: 'XSS' },
  { pattern: /\bonfocus\s*=/i, weight: 3, family: 'XSS' },
  { pattern: /\balert\s*\(/i, weight: 3, family: 'XSS' },
  { pattern: /javascript\s*:/i, weight: 4, family: 'XSS' },
  { pattern: /document\s*\.\s*cookie/i, weight: 5, family: 'XSS' },
  { pattern: /String\s*\.\s*fromCharCode/i, weight: 4, family: 'XSS' },
  { pattern: /<\s*svg/i, weight: 3, family: 'XSS' },
  { pattern: /<\s*iframe/i, weight: 4, family: 'XSS' },
  // OS Command Injection (CWE-78)
  { pattern: /\/bin\/(sh|bash)\b/i, weight: 4, family: 'COMMAND' },
  { pattern: /\b(sh|bash)\s+-c\b/i, weight: 5, family: 'COMMAND' },
  { pattern: /\bnsenter\b/i, weight: 5, family: 'COMMAND' },
  { pattern: /\bpowershell\b/i, weight: 4, family: 'COMMAND' },
  { pattern: /\bcmd\.exe\b/i, weight: 4, family: 'COMMAND' },
  { pattern: /\bnc\s+-e\b/i, weight: 5, family: 'COMMAND' },
  { pattern: /\|\s*(sh|bash)\b/i, weight: 5, family: 'COMMAND' },
  { pattern: /\bcurl\b/i, weight: 2, family: 'COMMAND' },
  { pattern: /\bwget\b/i, weight: 2, family: 'COMMAND' },
  { pattern: /\bbase64\s+(-d|--decode)\b/i, weight: 3, family: 'COMMAND' },
  { pattern: /\bchmod\s+\+x\b/i, weight: 3, family: 'COMMAND' },
  // SSRF (CWE-918)
  { pattern: /\b169\.254\.169\.254\b/, weight: 5, family: 'SSRF' },
  { pattern: /\bmetadata\b/i, weight: 3, family: 'SSRF' },
  { pattern: /\b127\.0\.0\.1\b/, weight: 2, family: 'SSRF' },
  { pattern: /\blocalhost\b/i, weight: 2, family: 'SSRF' },
  { pattern: /\b0\.0\.0\.0\b/, weight: 3, family: 'SSRF' },
  // Path Traversal (CWE-22)
  { pattern: /\.\.[\\/]/, weight: 4, family: 'TRAVERSAL' },
  { pattern: /%2e%2e/i, weight: 5, family: 'TRAVERSAL' },
  { pattern: /\.%.?2f/i, weight: 4, family: 'TRAVERSAL' },
  { pattern: /\/etc\/passwd\b/i, weight: 5, family: 'TRAVERSAL' },
  { pattern: /\/proc\/self\b/i, weight: 4, family: 'TRAVERSAL' },
  { pattern: /win\.ini\b/i, weight: 3, family: 'TRAVERSAL' },
  { pattern: /web\.conf\b/i, weight: 3, family: 'TRAVERSAL' },
  // File Upload (CWE-434)
  { pattern: /\.(php[345]?|jsp|jspx|asp|aspx)\b/i, weight: 3, family: 'UPLOAD' },
  { pattern: /\bmultipart\/form-data\b/i, weight: 2, family: 'UPLOAD' },
  { pattern: /\.\s*(sh|py|pl)\b/i, weight: 2, family: 'UPLOAD' },
  // Credential / Insecure Auth (CWE-287/521/798/1110)
  { pattern: /\bpassword\s*=/i, weight: 4, family: 'AUTH' },
  { pattern: /\bpasswd\b/i, weight: 3, family: 'AUTH' },
  { pattern: /failed\s+password/i, weight: 4, family: 'AUTH' },
  { pattern: /\badmin'/i, weight: 4, family: 'AUTH' },
  { pattern: /\bcredential(s)?\b/i, weight: 3, family: 'AUTH' },
  { pattern: /impossible\s+travel/i, weight: 4, family: 'AUTH' },
  { pattern: /\bbrute\s*force\b/i, weight: 4, family: 'AUTH' },
  // Privilege Escalation (CWE-250)
  { pattern: /--privileged\b/i, weight: 5, family: 'PRIVILEGE' },
  { pattern: /\bcap_add\b/i, weight: 5, family: 'PRIVILEGE' },
  { pattern: /\bsetuid\b/i, weight: 3, family: 'PRIVILEGE' },
  { pattern: /\bsudo\s+-u\b/i, weight: 3, family: 'PRIVILEGE' },
  { pattern: /security-credentials/i, weight: 3, family: 'PRIVILEGE' },
  // Scanning / Recon
  { pattern: /\b(masscan|nmap|nikto)\b/i, weight: 4, family: 'SCAN' },
  { pattern: /\bsqlmap\b/i, weight: 5, family: 'SCAN' },
  { pattern: /wp-(login|admin|config)\.php/i, weight: 3, family: 'SCAN' },
  { pattern: /\/\.env\b/i, weight: 5, family: 'SCAN' },
  { pattern: /phpmyadmin/i, weight: 4, family: 'SCAN' },
  { pattern: /\/actuator\b/i, weight: 4, family: 'SCAN' },
  // Exfiltration / C2
  { pattern: /\bexfil\w*/i, weight: 4, family: 'EXFIL' },
  { pattern: /\bc2[-.]/i, weight: 4, family: 'EXFIL' },
  { pattern: /\bbytes_out\s*=/i, weight: 3, family: 'EXFIL' },
  { pattern: /\.onion\b/i, weight: 3, family: 'EXFIL' },
];

const CWE_FAMILY: Record<string, ThreatFamily> = {
  'CWE-89': 'SQLI',
  'CWE-564': 'SQLI',
  'CWE-79': 'XSS',
  'CWE-80': 'XSS',
  'CWE-78': 'COMMAND',
  'CWE-77': 'COMMAND',
  'CWE-918': 'SSRF',
  'CWE-22': 'TRAVERSAL',
  'CWE-98': 'TRAVERSAL',
  'CWE-434': 'UPLOAD',
  'CWE-287': 'AUTH',
  'CWE-521': 'AUTH',
  'CWE-798': 'AUTH',
  'CWE-1110': 'AUTH',
  'CWE-250': 'PRIVILEGE',
  'CWE-269': 'PRIVILEGE',
  'CWE-200': 'EXFIL',
  'CWE-201': 'EXFIL',
};

const FAMILY_LABEL: Record<ThreatFamily, string> = {
  SQLI: 'SQL Injection',
  XSS: 'XSS',
  COMMAND: 'OS Command Injection',
  SSRF: 'SSRF',
  TRAVERSAL: 'Path Traversal',
  UPLOAD: 'File Upload',
  AUTH: 'Insecure Authentication',
  PRIVILEGE: 'Privilege Escalation',
  SCAN: 'Scanning / Recon',
  EXFIL: 'Exfiltration / C2',
  GENERIC: 'Generic Threat Signature',
};

export function familyLabel(family: ThreatFamily): string {
  return FAMILY_LABEL[family];
}

/**
 * 페이로드에서 위협 서명 키워드를 추출하고 위치 좌표와 함께 반환한다.
 * 겹치는 구간은 더 긴(구체적인) 매칭이 우선이며, 최종적으로 start 기준 정렬한다.
 */
export function extractKeywords(payload: string, confidence: number): KeywordAttribution[] {
  const text = payload ?? '';
  const found: KeywordAttribution[] = [];

  for (const signature of SIGNATURES) {
    const flags = signature.pattern.flags.includes('g')
      ? signature.pattern.flags
      : `${signature.pattern.flags}g`;
    const regex = new RegExp(signature.pattern.source, flags);
    for (const match of text.matchAll(regex)) {
      if (match.index === undefined || match[0].length === 0) continue;
      found.push({
        token: match[0],
        score: 0,
        start: match.index,
        end: match.index + match[0].length,
        weight: signature.weight,
        family: signature.family,
      });
    }
  }

  // 긴 매칭(구체적 서명) 우선, 같은 길이면 가중치 높은 서명 우선
  found.sort((a, b) => b.end - b.start - (a.end - a.start) || b.weight - a.weight);

  const taken: Array<[number, number]> = [];
  const kept: KeywordAttribution[] = [];
  for (const candidate of found) {
    if (taken.some(([s, e]) => candidate.start < e && candidate.end > s)) continue;
    taken.push([candidate.start, candidate.end]);
    kept.push(candidate);
  }

  const ratio = Math.max(0, Math.min(100, confidence)) / 100;
  for (const keyword of kept) {
    keyword.score = Math.round(keyword.weight * 20 * ratio * 10) / 10;
  }
  return kept.sort((a, b) => a.start - b.start);
}

/**
 * [Ingest Pipeline] 하이브리드 가중치 고정값 — server/detection/hybridScorer.ts의
 * DETERMINISTIC_WEIGHT/ANOMALY_WEIGHT(Step 3 스펙)를 미러한다.
 */
const HYBRID_DETERMINISTIC_WEIGHT = 0.6;
const HYBRID_ANOMALY_WEIGHT = 0.4;

/** 하이브리드 탐지 점수 분해 — 웹훅 인제스트 이벤트 전용 XAI 데이터 */
export interface HybridScoreDecomposition {
  /** 결정론적 규칙 점수 0~1 */
  ruleScore: number;
  /** AI 이상도 점수 0~1 (LLM malicious 보정 포함) */
  anomalyScore: number;
  /** 결합 점수 0~1 */
  combinedScore: number;
  /** 0~100 정수 */
  score: number;
  /** 위협 등급(SAFE <25 / CAUTION <55 / WARNING <80 / CRITICAL ≥80) */
  level: ThreatLevel;
  /** 결정론적 가중치(0.6) */
  deterministicWeight: number;
  /** 이상도 가중치(0.4) */
  anomalyWeight: number;
  /** 적중 규칙 목록 */
  matchedRules: DetectionRuleMatchInfo[];
  /** 이상도 발화 근거 목록 */
  anomalyReasons: AnomalyReasonInfo[];
  /** 조건부 LLM 리뷰(미호출/실패 시 null) */
  llmReview: LlmReviewInfo | null;
}

/**
 * 인제스트 이벤트 메타데이터에서 하이브리드 점수 분해를 조립한다.
 * 인제스트 이벤트가 아니면(threatLevel/ruleScore/anomalyScore 없음) undefined를
 * 반환한다 — XAI 드로어는 해당 섹션을 렌더링하지 않고 기존 분해만 표시한다.
 */
function buildHybridDecomposition(
  event: EnrichedSecurityEvent
): HybridScoreDecomposition | undefined {
  if (
    event.threatLevel === undefined ||
    event.ruleScore === undefined ||
    event.anomalyScore === undefined
  ) {
    return undefined;
  }
  const combinedScore =
    event.combinedScore ??
    Math.max(
      0,
      Math.min(
        1,
        HYBRID_DETERMINISTIC_WEIGHT * event.ruleScore + HYBRID_ANOMALY_WEIGHT * event.anomalyScore
      )
    );
  return {
    ruleScore: event.ruleScore,
    anomalyScore: event.anomalyScore,
    combinedScore,
    score: Math.round(combinedScore * 100),
    level: event.threatLevel,
    deterministicWeight: HYBRID_DETERMINISTIC_WEIGHT,
    anomalyWeight: HYBRID_ANOMALY_WEIGHT,
    matchedRules: event.matchedRules ?? [],
    anomalyReasons: event.anomalyReasons ?? [],
    llmReview: event.llmReview ?? null,
  };
}

export interface RiskExplanation {
  eventId: string;
  attackType: string;
  attackId: string;
  capecId: string;
  cweId: string;
  srcIp: string;
  assetName: string;
  dstPort: number;
  timestamp: string;
  family: ThreatFamily;
  /** 자연어 판정 요약 */
  summaryText: string;
  /**
   * [G6] LLM 판정 근거 문장 — 판정 등급(CRITICAL/HIGH/MEDIUM/LOW)과 근거
   * (서명 매칭·신뢰도·응답코드·자산 가중·감쇠)를 한 문장으로 요약한다.
   * 결정론적 휴리스틱으로 생성하며, 운영 환경에서는 SHAP/LIME 워커의
   * `xai_explanations.verdict` 산출물을 동일 스키마로 대체한다.
   */
  llmVerdict: string;
  breakdown: EventRiskBreakdown;
  /**
   * [Ingest Pipeline] 하이브리드 탐지 점수 분해 — 웹훅 인제스트 이벤트에만 존재.
   * 결정론적 규칙(가중치 60%) + AI 이상도(가중치 40%) 결합 점수와 적중 근거다.
   * 시드/기존 수집 이벤트는 서버가 메타데이터를 주입하지 않으므로 undefined다.
   */
  hybrid?: HybridScoreDecomposition;
  /** XSS 안전 렌더링용 원본(마스크드) 페이로드 */
  payload: string;
  highlights: KeywordAttribution[];
  charts: {
    keywordImportance: { labels: string[]; values: number[] };
    scoreFactors: { labels: string[]; values: number[] };
  };
  recommendedActions: string[];
  generatedAt: string;
}

function dominantFamily(highlights: KeywordAttribution[], cweId: string): ThreatFamily {
  const byCwe = CWE_FAMILY[cweId];
  if (byCwe) return byCwe;
  if (highlights.length === 0) return 'GENERIC';
  const counts = new Map<ThreatFamily, number>();
  for (const keyword of highlights) {
    counts.set(keyword.family, (counts.get(keyword.family) ?? 0) + keyword.weight);
  }
  let best: ThreatFamily = 'GENERIC';
  let bestWeight = 0;
  for (const [family, weight] of counts) {
    if (weight > bestWeight) {
      best = family;
      bestWeight = weight;
    }
  }
  return best;
}

function buildRecommendedActions(
  family: ThreatFamily,
  eventScore: number,
  srcIp: string
): string[] {
  const actions: string[] = [];
  if (eventScore >= 15) {
    actions.push('위험도 상위 이벤트: 방화벽/WAF에서 출발지 IP 임시 차단 검토');
  }
  actions.push(`동일 출발지 IP(${srcIp})에 대한 최근 24시간 내 추가 요청 이력 조회`);

  switch (family) {
    case 'SQLI':
      actions.push('대상 URI의 Prepared Statement 적용 여부 점검 및 WAF SQLi 룰 강화');
      break;
    case 'XSS':
      actions.push('출력 인코딩(컨텍스트 인지형) 적용 및 CSP 헤더 활성화 여부 확인');
      break;
    case 'COMMAND':
      actions.push('해당 프로세스의 실행 권한 점검 및 셸/명령 연결 문자 차단 룰 확인');
      break;
    case 'SSRF':
      actions.push('내부 메타데이터(169.254.169.254) 접근 차단 및 아웃바운드 요청 화이트리스트 적용');
      break;
    case 'TRAVERSAL':
      actions.push('경로 정규화 검증 및 상위 디렉토리 접근(../) 차단 룰 확인');
      break;
    case 'UPLOAD':
      actions.push('업로드 디렉토리 실행 권한 제거 및 확장자/MIME 화이트리스트 검증');
      break;
    case 'AUTH':
      actions.push('해당 계정의 rate limiting·MFA 적용 및 credential 스터핑/탈취 여부 확인');
      break;
    case 'PRIVILEGE':
      actions.push('서비스 계정 최소 권한 및 컨테이너 securityContext 설정 재점검');
      break;
    case 'SCAN':
      actions.push('출발지 IP 임시 차단 및 노출된 관리 페이지/엔드포인트 점검');
      break;
    case 'EXFIL':
      actions.push('C2 도메인/IP 대역 네트워크 차단 및 해당 호스트 포렌식 스케줄링');
      break;
    default:
      actions.push('원본 페이로드와 XAI 하이라이트 키워드를 대조해 오탐 여부 확인');
  }

  actions.push('오탐으로 확정 시 BENIGN 라벨로 변경하고 지식 DB에 피드백 적재');
  return actions;
}

/**
 * [G6] LLM 판정 근거 문장 생성 — 결정론적(동일 입력 → 동일 출력).
 * 판정 등급은 드로어 배지와 단일 소스(resolveRiskLevel/RISK_LEVEL_META: 80/60/30
 * 밴드)를 공유해 라벨 충돌(예: 배지 CAUTION + 판정 CRITICAL)을 구조적으로
 * 차단한다. 운영 환경에서는 SHAP/LIME 워커 산출물(xai_explanations.verdict)로
 * 대체한다.
 */
function buildLlmVerdict(
  breakdown: EventRiskBreakdown,
  family: ThreatFamily,
  highlightCount: number,
  topTokens: string
): string {
  const level = resolveRiskLevel(breakdown.eventScore);
  const meta = RISK_LEVEL_META[level];
  const evidence = [
    highlightCount > 0
      ? `${familyLabel(family)} 서명 ${highlightCount}개 매칭${topTokens ? `(${topTokens})` : ''}`
      : '행동 패턴 이상 징후(서명 미매칭)',
    `신뢰도 ${Math.round(breakdown.confidence * 100)}%`,
    breakdown.statusCode !== null
      ? `HTTP ${breakdown.statusCode} 응답 유효성 반영`
      : '응답코드 미확인(중립 가중)',
    `자산 가중 ×${breakdown.assetMultiplier.toFixed(2)}`,
    `시간 감쇠 ×${breakdown.timeDecay.toFixed(3)}`,
  ].join(', ');
  return `자동 판정: ${meta.labelKo}(${level}) — ${evidence}. 최종 개별 기여도 ${breakdown.eventScore.toFixed(1)}점.`;
}

export function buildRiskExplanation(
  event: EnrichedSecurityEvent,
  now: Date = new Date(),
  riskOptions?: EventRiskOptions
): RiskExplanation {
  const breakdown = computeEventRisk(event, now, riskOptions);
  const highlights = extractKeywords(event.rawLogMasked, event.confidence);
  const family = dominantFamily(highlights, event.cweId);

  const topTokens = highlights
    .slice()
    .sort((a, b) => b.score - a.score)
    .slice(0, 3)
    .map((keyword) => `'${keyword.token}'`)
    .join(', ');

  const statusPart =
    breakdown.statusCode !== null
      ? `HTTP ${breakdown.statusCode} 응답 유효성 가중치 ×${breakdown.statusMultiplier.toFixed(1)}이 적용되었습니다.`
      : `응답코드를 확인 할 수 없어 중립 가중치 ×${breakdown.statusMultiplier.toFixed(1)}이 적용되었습니다.`;

  const summaryText =
    (topTokens
      ? `${topTokens} 등 위협 서명 키워드 ${highlights.length}개가 탐지되어 `
      : '행동 패턴 이상 징후가 탐지되어 ') +
    `${event.attackType}(신뢰도 ${Math.round(breakdown.confidence * 100)}%)로 판정되었습니다. ${statusPart} ` +
    `자산(${event.dstAsset.name}) 중요도 ×${breakdown.assetMultiplier.toFixed(2)}, ` +
    `시간 감쇠 ×${breakdown.timeDecay.toFixed(3)}(경과 ${breakdown.hoursElapsed.toFixed(1)}시간 · 반감기 6시간)를 반영한 ` +
    `최종 개별 기여도는 ${breakdown.eventScore.toFixed(1)}점입니다.`;

  const { baseScore, confidence, statusMultiplier, assetMultiplier, timeDecay } = breakdown;
  const scoreFactors = {
    labels: ['기본 점수', '× AI 신뢰도', '× 응답코드', '× 자산 가중', '× 시간 감쇠'],
    values: [
      baseScore,
      baseScore * confidence,
      baseScore * confidence * statusMultiplier,
      baseScore * confidence * statusMultiplier * assetMultiplier,
      breakdown.eventScore,
    ],
  };

  const topByScore = highlights
    .slice()
    .sort((a, b) => b.score - a.score)
    .slice(0, 8);

  return {
    eventId: event.id,
    attackType: event.attackType,
    attackId: event.attackId,
    capecId: event.capecId,
    cweId: event.cweId,
    srcIp: event.srcIp,
    assetName: event.dstAsset.name,
    dstPort: event.dstPort,
    timestamp: event.timestamp,
    family,
    summaryText,
    llmVerdict: buildLlmVerdict(breakdown, family, highlights.length, topTokens),
    breakdown,
    hybrid: buildHybridDecomposition(event),
    payload: event.rawLogMasked,
    highlights,
    charts: {
      keywordImportance: {
        labels: topByScore.map((keyword) => keyword.token),
        values: topByScore.map((keyword) => keyword.score),
      },
      scoreFactors: {
        labels: scoreFactors.labels,
        values: scoreFactors.values.map((value) => Math.round(value * 100) / 100),
      },
    },
    recommendedActions: buildRecommendedActions(family, breakdown.eventScore, event.srcIp),
    generatedAt: now.toISOString(),
  };
}
