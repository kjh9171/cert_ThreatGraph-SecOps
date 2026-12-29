/**
 * 조직 위험도 지수(Risk Score) 산출 엔진.
 *
 * `risk_score_service.py` 설계의 TypeScript 포트로, 백엔드(FastAPI) 없이
 * 프론트엔드 분석 파이프라인에서 바로 동작한다. 운영 단계에서 서버 측
 * 산출로 전환할 경우 동일한 수식을 그대로 이식하면 된다.
 *
 * 개별 이벤트 위험도:
 *   E_i = S_attack × C_model × M_status × M_asset × e^(-λ·Δt)
 *   - S_attack : baseSeverity(1~10) × 2.5  → 2.5~25.0 (설계 상한 25와 정합)
 *   - C_model  : confidence(0~100) / 100
 *   - M_status : HTTP 응답코드 계수 (2xx 1.3 / 5xx 1.2 / 3xx 1.0 / 401·403 0.6 / 404 0.4)
 *   - M_asset  : 자산 중요도 가중치 0.80~1.50 (전역 상수 ASSET_CRITICALITY_MIN/MAX)
 *   - 시간 감쇠 : 반감기 6시간 (λ = ln2 / 6)
 *
 * 조직 전체 위험도(0~100):
 *   RiskScore = 100 × (1 - e^(-R_raw × burst / K))   (K 기본 120 → R=120일 때 63.2점)
 *   - burst : 다중 공격 유형(+0.05/유형, 최대 +0.15) + 동일 출발지 IP 5건 이상 집중(+0.15)
 */
// [P6] 서버 reachable 파일 — Vercel 서버리스 ESM 해석을 위해 .ts 확장자 명시
// (riskScore는 server/app.ts가 직접 import하는 값 모듈의 의존 체인에 속한다).
import type { EnrichedSecurityEvent } from '../types/security.ts';

export const RISK_HALF_LIFE_HOURS = 6;
export const DECAY_LAMBDA = Math.LN2 / RISK_HALF_LIFE_HOURS;
export const DEFAULT_SATURATION_K = 120;
export const MAX_BASE_SEVERITY = 10;
/** baseSeverity(1~10)를 설계의 S_attack(최대 25) 스케일로 환산하는 배율. */
export const BASE_SCORE_SCALE = 2.5;

/**
 * [P0] 자산 중요도(M_asset) 전역 상수 — 명세 MIN=0.8 / MAX=1.5 / STEP=0.05.
 * riskScore.ts는 의존성 그래프 루트이므로 단일 소스가 되고,
 * validation.ts가 이를 re-export해 기존 import 경로를 유지한다.
 */
export const ASSET_CRITICALITY_MIN = 0.8;
export const ASSET_CRITICALITY_MAX = 1.5;
export const ASSET_CRITICALITY_STEP = 0.05;

export type RiskLevel = 'SAFE' | 'CAUTION' | 'WARNING' | 'CRITICAL';

export interface RiskLevelMeta {
  labelKo: string;
  rangeKo: string;
  badgeClass: string;
  barClass: string;
  textClass: string;
  actionKo: string;
}

export const RISK_LEVEL_META: Record<RiskLevel, RiskLevelMeta> = {
  SAFE: {
    labelKo: '안전',
    rangeKo: '0 ~ 29',
    badgeClass:
      'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800',
    barClass: 'bg-emerald-500 dark:bg-emerald-400',
    textClass: 'text-emerald-700 dark:text-emerald-400',
    actionKo: '정상 모니터링 유지',
  },
  CAUTION: {
    labelKo: '주의',
    rangeKo: '30 ~ 59',
    badgeClass:
      'bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-950/40 dark:text-amber-300 dark:border-amber-800',
    barClass: 'bg-amber-500 dark:bg-amber-400',
    textClass: 'text-amber-700 dark:text-amber-400',
    actionKo: '의심 IP·공격 유형 추이 확인',
  },
  WARNING: {
    labelKo: '경계',
    rangeKo: '60 ~ 79',
    badgeClass:
      'bg-orange-50 text-orange-700 border-orange-200 dark:bg-orange-950/40 dark:text-orange-300 dark:border-orange-800',
    barClass: 'bg-orange-500 dark:bg-orange-400',
    textClass: 'text-orange-700 dark:text-orange-400',
    actionKo: 'XAI 근거 확인 및 방화벽(WAF) 룰 점검',
  },
  CRITICAL: {
    labelKo: '위험',
    rangeKo: '80 ~ 100',
    badgeClass:
      'bg-red-50 text-red-700 border-red-200 dark:bg-red-950/40 dark:text-red-300 dark:border-red-800',
    barClass: 'bg-red-500 dark:bg-red-400',
    textClass: 'text-red-700 dark:text-red-400',
    actionKo: '즉시 IP 차단, 침해 여부 확인 및 알림 발송',
  },
};

export function clamp(value: number, low: number, high: number): number {
  return Math.max(low, Math.min(high, value));
}

export function resolveRiskLevel(score: number): RiskLevel {
  if (score >= 80) return 'CRITICAL';
  if (score >= 60) return 'WARNING';
  if (score >= 30) return 'CAUTION';
  return 'SAFE';
}

/**
 * 원본 로그(마스크드)에서 HTTP 응답코드를 보수적으로 추출한다.
 * 추출 실패 시 null → 중립 가중치(1.0)가 적용된다.
 */
const STATUS_CODE_PATTERNS: RegExp[] = [
  /HTTP\/\d(?:\.\d)?"?\s+(\d{3})\b/i, // "GET /x HTTP/1.1" 404 | POST /api HTTP/1.1 200
  /\bstatus(?:_?code)?["']?\s*[=:]\s*["']?(\d{3})\b/i, // sc_status=403 | status: 500
];

export function extractStatusCode(rawLog: string): number | null {
  const text = rawLog ?? '';
  for (const pattern of STATUS_CODE_PATTERNS) {
    const match = text.match(pattern);
    if (match?.[1]) {
      const code = Number(match[1]);
      if (code >= 100 && code <= 599) return code;
    }
  }
  return null;
}

export function getStatusMultiplier(statusCode: number | null): number {
  if (statusCode === null) return 1.0;
  if (statusCode >= 200 && statusCode < 300) return 1.3;
  if (statusCode >= 500) return 1.2;
  if (statusCode >= 300 && statusCode < 400) return 1.0;
  if (statusCode === 401 || statusCode === 403) return 0.6;
  if (statusCode === 404) return 0.4;
  return 1.0;
}

export interface EventRiskBreakdown {
  /** S_attack: baseSeverity × 2.5 (2.5 ~ 25.0) */
  baseScore: number;
  /** C_model: 0.0 ~ 1.0 */
  confidence: number;
  statusCode: number | null;
  statusMultiplier: number;
  /** M_asset: 0.8 ~ 1.5 (전역 상수 ASSET_CRITICALITY_MIN/MAX) */
  assetMultiplier: number;
  hoursElapsed: number;
  timeDecay: number;
  /** 최종 개별 기여 점수 E_i */
  eventScore: number;
}

/** 지시서 명세의 공격 유형별 기본 점수 S_attack */
export const ATTACK_BASE_SCORES: Record<string, number> = {
  FILE_UPLOAD: 25,
  SQLI: 22,
  PATH_TRAVERSAL: 20,
  INSECURE_AUTH: 18,
  XSS: 16,
  SMTP_ANOMALY: 14,
};

/** CWE → 지시서 공격 패밀리 (S_attack 조회용). 매핑 없으면 null → 심각도 환산 폴백 */
export function attackFamilyOf(cweId: string, sourceType?: string): string | null {
  if (sourceType && /smtp/i.test(sourceType)) return 'SMTP_ANOMALY';
  switch (cweId) {
    case 'CWE-434':
      return 'FILE_UPLOAD';
    case 'CWE-89':
    case 'CWE-564':
      return 'SQLI';
    case 'CWE-22':
    case 'CWE-98':
    case 'CWE-73':
      return 'PATH_TRAVERSAL';
    case 'CWE-287':
    case 'CWE-521':
    case 'CWE-798':
    case 'CWE-1110':
    case 'CWE-307':
      return 'INSECURE_AUTH';
    case 'CWE-79':
    case 'CWE-80':
      return 'XSS';
    default:
      return null;
  }
}

export interface EventRiskOptions {
  halfLifeHours?: number;
  /** 지정 시 패밀리별 S_attack 사용 (미지정 패밀리는 심각도×2.5 폴백) */
  baseScores?: Record<string, number>;
  assetClampMin?: number;
  assetClampMax?: number;
  /** 자산 중요도 오버라이드 (설정 탭 0.8~1.5) — assetId 기준 */
  assetCriticality?: Record<string, number>;
}

export function computeEventRisk(
  event: EnrichedSecurityEvent,
  now: Date = new Date(),
  options: EventRiskOptions = {}
): EventRiskBreakdown {
  const family = attackFamilyOf(event.cweId, event.sourceType);
  const mapped = family ? options.baseScores?.[family] : undefined;
  const baseScore =
    mapped !== undefined
      ? clamp(mapped, 0, 25)
      : clamp(event.baseSeverity, 1, MAX_BASE_SEVERITY) * BASE_SCORE_SCALE;
  const confidence = clamp(event.confidence, 0, 100) / 100;
  const statusCode = extractStatusCode(event.rawLogMasked);
  const statusMultiplier = getStatusMultiplier(statusCode);
  const rawAsset =
    options.assetCriticality?.[event.dstAsset.assetId] ?? event.assetWeight;
  const assetMultiplier = clamp(
    rawAsset,
    options.assetClampMin ?? ASSET_CRITICALITY_MIN,
    options.assetClampMax ?? ASSET_CRITICALITY_MAX
  );
  const lambda =
    Math.LN2 / Math.max(0.1, options.halfLifeHours ?? RISK_HALF_LIFE_HOURS);

  const eventTime = new Date(event.timestamp);
  const reference = Number.isNaN(eventTime.getTime()) ? now : eventTime;
  const hoursElapsed = Math.max(0, (now.getTime() - reference.getTime()) / 3_600_000);
  const timeDecay = Math.exp(-lambda * hoursElapsed);

  return {
    baseScore,
    confidence,
    statusCode,
    statusMultiplier,
    assetMultiplier,
    hoursElapsed,
    timeDecay,
    eventScore: baseScore * confidence * statusMultiplier * assetMultiplier * timeDecay,
  };
}

export interface OrgRiskScoreOptions {
  now?: Date;
  /** 조회 기간(시간). null이면 전체 기간(시간 감쇠만 적용). */
  windowHours?: number | null;
  /** 포화 상수 K. 트래픽 규모별 튜닝 값. */
  saturationK?: number;
  halfLifeHours?: number;
  baseScores?: Record<string, number>;
  assetClampMin?: number;
  assetClampMax?: number;
  assetCriticality?: Record<string, number>;
  /** 오탐(BENIGN) 이벤트 제외 여부 — 지시서 명세 기본값 true */
  excludeBenign?: boolean;
  /** 억제(suppressed) 오버라이드 이벤트 ID 집합 */
  excludedIds?: ReadonlySet<string>;
}

/** 수집(ingest) 시점 개별 이벤트 위험도 입력 — 서버/클라이언트 공용. */
export interface IngestionRiskInput {
  /** baseSeverity(0~10). 0이면 기여 없음(UNKNOWN 정책). */
  baseSeverity: number;
  /** AI/룰 신뢰도(0~100). */
  confidence: number;
  /** 원본(마스크드) 로그 — 응답코드 추출(M_status)에 사용. */
  rawLog: string;
  /** M_asset(자산 중요도). 지정하지 않으면 중립 1.0. */
  assetMultiplier?: number;
}

/**
 * [F06 통합] 수집 시점 개별 이벤트 기여 점수 — 단일 점수 엔진.
 *
 * 수식은 `computeEventRisk`와 동일한데 시간 감쇠(×e^(-λΔt))만 제외한다.
 * 시간 감쇠는 "조회 시점"이 정해져야 하므로 조직 위험도 계산(질적 시)에
 * 적용하고, 수집 시점 저장 값은 감쇠 이전의 결정론적 기여도로 유지한다.
 *
 * 기존 서버의 `baseSeverity × freqFactor` 공식은 (1) 자산/응답코드 가중치가
 * 없고 (2) 배열 순번(idx)에 의존해 입력 순서가 바뀌면 점수가 달라지는 결함이
 * 있었다. 이제 프론트엔드(riskScore.ts)·XAI(riskExplainer.ts)·서버가 모두
 * 이 함수와 `computeEventRisk`라는 단일 엔진을 공유한다.
 */
export function computeIngestionEventScore(
  input: IngestionRiskInput,
  options: { assetClampMin?: number; assetClampMax?: number } = {}
): number {
  if (input.baseSeverity <= 0) return 0;
  const baseScore = clamp(input.baseSeverity, 1, MAX_BASE_SEVERITY) * BASE_SCORE_SCALE;
  const confidence = clamp(input.confidence, 0, 100) / 100;
  const statusCode = extractStatusCode(input.rawLog);
  const statusMultiplier = getStatusMultiplier(statusCode);
  const assetMultiplier = clamp(
    input.assetMultiplier ?? 1.0,
    options.assetClampMin ?? ASSET_CRITICALITY_MIN,
    options.assetClampMax ?? ASSET_CRITICALITY_MAX
  );
  return Math.round(baseScore * confidence * statusMultiplier * assetMultiplier * 10) / 10;
}

export interface OrgRiskScoreResult {
  score: number;
  level: RiskLevel;
  /** 기간 내 이벤트 개별 점수 합계 */
  rawScore: number;
  /** 집중도 보너스 적용 후 값 */
  adjustedRawScore: number;
  /** 조회 기간 내 이벤트 수 */
  eventCount: number;
  /** 전체 입력 이벤트 수(기간 필터 무관) */
  totalEventCount: number;
  windowHours: number | null;
  topAttackType: string | null;
  topAttackScore: number;
  burstMultiplier: number;
  burstReasons: string[];
  saturationK: number;
  /** 기간 밖에서 가장 오래된 이벤트 경과시(시간). 빈 상태 안내용. */
  oldestEventHours: number | null;
  calculatedAt: string;
}

export function computeOrgRiskScore(
  events: EnrichedSecurityEvent[],
  options: OrgRiskScoreOptions = {}
): OrgRiskScoreResult {
  const now = options.now ?? new Date();
  const windowHours = options.windowHours ?? null;
  const saturationK = Math.max(1, options.saturationK ?? DEFAULT_SATURATION_K);

  const excludeBenign = options.excludeBenign ?? true;
  const counted = events.filter((event) => {
    if (excludeBenign && event.labelStatus === 'BENIGN') return false;
    // [F04 수정] UNKNOWN(근거 없음) 이벤트는 위험도 점수에 기여하지 않는다.
    // 검토 목록에는 노출하되 점수·킬체인 집계에서는 제외한다.
    if (event.labelStatus === 'UNKNOWN' || event.attackId === 'UNKNOWN') return false;
    if (options.excludedIds?.has(event.id)) return false;
    return true;
  });

  const inWindow = counted.filter((event) => {
    const time = new Date(event.timestamp).getTime();
    if (Number.isNaN(time)) return false;
    if (windowHours === null) return true;
    return now.getTime() - time <= windowHours * 3_600_000;
  });

  let oldestEventHours: number | null = null;
  for (const event of events) {
    const time = new Date(event.timestamp).getTime();
    if (Number.isNaN(time)) continue;
    const hours = Math.max(0, (now.getTime() - time) / 3_600_000);
    if (oldestEventHours === null || hours > oldestEventHours) oldestEventHours = hours;
  }

  const empty: Omit<OrgRiskScoreResult, 'eventCount' | 'totalEventCount'> = {
    score: 0,
    level: 'SAFE',
    rawScore: 0,
    adjustedRawScore: 0,
    windowHours,
    topAttackType: null,
    topAttackScore: 0,
    burstMultiplier: 1,
    burstReasons: [],
    saturationK,
    oldestEventHours,
    calculatedAt: now.toISOString(),
  };

  if (inWindow.length === 0) {
    return { ...empty, eventCount: 0, totalEventCount: events.length };
  }

  let rawScore = 0;
  const attackScoreSums = new Map<string, number>();
  const ipCounts = new Map<string, number>();

  for (const event of inWindow) {
    const eventScore = computeEventRisk(event, now, {
      halfLifeHours: options.halfLifeHours,
      baseScores: options.baseScores,
      assetClampMin: options.assetClampMin,
      assetClampMax: options.assetClampMax,
      assetCriticality: options.assetCriticality,
    }).eventScore;
    rawScore += eventScore;
    const type = event.attackType || '미분류';
    attackScoreSums.set(type, (attackScoreSums.get(type) ?? 0) + eventScore);
    ipCounts.set(event.srcIp, (ipCounts.get(event.srcIp) ?? 0) + 1);
  }

  // 집중도 보너스: 다중 공격 유형 +0.05/유형(최대 +0.15), 동일 IP 5건 이상 +0.15
  const burstReasons: string[] = [];
  const typeDiversity = attackScoreSums.size - 1;
  const diversityBonus = Math.min(0.15, Math.max(0, typeDiversity) * 0.05);
  if (diversityBonus > 0) {
    burstReasons.push(`다중 공격 유형 ${attackScoreSums.size}종 동시 발생 +${diversityBonus.toFixed(2)}`);
  }
  const burstIp = Array.from(ipCounts.entries()).find(([, count]) => count >= 5);
  const ipBurstBonus = burstIp ? 0.15 : 0;
  if (burstIp) {
    burstReasons.push(`동일 출발지 IP(${burstIp[0]}) ${burstIp[1]}건 집중 공격 +0.15`);
  }
  const burstMultiplier = Math.round((1 + diversityBonus + ipBurstBonus) * 100) / 100;

  const adjustedRawScore = rawScore * burstMultiplier;
  const normalized = 100 * (1 - Math.exp(-adjustedRawScore / saturationK));
  const score = Math.round(clamp(normalized, 0, 100) * 10) / 10;

  let topAttackType: string | null = null;
  let topAttackScore = 0;
  for (const [type, sum] of attackScoreSums) {
    if (sum > topAttackScore) {
      topAttackScore = sum;
      topAttackType = type;
    }
  }

  return {
    score,
    level: resolveRiskLevel(score),
    rawScore: Math.round(rawScore * 100) / 100,
    adjustedRawScore: Math.round(adjustedRawScore * 100) / 100,
    eventCount: inWindow.length,
    totalEventCount: events.length,
    windowHours,
    topAttackType,
    topAttackScore: Math.round(topAttackScore * 100) / 100,
    burstMultiplier,
    burstReasons,
    saturationK,
    oldestEventHours,
    calculatedAt: now.toISOString(),
  };
}
