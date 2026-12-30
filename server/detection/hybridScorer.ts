/**
 * Step 3-③ 하이브리드 스코러 — 결정론적 규칙(60%) + AI 이상도(40%) 결합.
 *
 * 공식:
 *   combinedScore = clamp(0.6 × ruleScore + 0.4 × anomalyScore, 0, 1)
 *   score(0~100)  = round(combinedScore × 100)
 *
 * 등급(임계값):
 *   SAFE < 25 ≤ CAUTION < 55 ≤ WARNING < 80 ≤ CRITICAL
 *
 * 설계 원칙:
 * - 이 모듈은 순수 함수다(상태 없음, I/O 없음) — 테스트가 쉽도록 분리했다.
 * - LLM 리뷰는 점수 공식에 직접 넣지 않는다. aiAnomalyEngine이 malicious 판정으로
 *   anomalyScore를 이미 상향 보정했으므로 여기서는 근거(LLM 리뷰 텍스트)만 전달한다.
 *   → XAI 드로어는 "결정론적 60% vs AI 40%" 분해와 LLM 리뷰를 나란히 보여줄 수 있다.
 * - matchedRules/anomalyReasons를 그대로 담아 영속화 계층(ingest 컨슈머)이
 *   이벤트 payload에 저장하면, 프론트(XAI)와 감사 로그가 동일 데이터를 쓴다.
 */
import type { DetectionRuleMatch, DeterministicResult } from './deterministicEngine.ts';
import type { AnomalyReason, AnomalyResult, LlmReview } from './aiAnomalyEngine.ts';

// ---------------------------------------------------------------------------
// 타입
// ---------------------------------------------------------------------------

export type ThreatLevel = 'SAFE' | 'CAUTION' | 'WARNING' | 'CRITICAL';

export interface HybridDetectionResult {
  /** 결정론적 규칙 점수 0~1 */
  ruleScore: number;
  /** AI 이상도 점수 0~1 (LLM malicious 보정 포함) */
  anomalyScore: number;
  /** 결합 점수 0~1 */
  combinedScore: number;
  /** 0~100 정수 */
  score: number;
  level: ThreatLevel;
  /** 적중 규칙 목록(영속화되어 XAI/감사에 재사용된다) */
  matchedRules: DetectionRuleMatch[];
  /** 이상도 발화 근거 목록 */
  anomalyReasons: AnomalyReason[];
  /** 조건부 LLM 리뷰(미호출/실패 시 null) */
  llmReview: LlmReview | null;
}

// ---------------------------------------------------------------------------
// 가중치/임계값 (Step 3 스펙 고정값)
// ---------------------------------------------------------------------------

export const DETERMINISTIC_WEIGHT = 0.6;
export const ANOMALY_WEIGHT = 0.4;

export const LEVEL_THRESHOLDS: Readonly<{ caution: number; warning: number; critical: number }> = {
  caution: 25,
  warning: 55,
  critical: 80,
};

function clamp01(value: number): number {
  return Math.max(0, Math.min(1, value));
}

export function levelForScore(score: number): ThreatLevel {
  if (score >= LEVEL_THRESHOLDS.critical) return 'CRITICAL';
  if (score >= LEVEL_THRESHOLDS.warning) return 'WARNING';
  if (score >= LEVEL_THRESHOLDS.caution) return 'CAUTION';
  return 'SAFE';
}

// ---------------------------------------------------------------------------
// 공개 엔트리포인트
// ---------------------------------------------------------------------------

/**
 * 두 엔진의 결과를 결합한다.
 * @param deterministic evaluateDeterministic() 산출물
 * @param anomaly       assessAnomaly() 산출물
 */
export function scoreHybrid(
  deterministic: DeterministicResult,
  anomaly: AnomalyResult
): HybridDetectionResult {
  const combinedScore = clamp01(
    DETERMINISTIC_WEIGHT * deterministic.ruleScore + ANOMALY_WEIGHT * anomaly.anomalyScore
  );
  const score = Math.round(combinedScore * 100);
  return {
    ruleScore: deterministic.ruleScore,
    anomalyScore: anomaly.anomalyScore,
    combinedScore: Math.round(combinedScore * 10_000) / 10_000,
    score,
    level: levelForScore(score),
    matchedRules: deterministic.matchedRules,
    anomalyReasons: anomaly.anomalyReasons,
    llmReview: anomaly.llmReview,
  };
}