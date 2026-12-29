/**
 * Risk Score 엔진 (지시서 명세 facade).
 *
 * 실제 산출은 `riskScore.ts`가 담당하고, 본 모듈은 명세 수식의 상수·타입과
 * 설정(RiskEngineConfig)·자산 중요도(0.8~1.5)·오탐/억제 제외를 묶은
 * 표준 진입점을 제공한다. FastAPI(`api-secops.certlab.work`) 전환 시
 * 본 facade의 반환 스키마만 유지하면 호출부를 바꿀 필요가 없다.
 */
import type {
  DetectionOverride,
  EnrichedSecurityEvent,
  RiskEngineConfig,
} from '../types/security';
import { DEFAULT_RISK_ENGINE_CONFIG } from '../types/security';
import {
  ATTACK_BASE_SCORES,
  computeEventRisk,
  computeOrgRiskScore,
  type EventRiskBreakdown,
  type OrgRiskScoreResult,
} from './riskScore';
import { ASSET_CRITICALITY_MAX, ASSET_CRITICALITY_MIN } from './validation';

export { ATTACK_BASE_SCORES };
export type { EventRiskBreakdown, OrgRiskScoreResult };

/** 명세 기본 설정 */
export const DEFAULT_RISK_CONFIG: RiskEngineConfig = DEFAULT_RISK_ENGINE_CONFIG;

export interface RiskEngineContext {
  config: RiskEngineConfig;
  /** assetId → asset_criticality (0.8~1.5) */
  assetCriticality?: Record<string, number>;
  overrides?: Record<string, DetectionOverride>;
  now?: Date;
}

export function excludedIdsOf(
  overrides?: Record<string, DetectionOverride>
): Set<string> {
  const ids = new Set<string>();
  if (!overrides) return ids;
  for (const [id, o] of Object.entries(overrides)) {
    if (o.suppressed || o.labelStatus === 'BENIGN') ids.add(id);
  }
  return ids;
}

/** 오버라이드(라벨/억제)를 반영한 유효 이벤트 목록 */
export function applyOverrides(
  events: EnrichedSecurityEvent[],
  overrides?: Record<string, DetectionOverride>
): EnrichedSecurityEvent[] {
  if (!overrides) return events;
  return events.map((event) => {
    const o = overrides[event.id];
    if (!o) return event;
    return {
      ...event,
      labelStatus: o.labelStatus ?? event.labelStatus,
    };
  });
}

export function specEventRisk(
  event: EnrichedSecurityEvent,
  ctx: RiskEngineContext
): EventRiskBreakdown {
  return computeEventRisk(event, ctx.now ?? new Date(), {
    halfLifeHours: ctx.config.halfLifeHours,
    baseScores: ctx.config.baseScores,
    assetClampMin: ASSET_CRITICALITY_MIN,
    assetClampMax: ASSET_CRITICALITY_MAX,
    assetCriticality: ctx.assetCriticality,
  });
}

export function specOrgRiskScore(
  events: EnrichedSecurityEvent[],
  ctx: RiskEngineContext & { windowHours?: number | null }
): OrgRiskScoreResult {
  const applied = applyOverrides(events, ctx.overrides);
  return computeOrgRiskScore(applied, {
    now: ctx.now ?? new Date(),
    windowHours: ctx.windowHours ?? null,
    saturationK: ctx.config.saturationK,
    halfLifeHours: ctx.config.halfLifeHours,
    baseScores: ctx.config.baseScores,
    assetClampMin: ASSET_CRITICALITY_MIN,
    assetClampMax: ASSET_CRITICALITY_MAX,
    assetCriticality: ctx.assetCriticality,
    excludeBenign: true,
    excludedIds: excludedIdsOf(ctx.overrides),
  });
}
