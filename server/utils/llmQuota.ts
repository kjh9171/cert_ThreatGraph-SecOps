/**
 * [F09] 테넌트별 LLM 사용 제어 — 전역 스위치 + 일일 사용 한도.
 *
 * - 관리자가 테넌트별로 LLM 호출을 끌 수 있다(로컬 규칙/시그니처 폴백만 사용).
 * - 테넌트별 일일 호출 한도를 초과하면 해당일 남은 시간 동안 로컬 폴백으로 전환된다.
 * - 카운터는 프로세스 메모리에 보관한다. Serverless 환경에서는 인스턴스 간
 *   공유되지 않으므로, 엄격한 한도가 필요하면 DB/Redis 카운터로 교체한다.
 *   (현재는 Vercel Functions 단일 인스턴스 가정의 최선형(best-effort) 가드)
 */

export interface TenantLlmConfig {
  enabled: boolean;
  dailyLimit: number;
}

const DEFAULT_ENABLED = (process.env.LLM_TENANT_DEFAULT_ENABLED ?? 'true').toLowerCase() === 'true';
const DEFAULT_DAILY_LIMIT = Number(process.env.LLM_TENANT_DAILY_LIMIT ?? 1000);

const configs = new Map<string, TenantLlmConfig>();
const usage = new Map<string, { dayKey: string; count: number }>();

function todayKey(): string {
  return new Date().toISOString().slice(0, 10); // UTC 날짜
}

export function getLlmConfig(tenantId: string): TenantLlmConfig {
  return configs.get(tenantId) ?? { enabled: DEFAULT_ENABLED, dailyLimit: DEFAULT_DAILY_LIMIT };
}

export function setLlmConfig(tenantId: string, config: Partial<TenantLlmConfig>): TenantLlmConfig {
  const current = getLlmConfig(tenantId);
  const next: TenantLlmConfig = {
    enabled: typeof config.enabled === 'boolean' ? config.enabled : current.enabled,
    dailyLimit:
      typeof config.dailyLimit === 'number' && Number.isFinite(config.dailyLimit)
        ? Math.max(0, Math.min(1_000_000, Math.floor(config.dailyLimit)))
        : current.dailyLimit,
  };
  configs.set(tenantId, next);
  return next;
}

export type LlmBlockReason = 'disabled' | 'daily-limit';

export interface LlmQuotaResult {
  allowed: boolean;
  reason?: LlmBlockReason;
  /** 일일 한도인 경우 남은 호출 수(0). */
  remaining: number;
}

/**
 * LLM 호출 허가 여부 판정. allowed=true인 호출만 카운트에 가산한다.
 * (호출 실패가 한도를 소진하지 않도록 호출 성공 후 consume 호출을 권장하지만,
 *  남용 방지를 위해 여기서는 허가를 내주는 시점에 가산한다 — best-effort.)
 */
export function checkLlmQuota(tenantId: string): LlmQuotaResult {
  const config = getLlmConfig(tenantId);
  if (!config.enabled) {
    return { allowed: false, reason: 'disabled', remaining: 0 };
  }
  const day = todayKey();
  const entry = usage.get(tenantId);
  const count = entry && entry.dayKey === day ? entry.count : 0;
  if (count >= config.dailyLimit) {
    return { allowed: false, reason: 'daily-limit', remaining: 0 };
  }
  return { allowed: true, remaining: config.dailyLimit - count };
}

/** 허가된 LLM 호출 1건을 사용량에 가산한다. */
export function consumeLlmQuota(tenantId: string): void {
  const day = todayKey();
  const entry = usage.get(tenantId);
  if (entry && entry.dayKey === day) {
    entry.count += 1;
  } else {
    usage.set(tenantId, { dayKey: day, count: 1 });
  }
}

/** 관리 UI/진단용 현재 사용량 조회. */
export function getLlmUsage(tenantId: string): { dayKey: string; count: number; limit: number } {
  const day = todayKey();
  const entry = usage.get(tenantId);
  const count = entry && entry.dayKey === day ? entry.count : 0;
  return { dayKey: day, count, limit: getLlmConfig(tenantId).dailyLimit };
}
