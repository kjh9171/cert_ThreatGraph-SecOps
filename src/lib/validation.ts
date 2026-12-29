/**
 * 입력값 검증/클램핑 헬퍼 (zod 스키마를 대체하는 의존성 없는 검증 계층).
 * 모든 외부 입력(쿼리 파라미터·설정값)은 경계에서 이 함수들로 정규화한다.
 */
import { clamp, ASSET_CRITICALITY_MAX, ASSET_CRITICALITY_MIN } from './riskScore.ts';

/**
 * [P0] M_asset 전역 상수는 riskScore.ts(의존성 그래프 루트)가 단일 소스다.
 * 기존 import 경로 호환을 위해 validation.ts에서 re-export한다.
 */
export { ASSET_CRITICALITY_MAX, ASSET_CRITICALITY_MIN, ASSET_CRITICALITY_STEP } from './riskScore.ts';

export function parseHours(value: unknown, fallback = 24): number {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.round(clamp(n, 1, 8760));
}

export function parseSaturationK(value: unknown, fallback = 120): number {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.round(clamp(n, 30, 500) * 10) / 10;
}

export function parseHalfLifeHours(value: unknown, fallback = 6): number {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.round(clamp(n, 0.5, 72) * 10) / 10;
}

/**
 * [F06] 킬체인 상관분석 시간 창(분). 1~240분으로 클램핑 —
 * 0/음수/비유한값은 기본 30분으로 대체한다.
 */
export function parseKillChainWindowMinutes(value: unknown, fallback = 30): number {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.round(clamp(n, 1, 240));
}

/** 자산 중요도는 명세상 0.8 ~ 1.5 구간으로 클램핑 (전역 상수 참조) */
export function parseAssetCriticality(value: unknown, fallback = 1): number {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.round(clamp(n, ASSET_CRITICALITY_MIN, ASSET_CRITICALITY_MAX) * 100) / 100;
}

export function parseBaseScore(value: unknown, fallback: number): number {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.round(clamp(n, 0, 25) * 10) / 10;
}

const ATTACK_TYPE_RE = /^[A-Za-z0-9_\-가-힣 ]{1,60}$/;

export function sanitizeAttackType(value: unknown, fallback = 'ALL'): string {
  if (typeof value !== 'string') return fallback;
  const trimmed = value.trim();
  return ATTACK_TYPE_RE.test(trimmed) ? trimmed : fallback;
}

export function sanitizeSearchText(value: unknown, maxLength = 200): string {
  if (typeof value !== 'string') return '';
  return value.slice(0, maxLength);
}

export function parseStatusCode(value: unknown): number | null {
  if (value === '' || value === null || value === undefined) return null;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 100 || n > 599) return null;
  return n;
}
