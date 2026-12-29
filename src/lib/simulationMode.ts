/**
 * 운영 시뮬레이션 게이트 — 순수 판정만 담는다(Node 테스트 가능).
 *
 * runtimeMode.ts(import.meta.env 의존)와 분리한 이유: Vite 전용 모듈을
 * Node 테스트가 import하면 import.meta.env가 undefined라 크래시한다.
 */

/**
 * 운영 시뮬레이션 사용 가능 여부 — 프로덕션(DEMO_MODE=false)에서 admin 세션일 때만.
 * 데모 모드는 이미 시드가 상시 적용되므로 별도 토글이 필요 없다.
 */
export function canUseSimulation(isDemoMode: boolean, isAdmin: boolean): boolean {
  return !isDemoMode && isAdmin;
}
