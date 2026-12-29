/**
 * 운영 시뮬레이션(admin 전용 프로덕션 데모 시드) 회귀 테스트.
 *
 * 검증 항목:
 * 1. canUseSimulation 게이트 — 프로덕션+admin만 true (데모 상시 시드/비admin 차단).
 * 2. getDemoSeedData 무결성 — 이벤트/배치 비어있지 않음, ID 고유, 시각 파싱 가능,
 *    최근 이벤트가 전역 기간(24h/7d) 필터에 걸리는지(빈 화면 방지).
 * 3. 기본 수집기·설정 샘플 데이터 비어있지 않음(수집 현황/설정 메뉴 표시용).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canUseSimulation } from '../src/lib/simulationMode.ts';
import {
  DEFAULT_LOG_COLLECTORS,
  getDemoSeedData,
} from '../src/data/knowledgeBase.ts';
import { MOCK_API_KEYS, MOCK_AUDIT_LOGS, MOCK_USERS } from '../src/lib/mock-data.ts';
import { filterEventsByRange } from '../src/lib/ingestionRange.ts';

test('[simulation] canUseSimulation 게이트 매트릭스', () => {
  assert.equal(canUseSimulation(false, true), true, '프로덕션+admin 허용');
  assert.equal(canUseSimulation(true, true), false, '데모 모드는 상시 시드라 토글 불필요');
  assert.equal(canUseSimulation(false, false), false, '비admin 차단');
  assert.equal(canUseSimulation(true, false), false);
});

test('[simulation] getDemoSeedData — 이벤트/배치 무결성', () => {
  const seed = getDemoSeedData();
  assert.ok(seed.events.length > 0, '시드 이벤트가 비어 있다');
  assert.ok(seed.batches.length > 0, '시드 배치가 비어 있다');

  const ids = new Set<string>();
  for (const event of seed.events) {
    assert.ok(!ids.has(event.id), `중복 시드 이벤트 ID: ${event.id}`);
    ids.add(event.id);
    assert.ok(Number.isFinite(Date.parse(event.timestamp)), `${event.id} 시각 파싱 불가`);
    assert.ok(event.attackId.length > 0, `${event.id} attackId 없음`);
  }

  for (const batch of seed.batches) {
    assert.ok(
      Date.parse(batch.periodEnd) >= Date.parse(batch.periodStart),
      `배치 ${batch.id} 기간 역전`
    );
  }
});

test('[simulation] 시드 이벤트가 최근 기간 필터에 걸린다(빈 화면 방지)', () => {
  const seed = getDemoSeedData();
  const now = new Date();
  assert.ok(filterEventsByRange(seed.events, '7d', now).length > 0, '7d 필터 결과가 비어 있다');
  assert.ok(filterEventsByRange(seed.events, '24h', now).length > 0, '24h 필터 결과가 비어 있다');
});

test('[simulation] 수집기·설정 샘플 데이터 비어있지 않음', () => {
  assert.ok(DEFAULT_LOG_COLLECTORS.length > 0, '기본 수집기 없음');
  assert.ok(MOCK_USERS.length > 0, '샘플 사용자 없음');
  assert.ok(MOCK_API_KEYS.length > 0, '샘플 API 키 없음');
  assert.ok(MOCK_AUDIT_LOGS.length > 0, '샘플 감사 로그 없음');
});
