/**
 * [회귀 테스트] PostgresPersistStore.saveEvents SQL 생성 — buildEventUpsertQuery.
 *
 * 배경: 운영(prod)에서 재현된 08P01 버그 고정. 원래 saveEvents는
 * placeholder 3개($1,$2,$3) SQL에 이벤트 배열 전체를 values로 넘겨
 * pg가 "bind message supplies N parameters, but prepared statement requires 3"
 * 오류를 뿜었다(N≠3인 모든 배치 실패, N=24 샘플 로그 수집 시 500 관측).
 * DB 연결 없이 SQL/값 생성 로직만 검증한다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildEventUpsertQuery, type PersistedEvent } from '../server/db/persistStore.ts';

const makeEvents = (count: number): PersistedEvent[] =>
  Array.from({ length: count }, (_, i) => ({
    id: `EVT-${String(i).padStart(3, '0')}`,
    payload: { seq: i, rawLog: `line-${i}` },
  }));

test('단일 이벤트: ($1,$2,$3::jsonb) 튜플 1개 + 값 3개 바인딩', () => {
  const { text, values } = buildEventUpsertQuery('certlab', makeEvents(1));
  assert.match(text, /INSERT INTO events \(tenant_id, id, payload\) VALUES \(\$1, \$2, \$3::jsonb\)/);
  assert.match(text, /ON CONFLICT \(tenant_id, id\) DO UPDATE SET payload = EXCLUDED\.payload/);
  assert.equal(values.length, 3);
  assert.deepEqual(values, [
    'certlab',
    'EVT-000',
    JSON.stringify({ seq: 0, rawLog: 'line-0' }),
  ]);
});

test('24건(운영 샘플 수집 배치): placeholder 72개가 $1~$72 연속, 행 24개', () => {
  const { text, values } = buildEventUpsertQuery('certlab', makeEvents(24));
  assert.equal(values.length, 72);
  const placeholders = Array.from(text.matchAll(/\$(\d+)/g), (m) => Number(m[1]));
  assert.equal(placeholders.length, 72);
  assert.deepEqual(placeholders, Array.from({ length: 72 }, (_, i) => i + 1));
  assert.equal((text.match(/::jsonb/g) ?? []).length, 24);
});

test('배치 내 id 중복은 last-write-wins로 1행 병합 (ON CONFLICT 2차 오류 예방)', () => {
  const events: PersistedEvent[] = [
    { id: 'EVT-DUP', payload: { v: 'first' } },
    { id: 'EVT-OTHER', payload: { v: 'other' } },
    { id: 'EVT-DUP', payload: { v: 'last' } },
  ];
  const { text, values } = buildEventUpsertQuery('certlab', events);
  assert.equal(values.length, 6); // 2행 × 3 파라미터
  assert.equal((text.match(/::jsonb/g) ?? []).length, 2);
  const dupIdIndex = values.indexOf('EVT-DUP');
  assert.ok(dupIdIndex >= 0);
  assert.equal(JSON.parse(String(values[dupIdIndex + 1])).v, 'last');
});

test('값은 SQL 문자열에 절대 결합되지 않는다 (placeholder 토큰만 결합)', () => {
  const marker = 'MARKER-INJECT-9f3k2';
  const { text } = buildEventUpsertQuery('certlab', [
    { id: 'EVT-X', payload: { note: marker } },
  ]);
  assert.ok(!text.includes(marker), 'payload 값이 SQL에 노출되면 안 됨');
  assert.ok(!text.includes('EVT-X'), 'event id가 SQL에 노출되면 안 됨');
  assert.ok(!text.includes('certlab'), 'tenant id가 SQL에 노출되면 안 됨');
});

test('빈 배열은 계약 위반으로 예외 (saveEvents가 사전에 걸러야 함)', () => {
  assert.throws(() => buildEventUpsertQuery('certlab', []), /1건 이상/);
});