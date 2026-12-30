/**
 * [회귀 테스트] persistStore — ① PostgresPersistStore.saveEvents SQL 생성
 * (buildEventUpsertQuery, 운영 08P01 버그 고정) ② FilePersistStore.load()
 * single-flight(동시 진입 캐시 분기 레이스 고정).
 *
 * 배경①: 운영(prod)에서 재현된 08P01 버그. 원래 saveEvents는 placeholder
 * 3개($1,$2,$3) SQL에 이벤트 배열 전체를 values로 넘겨 pg가 "bind message
 * supplies N parameters, but prepared statement requires 3" 오류를 뿜었다
 * (N≠3인 모든 배치 실패, N=24 샘플 로그 수집 시 500 관측). DB 연결 없이
 * SQL/값 생성 로직만 검증한다.
 *
 * 배경②: cache가 null일 때 load() 호출자마다 독립 shape를 만들어 this.cache를
 * 덮어쓰던 구버전 — 인제스트 컨슈머(saveEvents)와 첫 API 폴링(loadEvents)의
 * 동시 진입 시 saveEvents가 변경한 shape이 고아가 되어 "파일에는 이벤트가
 * 있는데 캐시는 0건"으로 영구 어긋났다(CI 웹훅 통합 테스트 flake로 관측,
 * 격리 재현 5/5).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  buildEventUpsertQuery,
  getPersistStore,
  type PersistedEvent,
} from '../server/db/persistStore.ts';
import { useTempDataDir } from './testAuth.ts';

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

// ---------------------------------------------------------------------------
// [회귀②] FilePersistStore.load() single-flight — 동시 진입 캐시 분기 레이스
// ---------------------------------------------------------------------------

test('saveEvents·loadEvents 동시 진입 후 — 캐시와 파일이 어긋나지 않는다', async () => {
  const dir = useTempDataDir();
  const store = getPersistStore();

  // 소비(saveEvents)와 조회(loadEvents)가 캐시 null 상태에서 겹쳐 진입한다 —
  // 인제스트 컨슈머와 첫 API 폴링의 실제 겹침과 동일한 시나리오. 구버전은
  // 호출자별 독립 shape로 this.cache가 덮어써져 saveEvents의 변경이 고아가
  // 됐다(파일에는 이벤트가 있는데 캐시는 계속 0건).
  await Promise.all([
    store.saveEvents('tenant-race', [{ id: 'EVT-RACE-1', payload: { v: 1 } }]),
    store.loadEvents('tenant-other'),
  ]);

  const events = await store.loadEvents('tenant-race');
  assert.equal(events.length, 1, '동시 진입 후에도 저장된 이벤트가 캐시에 보여야 한다');
  assert.equal(events[0].id, 'EVT-RACE-1');

  // 영속화 파일과 캐시가 일치한다(쓰기 경로 정상 — orphan shape 부재 증명).
  const raw = await readFile(join(dir, 'dev-store.json'), 'utf-8');
  assert.ok(raw.includes('EVT-RACE-1'));
});