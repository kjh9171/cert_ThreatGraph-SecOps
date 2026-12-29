/**
 * 수집 현황(/ingestion) 기간 반영 규칙 검증 (src/lib/ingestionRange 순수 함수).
 *
 * 검증 항목:
 * 1. filterEventsByRange — 24h/7d 컷오프 경계, all 전체 통과, 파싱 불가 시각 처리.
 * 2. rangeBucketConfig — 기간별 버킷 크기/개수/단위.
 * 3. sortRecentFirst — 내림차순 정렬, 파싱 불가 시각 후미 배치, 입력 불변.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  filterEventsByRange,
  rangeBucketConfig,
  sortRecentFirst,
} from '../src/lib/ingestionRange.ts';

const NOW = new Date('2026-12-29T12:00:00.000Z');
const hoursAgo = (h: number): string => new Date(NOW.getTime() - h * 3_600_000).toISOString();

interface FixtureEvent {
  id: string;
  timestamp: string;
}

const ev = (id: string, timestamp: string): FixtureEvent => ({ id, timestamp });

test('[ingestion] filterEventsByRange — 24h 컷오프 경계', () => {
  const events = [
    ev('in-1h', hoursAgo(1)),
    ev('edge-24h', hoursAgo(24)),
    ev('out-25h', hoursAgo(25)),
    ev('bad-ts', 'not-a-date'),
  ];
  const result = filterEventsByRange(events, '24h', NOW);
  assert.deepEqual(
    result.map((e) => e.id),
    ['in-1h', 'edge-24h'],
    '24h 이내(+경계 포함)만, 파싱 불가 제외'
  );
});

test('[ingestion] filterEventsByRange — 7d 컷오프', () => {
  const events = [
    ev('in-6d', hoursAgo(24 * 6)),
    ev('in-7d', hoursAgo(24 * 7)),
    ev('out-8d', hoursAgo(24 * 8)),
    ev('in-25h', hoursAgo(25)),
  ];
  const result = filterEventsByRange(events, '7d', NOW);
  assert.deepEqual(
    result.map((e) => e.id),
    ['in-6d', 'in-7d', 'in-25h']
  );
});

test('[ingestion] filterEventsByRange — all은 전부 통과(입력 불변)', () => {
  const events = [ev('old', hoursAgo(24 * 365)), ev('bad-ts', 'not-a-date')];
  const result = filterEventsByRange(events, 'all', NOW);
  assert.deepEqual(
    result.map((e) => e.id),
    ['old', 'bad-ts']
  );
  assert.notEqual(result, events, '복사본을 반환해야 입력이 변하지 않는다');
});

test('[ingestion] rangeBucketConfig — 기간별 버킷', () => {
  assert.deepEqual(rangeBucketConfig('24h'), { bucketHours: 1, bucketCount: 24, unitLabel: '시간' });
  assert.deepEqual(rangeBucketConfig('7d'), { bucketHours: 24, bucketCount: 7, unitLabel: '일' });
  assert.deepEqual(rangeBucketConfig('all'), { bucketHours: 24, bucketCount: 30, unitLabel: '일' });
});

test('[ingestion] sortRecentFirst — 내림차순 + 파싱 불가 후미', () => {
  const events = [ev('a', hoursAgo(3)), ev('bad', 'not-a-date'), ev('b', hoursAgo(1)), ev('c', hoursAgo(2))];
  const sorted = sortRecentFirst(events);
  assert.deepEqual(
    sorted.map((e) => e.id),
    ['b', 'c', 'a', 'bad']
  );
  assert.deepEqual(
    events.map((e) => e.id),
    ['a', 'bad', 'b', 'c'],
    '입력 배열 원본 순서 유지'
  );
});
