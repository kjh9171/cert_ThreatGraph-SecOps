/**
 * 수집 현황(/ingestion)의 전역 기간(range) 반영 규칙 — 순수 함수 모음.
 *
 * App의 전역 기간 선택기(?range=24h|7d|all)와 단일 소스를 공유한다:
 * - filterEventsByRange: 기간 컷오프로 이벤트를 거른다(all이면 전부).
 * - rangeBucketConfig: 기간별 추이 버킷 크기/개수(24h=1h×24, 7d=1d×7, all=1d×30).
 * - sortRecentFirst: 수집 시각 내림차순(파싱 불가 시각은 뒤로).
 *
 * UI 컴포넌트(IngestionStatusView)는 이 규칙만 소비하고 자체 재계산하지 않는다.
 */

export type IngestionRange = '24h' | '7d' | 'all';

export interface RangeBucketConfig {
  bucketHours: number;
  bucketCount: number;
  unitLabel: string;
}

const RANGE_HOURS: Record<IngestionRange, number | null> = {
  '24h': 24,
  '7d': 168,
  all: null,
};

/** 기간별 추이 버킷 설정 — 막대 총 개수가 화면 가독 범위(24~30)를 유지한다. */
export function rangeBucketConfig(range: IngestionRange): RangeBucketConfig {
  switch (range) {
    case '24h':
      return { bucketHours: 1, bucketCount: 24, unitLabel: '시간' };
    case '7d':
      return { bucketHours: 24, bucketCount: 7, unitLabel: '일' };
    default:
      return { bucketHours: 24, bucketCount: 30, unitLabel: '일' };
  }
}

/** 기간 컷오프 필터 — all이면 전부, 아니면 now-hours 이후의 이벤트만 남긴다. */
export function filterEventsByRange<T extends { timestamp: string }>(
  events: T[],
  range: IngestionRange,
  now: Date = new Date()
): T[] {
  const hours = RANGE_HOURS[range];
  if (hours === null) return [...events];
  const cutoff = now.getTime() - hours * 3_600_000;
  return events.filter((event) => {
    const ts = Date.parse(event.timestamp);
    return Number.isFinite(ts) && ts >= cutoff;
  });
}

/** 수집 시각 내림차순 정렬 — 파싱할 수 없는 시각은 뒤로 보낸다. */
export function sortRecentFirst<T extends { timestamp: string }>(events: T[]): T[] {
  return [...events].sort((a, b) => {
    const ta = Date.parse(a.timestamp);
    const tb = Date.parse(b.timestamp);
    const na = Number.isFinite(ta) ? ta : -Infinity;
    const nb = Number.isFinite(tb) ? tb : -Infinity;
    return nb - na;
  });
}
