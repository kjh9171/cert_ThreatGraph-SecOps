import React from 'react';
import { RotateCcw } from 'lucide-react';

export const Card: React.FC<{ title: string; desc?: string; right?: React.ReactNode; children: React.ReactNode }> = ({
  title,
  desc,
  right,
  children,
}) => (
  <section className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
    <div className="mb-3 flex items-start justify-between gap-3">
      <div>
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{title}</h3>
        {desc && <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{desc}</p>}
      </div>
      {right}
    </div>
    {children}
  </section>
);

export const EmptyState: React.FC<{ message: string; onReset?: () => void }> = ({ message, onReset }) => (
  <div className="space-y-3 rounded-lg border border-dashed border-slate-300 px-4 py-10 text-center dark:border-slate-700">
    <p className="text-sm text-slate-500 dark:text-slate-400">{message}</p>
    {onReset && (
      <button
        type="button"
        onClick={onReset}
        className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"
      >
        <RotateCcw className="h-3.5 w-3.5" /> 필터 초기화
      </button>
    )}
  </div>
);

export const Skeleton: React.FC<{ className?: string }> = ({ className }) => (
  <div className={`animate-pulse rounded-lg bg-slate-200/70 dark:bg-slate-800 ${className ?? 'h-24'}`} />
);

/** 가로 막대 행 (차트 대체 — ECharts 없이 div 기반, 킬체인 흐름 스타일 유지)
 *  [F11] 차트 대체 텍스트(aria-label) + 키보드 조작(Tab 포커스 + Enter/Space 활성화) 지원 */
export const HBar: React.FC<{
  label: string;
  value: number;
  max: number;
  valueText: string;
  barClass?: string;
  onClick?: () => void;
}> = ({ label, value, max, valueText, barClass = 'bg-blue-500 dark:bg-blue-400', onClick }) => (
  <div
    className={`space-y-1 rounded focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 ${
      onClick ? 'cursor-pointer' : ''
    }`}
    onClick={onClick}
    // 인터랙티브 행은 button, 정적 행은 img 역할로 스크린리더에 노출
    role={onClick ? 'button' : 'img'}
    aria-label={onClick ? `${label} · ${valueText} — Enter 키로 상세 보기` : `${label} · ${valueText}`}
    tabIndex={onClick ? 0 : undefined}
    onKeyDown={
      onClick
        ? (event: React.KeyboardEvent<HTMLDivElement>) => {
            if (event.key === 'Enter' || event.key === ' ') {
              event.preventDefault();
              onClick();
            }
          }
        : undefined
    }
  >
    <div className="flex items-center justify-between gap-2 text-xs">
      <span className="truncate font-mono text-slate-700 dark:text-slate-200" title={label}>{label}</span>
      <span className="shrink-0 tabular-nums text-slate-500 dark:text-slate-400">{valueText}</span>
    </div>
    <div className="h-2 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
      <div className={`h-full rounded-full ${barClass}`} style={{ width: `${max > 0 ? Math.max(2, (value / max) * 100) : 2}%` }} />
    </div>
  </div>
);

/** 시간대별 버킷 막대 차트 — [F11] 대체 텍스트에 합계/피크 값을 포함시킨다 */
export const HourlyBars: React.FC<{ buckets: Array<{ label: string; count: number }> }> = ({ buckets }) => {
  const max = Math.max(1, ...buckets.map((b) => b.count));
  // [F11] 차트 대체 텍스트: 합계와 피크 버킷을 aria-label에 포함 (시각 정보의 텍스트화)
  const totalCount = buckets.reduce((sum, b) => sum + b.count, 0);
  const peak = buckets.reduce((top, b) => (b.count > top.count ? b : top), buckets[0] ?? { label: '', count: 0 });
  return (
    <div
      className="flex items-end gap-1"
      role="img"
      aria-label={`시간대별 탐지 건수 막대 차트 — 합계 ${totalCount}건, 피크 ${peak.label || '(시간대 미지정)'} ${peak.count}건`}
    >
      {buckets.map((b) => (
        <div key={b.label} className="flex flex-1 flex-col items-center gap-1" title={`${b.label} · ${b.count}건`}>
          <span className="text-xs tabular-nums text-slate-500 dark:text-slate-400">{b.count || ''}</span>
          <div
            className="w-full rounded-t bg-blue-500/80 dark:bg-blue-400/70"
            style={{ height: `${Math.max(3, (b.count / max) * 90)}px` }}
          />
          <span className="truncate text-xs text-slate-400 dark:text-slate-500">{b.label}</span>
        </div>
      ))}
    </div>
  );
};

export function hourlyBuckets(
  timestamps: string[],
  bucketHours: number,
  bucketCount: number,
  now: Date = new Date()
): Array<{ label: string; count: number }> {
  const buckets: Array<{ label: string; count: number; start: number }> = [];
  for (let i = bucketCount - 1; i >= 0; i--) {
    const start = now.getTime() - (i + 1) * bucketHours * 3_600_000;
    buckets.push({ label: '', count: 0, start });
  }
  for (const ts of timestamps) {
    const t = new Date(ts).getTime();
    if (Number.isNaN(t)) continue;
    for (const b of buckets) {
      if (t >= b.start && t < b.start + bucketHours * 3_600_000) b.count++;
    }
  }
  return buckets.map((b) => ({
    label: bucketHours >= 24 ? new Date(b.start).toISOString().slice(5, 10) : new Date(b.start).toISOString().slice(11, 13) + '시',
    count: b.count,
  }));
}
