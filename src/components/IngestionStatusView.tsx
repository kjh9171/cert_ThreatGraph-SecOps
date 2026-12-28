import React, { useMemo, useState } from 'react';
import { Pause, Play } from 'lucide-react';
import type { EnrichedSecurityEvent, LogCollectorConfig } from '../types/security';
import { Card, EmptyState, HourlyBars, hourlyBuckets } from './SecOpsShared';

interface Props {
  events: EnrichedSecurityEvent[];
  collectors: LogCollectorConfig[];
  onToggleCollector: (id: string, enabled: boolean) => void;
  onNavigateToConfig: () => void;
}

/** 수집 현황 (#2 /ingestion) — 수집기 상태·EPS 추이·일시정지/재개 */
export const IngestionStatusView: React.FC<Props> = ({ events, collectors, onToggleCollector, onNavigateToConfig }) => {
  const [paused, setPaused] = useState<Record<string, boolean>>({});
  const hourly = useMemo(() => hourlyBuckets(events.map((e) => e.timestamp), 1, 12), [events]);
  const eps = hourly.length > 0 ? (hourly[hourly.length - 1]?.count ?? 0) : 0;

  const rows = collectors.length > 0
    ? collectors.map((c) => ({
        id: c.id,
        name: c.name,
        kind: c.sourceType,
        enabled: c.enabled && !paused[c.id],
        last: c.lastCollectedAt ?? '—',
        count: c.lastCollectedCount ?? 0,
      }))
    : [
        { id: 'ing-http', name: 'HTTP/WAF 수집기', kind: 'WAF', enabled: !paused['ing-http'], last: '실시간', count: events.filter((e) => e.sourceType === 'WAF').length },
        { id: 'ing-smtp', name: 'SMTP 릴레이 수집기', kind: 'SIEM-CEF', enabled: !paused['ing-smtp'], last: '실시간', count: events.filter((e) => /smtp/i.test(e.attackType)).length },
        { id: 'ing-fw', name: '방화벽/IPS 수집기', kind: 'Firewall/IPS', enabled: !paused['ing-fw'], last: '실시간', count: 0 },
      ];

  const toggle = (id: string, next: boolean) => {
    setPaused((p) => ({ ...p, [id]: !next }));
    onToggleCollector(id, next);
  };

  return (
    <div className="space-y-5 text-[15px]">
      <Card title="수집기 상태" desc="HTTP · SMTP · WAF · FW 수집기 활성/일시정지" right={
        <button type="button" onClick={onNavigateToConfig} className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">로그 수집 설정으로</button>
      }>
        {rows.length === 0 ? (
          <EmptyState message="등록된 수집기가 없습니다. 로그 수집 설정에서 포맷을 등록하세요." />
        ) : (
          <div className="space-y-2">
            {rows.map((r) => (
              <div key={r.id} className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 px-3 py-2.5 text-sm dark:border-slate-800">
                <span className={`h-2.5 w-2.5 rounded-full ${r.enabled ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'}`} />
                <span className="font-medium text-slate-800 dark:text-slate-100">{r.name}</span>
                <span className="font-mono text-xs text-slate-500 dark:text-slate-400">{r.kind}</span>
                <span className="text-xs tabular-nums text-slate-500 dark:text-slate-400">최근 수집 {r.count}건 · {r.last}</span>
                <span className={`ml-auto rounded border px-1.5 py-0.5 text-[11px] font-semibold ${r.enabled ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300' : 'border-slate-200 bg-slate-100 text-slate-500 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400'}`}>
                  {r.enabled ? '수집중' : '일시정지'}
                </span>
                <button type="button" onClick={() => toggle(r.id, !r.enabled)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">
                  {r.enabled ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                  {r.enabled ? '일시정지' : '재개'}
                </button>
              </div>
            ))}
          </div>
        )}
      </Card>
      <Card title="EPS 추이 (이벤트/시)" desc={`최근 시간대 탐지 ${eps}건`}>
        {events.length === 0 ? <EmptyState message="EPS 데이터가 없습니다." /> : <HourlyBars buckets={hourly} />}
      </Card>
    </div>
  );
};
