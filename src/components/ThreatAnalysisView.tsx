import React, { useEffect, useMemo, useState } from 'react';
import { Eye, Filter } from 'lucide-react';
import type { EnrichedSecurityEvent, RiskEngineConfig } from '../types/security';
import { specEventRisk, type RiskEngineContext } from '../lib/risk-engine';
import { listDetections } from '../lib/secops-api';
import { parseHours } from '../lib/validation';
import { useSecOps } from '../lib/secops-context';
import { Card, EmptyState, HourlyBars, hourlyBuckets } from './SecOpsShared';
import { formatTimestamp, labelBadgeClass } from '../lib/eventEnrichment';

interface Props {
  events: EnrichedSecurityEvent[];
  attackType: string;
  riskCtx: RiskEngineContext;
  riskConfig: RiskEngineConfig;
  onOpenXai: (eventId: string) => void;
  onOpenDetection: (id: string) => void;
}

const PERIODS: Array<{ label: string; hours: number }> = [
  { label: '24시간', hours: 24 },
  { label: '7일', hours: 168 },
  { label: '30일', hours: 720 },
];

/** 위협 상세 분석 (#3 /analysis/[attackType]) — 기간·검색조건을 URL 쿼리와 동기화해 링크 공유 가능 */
export const ThreatAnalysisView: React.FC<Props> = ({ events, attackType, riskCtx, onOpenXai, onOpenDetection }) => {
  const secops = useSecOps();
  const initialParams = useMemo(() => new URLSearchParams(window.location.search), []);
  // 딥링크 필터: 전역 스토어(activeFilter) 우선, 없으면 URL 쿼리
  const techniqueFilter = secops.activeFilter.techniqueId ?? initialParams.get('technique') ?? undefined;
  const cweFilter = secops.activeFilter.cweId ?? initialParams.get('cwe') ?? undefined;
  const capecFilter = secops.activeFilter.capecId ?? initialParams.get('capec') ?? undefined;
  const [hours, setHours] = useState(() => parseHours(initialParams.get('range')?.replace('h', ''), 168));
  const [searchOpen, setSearchOpen] = useState(false);
  const [srcIp, setSrcIp] = useState(() => initialParams.get('src') ?? '');
  const [dstIp, setDstIp] = useState(() => initialParams.get('dst') ?? '');
  const [uri, setUri] = useState(() => initialParams.get('uri') ?? '');
  const [statusCode, setStatusCode] = useState(() => initialParams.get('status') ?? '');

  useEffect(() => {
    const params = new URLSearchParams();
    params.set('range', `${hours}h`);
    if (srcIp) params.set('src', srcIp);
    if (dstIp) params.set('dst', dstIp);
    if (uri) params.set('uri', uri);
    if (statusCode) params.set('status', statusCode);
    // 딥링크 필터는 URL에 보존해 공유 링크가 그대로 재현되게 한다
    if (techniqueFilter) params.set('technique', techniqueFilter);
    if (cweFilter) params.set('cwe', cweFilter);
    if (capecFilter) params.set('capec', capecFilter);
    window.history.replaceState(null, '', `${window.location.pathname}?${params.toString()}`);
  }, [hours, srcIp, dstIp, uri, statusCode, techniqueFilter, cweFilter, capecFilter]);

  const reset = () => {
    setSrcIp(''); setDstIp(''); setUri(''); setStatusCode(''); setHours(168);
    secops.clearFilter();
  };

  const filtered = useMemo(() => {
    const base = listDetections(events, {
      attackType: attackType === 'ALL' ? undefined : attackType,
      srcIp, dstIp, uri,
      statusCode: statusCode === '' ? null : Number(statusCode),
      hours: parseHours(hours),
    });
    return base.filter((e) =>
      (!techniqueFilter || e.attackId === techniqueFilter) &&
      (!cweFilter || e.cweId === cweFilter) &&
      (!capecFilter || e.capecId === capecFilter)
    );
  }, [events, attackType, srcIp, dstIp, uri, statusCode, hours, techniqueFilter, cweFilter, capecFilter]);

  const hourly = useMemo(
    () => hourlyBuckets(filtered.map((e) => e.timestamp), hours <= 48 ? 1 : 24, hours <= 48 ? 12 : 7),
    [filtered, hours]
  );

  const inputCls = 'rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900';

  return (
    <div className="space-y-5 text-[15px]">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
          위협 상세 분석 <span className="font-mono text-sm text-blue-600 dark:text-blue-400">{attackType === 'ALL' ? '전체 공격 유형' : attackType}</span>
        </h2>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <div className="flex rounded-lg border border-slate-200 p-0.5 dark:border-slate-700">
            {PERIODS.map((p) => (
              <button key={p.hours} type="button" onClick={() => setHours(p.hours)}
                className={`rounded-md px-2.5 py-1 text-xs font-semibold ${hours === p.hours ? 'bg-blue-600 text-white' : 'text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800'}`}>
                {p.label}
              </button>
            ))}
          </div>
          <button type="button" onClick={() => setSearchOpen((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">
            <Filter className="h-3.5 w-3.5" /> 검색조건
          </button>
        </div>
      </div>

      {searchOpen && (
        <Card title="검색 조건 (src_ip / dst_ip / uri / status_code)">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <label className="space-y-1 text-xs text-slate-500 dark:text-slate-400">출발지 IP<input className={inputCls + ' w-full'} value={srcIp} onChange={(e) => setSrcIp(e.target.value)} placeholder="185.220.*" /></label>
            <label className="space-y-1 text-xs text-slate-500 dark:text-slate-400">목적지 자산<input className={inputCls + ' w-full'} value={dstIp} onChange={(e) => setDstIp(e.target.value)} placeholder="API Gateway" /></label>
            <label className="space-y-1 text-xs text-slate-500 dark:text-slate-400">URI / 페이로드<input className={inputCls + ' w-full'} value={uri} onChange={(e) => setUri(e.target.value)} placeholder="/api/v1/search" /></label>
            <label className="space-y-1 text-xs text-slate-500 dark:text-slate-400">응답 코드<input className={inputCls + ' w-full'} value={statusCode} onChange={(e) => setStatusCode(e.target.value.replace(/[^0-9]/g, '').slice(0, 3))} placeholder="200" /></label>
          </div>
        </Card>
      )}

      {(techniqueFilter || cweFilter || capecFilter || srcIp) && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 text-sm text-blue-800 dark:border-blue-900 dark:bg-blue-950/30 dark:text-blue-200">
          <span className="font-semibold">활성 필터:</span>
          {techniqueFilter && <span className="rounded bg-blue-600 px-2 py-0.5 font-mono text-xs text-white">{techniqueFilter}</span>}
          {cweFilter && <span className="rounded bg-blue-600 px-2 py-0.5 font-mono text-xs text-white">{cweFilter}</span>}
          {capecFilter && <span className="rounded bg-blue-600 px-2 py-0.5 font-mono text-xs text-white">{capecFilter}</span>}
          {srcIp && <span className="rounded bg-slate-700 px-2 py-0.5 font-mono text-xs text-white">src={srcIp}</span>}
          <button type="button" onClick={reset} className="ml-auto rounded-lg border border-blue-300 px-2.5 py-1 text-xs font-semibold hover:bg-blue-100 dark:border-blue-800 dark:hover:bg-blue-950/60">
            필터 초기화
          </button>
        </div>
      )}

      <Card title="시간대별 탐지 건수" desc={`${filtered.length}건 (선택 기간 ${hours}시간)`}>
        {filtered.length === 0 ? <EmptyState message="조건에 맞는 탐지가 없습니다." onReset={reset} /> : <HourlyBars buckets={hourly} />}
      </Card>

      {filtered.length > 0 && (
        <Card title="탐지 로그">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-sm">
              <thead><tr className="border-b border-slate-200 text-xs text-slate-500 dark:border-slate-800">
                <th className="py-2 pr-3 font-medium">시간</th><th className="py-2 pr-3 font-medium">src_ip → dst</th><th className="py-2 pr-3 font-medium">공격 유형</th><th className="py-2 pr-3 font-medium">URI</th><th className="py-2 pr-3 font-medium">라벨</th><th className="py-2 pr-3 font-medium">기여점수</th><th className="py-2 font-medium">액션</th>
              </tr></thead>
              <tbody>
                {filtered.map((e) => {
                  const score = specEventRisk(e, riskCtx).eventScore;
                  return (
                    <tr key={e.id} className="cursor-pointer border-b border-slate-100 hover:bg-slate-50 dark:border-slate-800/60 dark:hover:bg-slate-800/40" onClick={() => onOpenDetection(e.id)}>
                      <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-xs tabular-nums">{formatTimestamp(e.timestamp)}</td>
                      <td className="py-2.5 pr-3 font-mono text-xs">{e.srcIp} → {e.dstAsset.name}:{e.dstPort}</td>
                      <td className="py-2.5 pr-3"><span className="font-medium">{e.attackType}</span> <span className="font-mono text-[11px] text-slate-400">{e.attackId}</span></td>
                      <td className="max-w-[260px] truncate py-2.5 pr-3 font-mono text-xs" title={e.rawLogMasked}>{e.rawLogMasked}</td>
                      <td className="py-2.5 pr-3"><span className={`rounded border px-1.5 py-0.5 text-[11px] font-semibold ${labelBadgeClass(e.labelStatus)}`}>{e.labelStatus}</span></td>
                      <td className="py-2.5 pr-3 font-mono tabular-nums">{score.toFixed(1)}</td>
                      <td className="py-2.5">
                        <button type="button" onClick={(ev) => { ev.stopPropagation(); onOpenXai(e.id); }}
                          className="inline-flex items-center gap-1 rounded-lg bg-blue-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-blue-700">
                          <Eye className="h-3.5 w-3.5" /> XAI 근거 보기
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}
      {filtered.length === 0 && events.length > 0 && (
        <EmptyState message="필터 결과가 없습니다. 검색 조건을 초기화하세요." onReset={reset} />
      )}
    </div>
  );
};
