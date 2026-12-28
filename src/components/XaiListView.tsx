import React, { useMemo, useState } from 'react';
import { Eye } from 'lucide-react';
import type { EnrichedSecurityEvent } from '../types/security';
import { specEventRisk, type RiskEngineContext } from '../lib/risk-engine';
import { Card, EmptyState } from './SecOpsShared';
import { formatTimestamp, labelBadgeClass } from '../lib/eventEnrichment';

/** XAI 상세 분석 목록 (#4 /xai) */
export const XaiListView: React.FC<{
  events: EnrichedSecurityEvent[];
  riskCtx: RiskEngineContext;
  onOpenXai: (id: string) => void;
  onOpenDetection: (id: string) => void;
}> = ({ events, riskCtx, onOpenXai, onOpenDetection }) => {
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const rows = useMemo(() => {
    const q = query.trim();
    return events
      .map((e) => ({ event: e, score: specEventRisk(e, riskCtx).eventScore }))
      .filter(({ event }) => !q || event.id.includes(q) || event.attackType.includes(q) || event.srcIp.includes(q))
      .sort((a, b) => b.score - a.score);
  }, [events, query, riskCtx]);

  const selected = rows.find((r) => r.event.id === selectedId) ?? rows[0] ?? null;

  return (
    <div className="space-y-5 text-[15px]">
      <Card title="XAI 상세 분석" desc="기여점수 내림차순 · 행 선택 시 우측 요약, [XAI 근거 보기]로 드로어 열기" right={
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="ID · 유형 · IP 검색"
          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900" />
      }>
        {rows.length === 0 ? (
          <EmptyState message="XAI 분석 대상 이벤트가 없습니다." onReset={() => setQuery('')} />
        ) : (
          <div className="grid gap-4 lg:grid-cols-5">
            {/* [F12] 390px 모바일: grid 아이템의 기본 min-width:auto가 truncate·모노텍스트의
                min-content 폭을 트랙에 강요해 가로 오버플로를 만든다. min-w-0으로
                컨테이너 폭에 수축하게 한다(flex/그리드 자식 min-w-0 표준 패턴). */}
            <div className="min-w-0 space-y-2 lg:col-span-3">
              {rows.map(({ event, score }) => (
                <button key={event.id} type="button" onClick={() => setSelectedId(event.id)}
                  className={`flex w-full items-center gap-3 rounded-lg border px-3 py-2.5 text-left text-sm ${selected?.event.id === event.id ? 'border-blue-400 bg-blue-50/60 dark:border-blue-700 dark:bg-blue-950/30' : 'border-slate-200 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50'}`}>
                  <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">{score.toFixed(1)}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{event.attackType} <span className="ml-1.5 font-mono text-xs text-slate-400">{event.id} · {event.attackId}</span></span>
                    <span className="block truncate font-mono text-xs text-slate-500 dark:text-slate-400">{event.srcIp} → {event.dstAsset.name}:{event.dstPort} · {formatTimestamp(event.timestamp)}</span>
                  </span>
                  <span className="flex flex-col items-end gap-0.5">
                    <span className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${labelBadgeClass(event.labelStatus)}`}>{event.labelStatus}</span>
                    {event.labelStatus === 'BENIGN' && <span className="text-xs font-semibold text-slate-400 dark:text-slate-500">Gold 오탐 검증됨</span>}
                  </span>
                </button>
              ))}
            </div>
            {selected && (
              <div className="min-w-0 space-y-3 rounded-lg border border-slate-200 p-3 lg:col-span-2 dark:border-slate-800">
                <div className="text-xs font-semibold text-slate-500 dark:text-slate-400">선택 이벤트 요약</div>
                <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-200">{selected.event.reasoningKo}</p>
                <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-md bg-slate-50 p-2 font-mono text-xs text-slate-700 dark:bg-slate-950 dark:text-slate-300">{selected.event.rawLogMasked}</pre>
                <div className="flex gap-2">
                  <button type="button" onClick={() => onOpenXai(selected.event.id)} className="inline-flex items-center gap-1 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"><Eye className="h-3.5 w-3.5" /> XAI 근거 보기</button>
                  <button type="button" onClick={() => onOpenDetection(selected.event.id)} className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">전체 상세페이지</button>
                </div>
              </div>
            )}
          </div>
        )}
      </Card>
    </div>
  );
};
