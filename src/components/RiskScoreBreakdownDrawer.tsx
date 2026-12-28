import React, { useMemo } from 'react';
import { Eye, ShieldAlert, X } from 'lucide-react';
import type { EnrichedSecurityEvent } from '../types/security';
import { specEventRisk, excludedIdsOf, type RiskEngineContext } from '../lib/risk-engine';
import { RISK_LEVEL_META, type OrgRiskScoreResult } from '../lib/riskScore';
import { formatTimestamp } from '../lib/eventEnrichment';

interface Props {
  open: boolean;
  events: EnrichedSecurityEvent[];
  riskCtx: RiskEngineContext;
  org: OrgRiskScoreResult;
  onClose: () => void;
  onOpenXai: (id: string) => void;
  onOpenDetection: (id: string) => void;
}

/** Risk Score 산출 근거 드로어 — "왜 이 점수인지"를 분해·상위 기여로 설명 */
export const RiskScoreBreakdownDrawer: React.FC<Props> = ({ open, events, riskCtx, org, onClose, onOpenXai, onOpenDetection }) => {
  const analysis = useMemo(() => {
    if (!open) return null;
    const excluded = excludedIdsOf(riskCtx.overrides);
    const counted = events.filter((e) => e.labelStatus !== 'BENIGN' && !excluded.has(e.id));
    const benignCount = events.filter((e) => e.labelStatus === 'BENIGN').length;
    const suppressedCount = events.filter((e) => excluded.has(e.id)).length;
    const top = counted
      .map((e) => ({ event: e, breakdown: specEventRisk(e, riskCtx) }))
      .sort((a, b) => b.breakdown.eventScore - a.breakdown.eventScore)
      .slice(0, 3);
    return { benignCount, suppressedCount, top };
  }, [open, events, riskCtx]);

  if (!open || !analysis) return null;
  const meta = RISK_LEVEL_META[org.level];
  const rows: Array<[string, string]> = [
    ['최종 Risk Score', `${org.score.toFixed(1)}점 · ${org.level} (${meta.labelKo})`],
    ['Raw Score (burst 전)', org.rawScore.toFixed(1)],
    ['집중도 보너스 burst_multiplier', `×${org.burstMultiplier.toFixed(2)}`],
    ['조정 Raw Score', org.adjustedRawScore.toFixed(1)],
    ['포화 상수 K', String(org.saturationK)],
    ['반영 이벤트', `${org.eventCount}건`],
    ['제외된 오탐(BENIGN)', `${analysis.benignCount}건`],
    ['제외된 억제(suppressed)', `${analysis.suppressedCount}건`],
  ];

  return (
    <div className="fixed inset-0 z-50">
      <div className="absolute inset-0 bg-slate-950/40" onClick={onClose} aria-hidden="true" />
      <aside role="dialog" aria-modal="true" aria-label="Risk Score 산출 근거"
        className="absolute right-0 top-0 flex h-full w-full max-w-md flex-col border-l border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900">
        <header className="flex items-center justify-between border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-blue-600 dark:text-blue-400" />
            <span className="text-sm font-semibold">Risk Score 산출 근거</span>
          </div>
          <button type="button" onClick={onClose} aria-label="닫기" className="rounded-lg border border-slate-200 p-1.5 text-slate-500 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"><X className="h-4 w-4" /></button>
        </header>
        <div className="flex-1 space-y-5 overflow-y-auto p-4 text-[15px]">
          <section>
            <p className="rounded-lg border border-slate-200 p-3 font-mono text-xs leading-relaxed text-slate-600 dark:border-slate-800 dark:text-slate-300">
              score = 100 × (1 − e<sup>−(ΣE<sub>i</sub> × burst)/K</sup>)<br />
              E<sub>i</sub> = S_attack × confidence × M_status × M_asset × e<sup>−λΔt</sup>
            </p>
            <div className="mt-2 rounded-lg border border-slate-200 px-3 dark:border-slate-800">
              {rows.map(([label, value]) => (
                <div key={label} className="flex items-center justify-between border-b border-slate-100 py-2 text-sm last:border-0 dark:border-slate-800">
                  <span className="text-slate-600 dark:text-slate-300">{label}</span>
                  <span className="font-mono font-semibold tabular-nums">{value}</span>
                </div>
              ))}
            </div>
            {org.burstReasons.length > 0 && (
              <ul className="mt-2 space-y-1 text-xs text-slate-500 dark:text-slate-400">
                {org.burstReasons.map((r) => <li key={r}>· {r}</li>)}
              </ul>
            )}
          </section>

          <section className="space-y-2">
            <h4 className="text-sm font-semibold">상위 기여 이벤트 TOP 3</h4>
            {analysis.top.length === 0 && <p className="text-sm text-slate-500">반영 이벤트가 없습니다.</p>}
            {analysis.top.map(({ event, breakdown }) => (
              <div key={event.id} className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-base font-semibold tabular-nums">{breakdown.eventScore.toFixed(1)}</span>
                  <span className="min-w-0 flex-1 truncate text-sm font-medium">{event.attackType}</span>
                  <span className="font-mono text-[11px] text-slate-400">{event.id}</span>
                </div>
                <p className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  {breakdown.baseScore.toFixed(1)} ×{breakdown.confidence.toFixed(2)} ×{breakdown.statusMultiplier.toFixed(1)} ×{breakdown.assetMultiplier.toFixed(2)} ×{breakdown.timeDecay.toFixed(3)}
                </p>
                <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                  {event.srcIp} → {event.dstAsset.name}:{event.dstPort} · {formatTimestamp(event.timestamp)}
                </p>
                <div className="mt-2 flex gap-2">
                  <button type="button" onClick={() => onOpenXai(event.id)} className="inline-flex items-center gap-1 rounded-lg bg-blue-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-blue-700"><Eye className="h-3.5 w-3.5" /> XAI 근거</button>
                  <button type="button" onClick={() => onOpenDetection(event.id)} className="rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">상세페이지</button>
                </div>
              </div>
            ))}
          </section>
          <p className="text-xs leading-relaxed text-slate-400">오탐 판정(BENIGN) 또는 운영자 억제 토글 시 해당 이벤트는 즉시 제외되고 점수가 재계산됩니다.</p>
        </div>
      </aside>
    </div>
  );
};
