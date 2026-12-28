import React, { useMemo, useState } from 'react';
import { Download, Printer } from 'lucide-react';
import type { AnalyzedEvent, EnrichedSecurityEvent, RiskEngineConfig } from '../types/security';
import { specOrgRiskScore, specEventRisk, type RiskEngineContext } from '../lib/risk-engine';
import { RISK_LEVEL_META } from '../lib/riskScore';
import { downloadCsv } from '../lib/secops-api';
import { RiskReportView } from './RiskReportView';
import { Card, EmptyState } from './SecOpsShared';

/** 리포트 (#5 /reports) — 일/주간 요약 + CSV 다운로드 + 인쇄/PDF */
export const ReportsView: React.FC<{
  enriched: EnrichedSecurityEvent[];
  rawEvents: AnalyzedEvent[];
  riskCtx: RiskEngineContext;
  riskConfig: RiskEngineConfig;
}> = ({ enriched, rawEvents, riskCtx, riskConfig }) => {
  const [reportOpen, setReportOpen] = useState(false);
  const org24 = useMemo(() => specOrgRiskScore(enriched, { ...riskCtx, windowHours: 24 }), [enriched, riskCtx]);
  const org168 = useMemo(() => specOrgRiskScore(enriched, { ...riskCtx, windowHours: 168 }), [enriched, riskCtx]);
  const meta = RISK_LEVEL_META[org168.level];

  const downloadSummaryCsv = () => {
    const rows: string[][] = [
      ['detection_id', 'timestamp', 'attack_type', 'attack_id', 'src_ip', 'asset', 'confidence', 'event_score', 'label'],
      ...enriched.map((e) => [
        e.id, e.timestamp, e.attackType, e.attackId, e.srcIp, e.dstAsset.name,
        String(e.confidence), specEventRisk(e, riskCtx).eventScore.toFixed(1), e.labelStatus,
      ]),
    ];
    downloadCsv('secops-summary.csv', rows);
  };

  return (
    <div className="space-y-5 text-[15px]">
      {enriched.length === 0 ? (
        <EmptyState message="리포트 데이터가 없습니다. 로그를 업로드하면 일/주간 요약이 생성됩니다." />
      ) : (
        <>
          <div className="grid gap-5 sm:grid-cols-3">
            {[
              ['최근 24시간 Risk', `${org24.score.toFixed(1)} · ${org24.level}`, `${org24.eventCount}건 반영`],
              ['최근 7일 Risk', `${org168.score.toFixed(1)} · ${org168.level}`, `Raw ${org168.adjustedRawScore.toFixed(1)} (K=${riskConfig.saturationK})`],
              ['등급 판정', meta.labelKo, meta.actionKo],
            ].map(([k, v, sub]) => (
              <div key={k} className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
                <div className="text-xs text-slate-500 dark:text-slate-400">{k}</div>
                <div className="mt-1 font-mono text-xl font-semibold tabular-nums">{v}</div>
                <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{sub}</div>
              </div>
            ))}
          </div>
          <Card title="리포트 내보내기">
            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={() => setReportOpen(true)} className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-2 text-sm font-semibold text-white hover:bg-blue-700">
                <Printer className="h-4 w-4" /> 브라우저 인쇄 / PDF 미리보기
              </button>
              <button type="button" onClick={downloadSummaryCsv} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-3.5 py-2 text-sm font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">
                <Download className="h-4 w-4" /> 요약 CSV 다운로드
              </button>
            </div>
            <p className="mt-3 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              인쇄 리포트는 최근 7일 기준이며, 브라우저 인쇄 대화상자에서 “PDF로 저장”을 선택하면 됩니다. CSV는 탐지 전체 목록(기여점수 포함)입니다.
            </p>
          </Card>
        </>
      )}
      <RiskReportView
        open={reportOpen}
        enriched={enriched}
        rawEvents={rawEvents}
        onClose={() => setReportOpen(false)}
        engine={{
          saturationK: riskConfig.saturationK,
          halfLifeHours: riskConfig.halfLifeHours,
          baseScores: riskConfig.baseScores,
          assetCriticality: riskCtx.assetCriticality,
        }}
      />
    </div>
  );
};
