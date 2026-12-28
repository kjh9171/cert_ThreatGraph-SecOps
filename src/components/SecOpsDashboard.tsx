import React, { useMemo } from 'react';
import { ArrowRight, Globe, Mail, Server } from 'lucide-react';
import type { EnrichedSecurityEvent, LogCollectorConfig, RiskEngineConfig } from '../types/security';
import { specOrgRiskScore, specEventRisk, type RiskEngineContext } from '../lib/risk-engine';
import { RISK_LEVEL_META } from '../lib/riskScore';
import { OrgRiskScoreCard } from './OrgRiskScoreCard';
import { Card, EmptyState, HBar, HourlyBars, hourlyBuckets } from './SecOpsShared';

interface Props {
  events: EnrichedSecurityEvent[];
  collectors: LogCollectorConfig[];
  riskCtx: RiskEngineContext;
  riskConfig: RiskEngineConfig;
  onOpenAnalysis: (attackType: string) => void;
  onOpenXai: (eventId: string) => void;
  onOpenDetection: (id: string) => void;
}

export const SecOpsDashboard: React.FC<Props> = ({
  events,
  collectors,
  riskCtx,
  riskConfig,
  onOpenAnalysis,
  onOpenXai,
  onOpenDetection,
}) => {
  const org = useMemo(() => specOrgRiskScore(events, { ...riskCtx, windowHours: 168 }), [events, riskCtx]);
  const levelMeta = RISK_LEVEL_META[org.level];

  const topTypes = useMemo(() => {
    const agg = new Map<string, { count: number; score: number }>();
    for (const e of events) {
      if (e.labelStatus === 'BENIGN') continue;
      const cur = agg.get(e.attackType) ?? { count: 0, score: 0 };
      cur.count++;
      cur.score += specEventRisk(e, riskCtx).eventScore;
      agg.set(e.attackType, cur);
    }
    return Array.from(agg.entries()).map(([type, v]) => ({ type, ...v })).sort((a, b) => b.score - a.score).slice(0, 5);
  }, [events, riskCtx]);

  const topIps = useMemo(() => {
    const agg = new Map<string, number>();
    for (const e of events) if (e.labelStatus !== 'BENIGN') agg.set(e.srcIp, (agg.get(e.srcIp) ?? 0) + 1);
    return Array.from(agg.entries()).map(([ip, count]) => ({ ip, count })).sort((a, b) => b.count - a.count).slice(0, 5);
  }, [events]);

  const hourly = useMemo(
    () => hourlyBuckets(events.filter((e) => e.labelStatus !== 'BENIGN').map((e) => e.timestamp), 1, 12),
    [events]
  );

  const flows = useMemo(() => {
    const agg = new Map<string, { src: string; type: string; asset: string; count: number; repId: string }>();
    for (const e of events) {
      if (e.labelStatus === 'BENIGN') continue;
      const key = `${e.srcIp}|${e.attackType}|${e.dstAsset.assetId}`;
      const cur = agg.get(key) ?? { src: e.srcIp, type: e.attackType, asset: e.dstAsset.name, count: 0, repId: e.id };
      cur.count++;
      agg.set(key, cur);
    }
    return Array.from(agg.values()).sort((a, b) => b.count - a.count).slice(0, 6);
  }, [events]);

  const httpCount = events.filter((e) => e.sourceType === 'WAF' || e.sourceType === 'Nginx').length;
  const smtpCount = events.filter((e) => /smtp/i.test(e.sourceType) || /smtp/i.test(e.attackType)).length;
  const maxTypeScore = Math.max(1, ...topTypes.map((t) => t.score));

  return (
    <div className="space-y-5 text-[15px]">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded border px-2 py-1 text-xs font-semibold ${levelMeta.badgeClass}`}>
          Risk {org.score.toFixed(1)} · {org.level} ({levelMeta.labelKo})
        </span>
        <span className="text-xs text-slate-500 dark:text-slate-400">
          HTTP {httpCount}건 · SMTP {smtpCount}건 · 활성 {events.filter((e) => e.labelStatus !== 'BENIGN').length}건 (K={riskConfig.saturationK})
        </span>
      </div>

      <OrgRiskScoreCard
        events={events}
        saturationK={riskConfig.saturationK}
        engine={{
          halfLifeHours: riskConfig.halfLifeHours,
          baseScores: riskConfig.baseScores,
          assetClampMin: 0.8,
          assetClampMax: 1.5,
          assetCriticality: riskCtx.assetCriticality,
        }}
      />

      {events.length === 0 ? (
        <EmptyState message="탐지 이벤트가 없습니다. [로그 수집 설정]에서 파일을 업로드하면 대시보드가 채워집니다." />
      ) : (
        <>
          <div className="grid gap-5 lg:grid-cols-2">
            <Card title="HTTP/SMTP 수집 추이 (최근 12시간)" desc="시간대별 탐지 건수">
              <HourlyBars buckets={hourly} />
            </Card>
            <Card title="공격 유형 TOP 5" desc="클릭 시 위협 상세 분석으로 이동">
              <div className="space-y-3">
                {topTypes.map((t) => (
                  <HBar key={t.type} label={`${t.type} · ${t.count}건`} value={t.score} max={maxTypeScore} valueText={`${t.score.toFixed(1)}점`} barClass="bg-red-500/80 dark:bg-red-400/70" onClick={() => onOpenAnalysis(t.type)} />
                ))}
              </div>
            </Card>
          </div>

          <Card title="공격 경로 (Sankey 요약)" desc="출발지 IP → 공격 유형 → 대상 자산 흐름 (행 클릭 시 상세)">
            <div className="space-y-2">
              {flows.map((f) => (
                <button key={`${f.src}-${f.type}-${f.asset}`} type="button" onClick={() => onOpenDetection(f.repId)}
                  className="flex w-full flex-wrap items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 text-left text-xs hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/60">
                  <Globe className="h-3.5 w-3.5 text-slate-400" />
                  <span className="font-mono text-slate-700 dark:text-slate-200">{f.src}</span>
                  <ArrowRight className="h-3.5 w-3.5 text-slate-400" />
                  <span className="font-medium text-red-600 dark:text-red-400">{f.type}</span>
                  <ArrowRight className="h-3.5 w-3.5 text-slate-400" />
                  <span className="text-slate-600 dark:text-slate-300">{f.asset}</span>
                  <span className="ml-auto tabular-nums text-slate-500 dark:text-slate-400">{f.count}건</span>
                </button>
              ))}
              {flows.length === 0 && <p className="text-xs text-slate-500">활성 흐름이 없습니다.</p>}
            </div>
          </Card>

          <div className="grid gap-5 lg:grid-cols-2">
            <Card title="의심 IP TOP 5">
              <div className="space-y-3">
                {topIps.map((x) => (
                  <HBar key={x.ip} label={x.ip} value={x.count} max={Math.max(1, ...topIps.map((y) => y.count))} valueText={`${x.count}건`} barClass="bg-amber-500 dark:bg-amber-400" />
                ))}
                {topIps.length === 0 && <p className="text-xs text-slate-500">데이터 없음</p>}
              </div>
            </Card>
            <Card title="시스템 상태">
              <div className="space-y-2 text-xs">
                <div className="flex items-center gap-2"><Server className="h-4 w-4 text-slate-400" /><span>수집기 {collectors.filter((c) => c.enabled).length}/{collectors.length} 활성</span>
                  <span className="ml-auto font-mono text-emerald-600 dark:text-emerald-400">{collectors.some((c) => c.enabled) ? '정상' : '대기'}</span></div>
                <div className="flex items-center gap-2"><Globe className="h-4 w-4 text-slate-400" /><span>HTTP/WAF 파이프라인</span><span className="ml-auto font-mono text-emerald-600 dark:text-emerald-400">연결됨</span></div>
                <div className="flex items-center gap-2"><Mail className="h-4 w-4 text-slate-400" /><span>SMTP 릴레이</span><span className="ml-auto font-mono text-emerald-600 dark:text-emerald-400">연결됨</span></div>
              </div>
              <p className="mt-3 text-[11px] text-slate-400 dark:text-slate-500">마지막 이벤트 {events[0] ? new Date(events[0].timestamp).toLocaleString('ko-KR') : '-'} · XAI 근거는 표 행의 [XAI 근거 보기]에서 확인</p>
              <button type="button" onClick={() => events[0] && onOpenXai(events[0].id)} className="mt-2 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">
                최근 이벤트 XAI 보기
              </button>
            </Card>
          </div>
        </>
      )}
    </div>
  );
};
