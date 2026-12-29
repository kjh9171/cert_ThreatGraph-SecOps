import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, ArrowRight, Globe, Mail, RefreshCw, Server } from 'lucide-react';
import type { EnrichedSecurityEvent, LogCollectorConfig, RiskEngineConfig } from '../types/security';
import { specOrgRiskScore, specEventRisk, excludedIdsOf, type RiskEngineContext } from '../lib/risk-engine';
import { RISK_LEVEL_META } from '../lib/riskScore';
import { OrgRiskScoreCard } from './OrgRiskScoreCard';
import { RiskScoreBreakdownDrawer } from './RiskScoreBreakdownDrawer';
import { SankeyFlowDiagram } from './SankeyFlowDiagram';
import { Card, EmptyState, HBar, HourlyBars, Skeleton, hourlyBuckets } from './SecOpsShared';

interface Props {
  events: EnrichedSecurityEvent[];
  collectors: LogCollectorConfig[];
  riskCtx: RiskEngineContext;
  riskConfig: RiskEngineConfig;
  onOpenAnalysis: (attackType: string) => void;
  onOpenXai: (eventId: string) => void;
  onOpenDetection: (id: string) => void;
  /** 의심 IP 클릭 → 해당 IP로 필터링된 위협 상세 분석으로 이동 */
  onOpenAnalysisIp?: (srcIp: string) => void;
  /** [G2] 글로벌 기간(시간, null=전체) — 지정 시 대시보드 집계/카드가 이 값을 사용 */
  globalWindowHours?: number | null;
  /** [G2] 기간 변경 콜백 — 지정 시 OrgRiskScoreCard의 기간 버튼이 글로벌 바와 동기화 */
  onGlobalWindowHoursChange?: (hours: number | null) => void;
}

export const SecOpsDashboard: React.FC<Props> = ({
  events,
  collectors,
  riskCtx,
  riskConfig,
  onOpenAnalysis,
  onOpenXai,
  onOpenDetection,
  onOpenAnalysisIp,
  globalWindowHours,
  onGlobalWindowHoursChange,
}) => {
  const [explainOpen, setExplainOpen] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const t = setTimeout(() => setLoading(false), 500);
    return () => clearTimeout(t);
  }, []);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = setInterval(() => setNowMs(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, [autoRefresh]);

  const ctx: RiskEngineContext = useMemo(() => ({ ...riskCtx, now: new Date(nowMs) }), [riskCtx, nowMs]);
  // [G2] 글로벌 기간이 지정되면 대시보드 상단 배지·카드가 동일한 기간으로 집계된다.
  const dashboardWindowHours = globalWindowHours !== undefined ? globalWindowHours : 168;
  const org = useMemo(() => specOrgRiskScore(events, { ...ctx, windowHours: dashboardWindowHours }), [events, ctx, dashboardWindowHours]);
  const levelMeta = RISK_LEVEL_META[org.level];

  // [F06 일관성] 대시보드의 모든 집계 지표가 위험도 엔진과 동일한 제외 기준을
  // 사용한다: 오탐(BENIGN)·근거 없음(UNKNOWN) 이벤트를 점수 기여 집계에서 제외.
  // → 상위 공격유형/상위 IP/시간대 bars/흐름 다이어그램과 org Risk Score의
  //   "활성 N건"이 같은 데이터·같은 제외 정책을 공유한다.
  const isScoredEvent = (e: EnrichedSecurityEvent) =>
    e.labelStatus !== 'BENIGN' && e.labelStatus !== 'UNKNOWN' && e.attackId !== 'UNKNOWN';

  // 직전 24시간 대비 증감: 현재 24h 코호트 vs 직전 24h 코호트(기준시각을 윈도 끝으로 고정)
  const delta24 = useMemo(() => {
    const now = new Date(nowMs);
    const inRange = (e: EnrichedSecurityEvent, fromH: number, toH: number) => {
      const t = new Date(e.timestamp).getTime();
      return !Number.isNaN(t) && nowMs - t > fromH * 3_600_000 && nowMs - t <= toH * 3_600_000;
    };
    const cur = specOrgRiskScore(events.filter((e) => inRange(e, 0, 24)), { ...ctx, now, windowHours: null }).score;
    const prevEnd = new Date(nowMs - 24 * 3_600_000);
    const prev = specOrgRiskScore(events.filter((e) => inRange(e, 24, 48)), { ...ctx, now: prevEnd, windowHours: null }).score;
    return Math.round((cur - prev) * 10) / 10;
  }, [events, ctx, nowMs]);

  const excludedCount = useMemo(() => {
    const excluded = excludedIdsOf(ctx.overrides);
    return events.filter((e) => e.labelStatus === 'BENIGN' || excluded.has(e.id)).length;
  }, [events, ctx]);

  const topContributor = useMemo(() => {
    const excluded = excludedIdsOf(ctx.overrides);
    let best: EnrichedSecurityEvent | null = null;
    let bestScore = -1;
    for (const e of events) {
      if (e.labelStatus === 'BENIGN' || excluded.has(e.id)) continue;
      const s = specEventRisk(e, ctx).eventScore;
      if (s > bestScore) { bestScore = s; best = e; }
    }
    return best;
  }, [events, ctx]);

  const topTypes = useMemo(() => {
    const agg = new Map<string, { count: number; score: number }>();
    for (const e of events) {
      if (!isScoredEvent(e)) continue;
      const cur = agg.get(e.attackType) ?? { count: 0, score: 0 };
      cur.count++;
      cur.score += specEventRisk(e, ctx).eventScore;
      agg.set(e.attackType, cur);
    }
    return Array.from(agg.entries()).map(([type, v]) => ({ type, ...v })).sort((a, b) => b.score - a.score).slice(0, 5);
  }, [events, ctx]);

  const topIps = useMemo(() => {
    const agg = new Map<string, number>();
    for (const e of events) if (isScoredEvent(e)) agg.set(e.srcIp, (agg.get(e.srcIp) ?? 0) + 1);
    return Array.from(agg.entries()).map(([ip, count]) => ({ ip, count })).sort((a, b) => b.count - a.count).slice(0, 5);
  }, [events]);

  const hourly = useMemo(
    () => hourlyBuckets(events.filter(isScoredEvent).map((e) => e.timestamp), 1, 12),
    [events]
  );

  const flows = useMemo(() => {
    const agg = new Map<string, { src: string; type: string; asset: string; count: number; repId: string }>();
    for (const e of events) {
      if (!isScoredEvent(e)) continue;
      const key = `${e.srcIp}|${e.attackType}|${e.dstAsset.assetId}`;
      const cur = agg.get(key) ?? { src: e.srcIp, type: e.attackType, asset: e.dstAsset.name, count: 0, repId: e.id };
      cur.count++;
      agg.set(key, cur);
    }
    const sorted = Array.from(agg.values()).sort((a, b) => b.count - a.count);
    const top = sorted.slice(0, 5);
    const rest = sorted.slice(5);
    if (rest.length > 0) {
      top.push({
        src: '기타 (Others)',
        type: `${rest.length}개 흐름 병합`,
        asset: `${rest.reduce((sum, f) => sum + f.count, 0)}건`,
        count: rest.reduce((sum, f) => sum + f.count, 0),
        repId: '',
      });
    }
    return top;
  }, [events]);

  // Sankey 다이어그램용 전체 흐름(상위 절단 전)
  const diagramFlows = useMemo(() => {
    const agg = new Map<string, { src: string; type: string; asset: string; count: number; repId: string }>();
    for (const e of events) {
      if (!isScoredEvent(e)) continue;
      const key = `${e.srcIp}|${e.attackType}|${e.dstAsset.assetId}`;
      const cur = agg.get(key) ?? { src: e.srcIp, type: e.attackType, asset: e.dstAsset.name, count: 0, repId: e.id };
      cur.count++;
      agg.set(key, cur);
    }
    return Array.from(agg.values());
  }, [events]);

  const httpCount = events.filter((e) => e.sourceType === 'WAF' || e.sourceType === 'Nginx').length;
  const smtpCount = events.filter((e) => /smtp/i.test(e.sourceType) || /smtp/i.test(e.attackType)).length;
  const maxTypeScore = Math.max(1, ...topTypes.map((t) => t.score));

  if (loading) {
    return (
      <div className="space-y-5 text-[15px]" aria-busy="true">
        <Skeleton className="h-10" />
        <Skeleton className="h-44" />
        <div className="grid gap-5 lg:grid-cols-2"><Skeleton className="h-52" /><Skeleton className="h-52" /></div>
      </div>
    );
  }

  return (
    <div className="space-y-5 text-[15px]">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded border px-2 py-1 text-xs font-semibold ${levelMeta.badgeClass}`}>
          Risk {org.score.toFixed(1)} · {org.level} ({levelMeta.labelKo})
        </span>
        <span className={`font-mono text-xs tabular-nums ${delta24 > 0 ? 'text-red-600 dark:text-red-400' : delta24 < 0 ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500 dark:text-slate-400'}`}>
          24h 대비 {delta24 > 0 ? '▲' : delta24 < 0 ? '▼' : '—'} {Math.abs(delta24).toFixed(1)}
        </span>
        <span className="text-xs text-slate-500 dark:text-slate-400">
          HTTP {httpCount}건 · SMTP {smtpCount}건 · 활성 {org.eventCount}건 · 오탐/억제 제외 {excludedCount}건 · burst ×{org.burstMultiplier.toFixed(2)} (K={riskConfig.saturationK})
        </span>
        <span className="ml-auto flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
          <RefreshCw className={`h-3.5 w-3.5 ${autoRefresh ? 'animate-spin' : ''}`} />
          마지막 갱신 {new Date(nowMs).toLocaleTimeString('ko-KR')}
          <button type="button" role="switch" aria-checked={autoRefresh} onClick={() => { setAutoRefresh((v) => !v); setNowMs(Date.now()); }}
            className={`relative h-5 w-9 rounded-full transition-colors ${autoRefresh ? 'bg-blue-600' : 'bg-slate-300 dark:bg-slate-600'}`} title="30초 자동 새로고침">
            <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all ${autoRefresh ? 'left-[18px]' : 'left-0.5'}`} />
          </button>
          <span>30초 자동갱신 {autoRefresh ? 'ON' : 'OFF'}</span>
        </span>
      </div>

      {org.score >= 80 && (
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200" role="alert">
          <AlertTriangle className="h-5 w-5 shrink-0" />
          <span><strong>액션 필요:</strong> Risk Score {org.score.toFixed(1)}점(CRITICAL 임계 80 초과). {levelMeta.actionKo}</span>
          {topContributor && (
            <button type="button" onClick={() => onOpenXai(topContributor.id)} className="ml-auto rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-700">
              상위 이벤트 XAI 보기 ({topContributor.id})
            </button>
          )}
        </div>
      )}

      <OrgRiskScoreCard
        events={events}
        saturationK={riskConfig.saturationK}
        onExplain={() => setExplainOpen(true)}
        windowHours={globalWindowHours}
        onWindowHoursChange={onGlobalWindowHoursChange}
        engine={{
          halfLifeHours: riskConfig.halfLifeHours,
          baseScores: riskConfig.baseScores,
          // assetClampMin/Max는 riskScore.ts 전역 상수(0.8~1.5)가 기본값으로 적용된다.
          assetCriticality: ctx.assetCriticality,
        }}
      />
      <RiskScoreBreakdownDrawer
        open={explainOpen}
        events={events}
        riskCtx={ctx}
        org={org}
        onClose={() => setExplainOpen(false)}
        onOpenXai={(id) => { setExplainOpen(false); onOpenXai(id); }}
        onOpenDetection={(id) => { setExplainOpen(false); onOpenDetection(id); }}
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

          <Card title="공격 경로 (Sankey 요약)" desc="출발지 IP → 공격 유형 → 대상 자산 흐름 (링크 두께=건수, 클릭 시 상세)">
            <div className="mb-4">
              <SankeyFlowDiagram flows={diagramFlows} onOpenDetection={onOpenDetection} />
            </div>
            <div className="space-y-2">
              {flows.map((f) => f.repId ? (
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
              ) : (
                <div key={`${f.src}-${f.type}-${f.asset}`} className="flex w-full flex-wrap items-center gap-2 rounded-lg border border-dashed border-slate-200 px-3 py-2 text-xs text-slate-400 dark:border-slate-800">
                  <span className="font-mono">{f.src}</span>
                  <span>→ {f.type}</span>
                  <span className="ml-auto tabular-nums">{f.count}건</span>
                </div>
              ))}
              {flows.length === 0 && <p className="text-xs text-slate-500">활성 흐름이 없습니다.</p>}
            </div>
          </Card>

          <div className="grid gap-5 lg:grid-cols-2">
            <Card title="의심 IP TOP 5">
              <div className="space-y-3">
                {topIps.map((x) => (
                  <HBar key={x.ip} label={x.ip} value={x.count} max={Math.max(1, ...topIps.map((y) => y.count))} valueText={`${x.count}건`} barClass="bg-amber-500 dark:bg-amber-400" onClick={onOpenAnalysisIp ? () => onOpenAnalysisIp(x.ip) : undefined} />
                ))}
                {topIps.length === 0 && <p className="text-xs text-slate-500">데이터 없음</p>}
              </div>
            </Card>
            <Card title="시스템 상태">
              <div className="space-y-2 text-xs">
                <div className="flex items-center gap-2"><Server className="h-4 w-4 text-slate-400" /><span>수집기 {collectors.filter((c) => c.enabled).length}/{collectors.length} 활성</span>
                  <span className={`ml-auto font-mono ${collectors.some((c) => c.enabled) ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}`}>{collectors.some((c) => c.enabled) ? '정상' : '대기'}</span></div>
                {/* [F01 수정] 파이프라인 연결 상태는 하드코딩("연결됨") 대신
                    실제로 활성화된 수집기 설정에서 파생시킨다. */}
                {(() => {
                  const wafConnected = collectors.some((c) => c.enabled && /waf|http|web|nginx/i.test(`${c.sourceType} ${c.vendor ?? ''}`));
                  const smtpConnected = collectors.some((c) => c.enabled && /smtp|mail|postfix/i.test(`${c.sourceType} ${c.vendor ?? ''} ${c.name}`));
                  const statusCls = (connected: boolean) =>
                    connected ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400';
                  return (
                    <>
                      <div className="flex items-center gap-2"><Globe className="h-4 w-4 text-slate-400" /><span>HTTP/WAF 파이프라인</span><span className={`ml-auto font-mono ${statusCls(wafConnected)}`}>{wafConnected ? '연결됨' : '미연결'}</span></div>
                      <div className="flex items-center gap-2"><Mail className="h-4 w-4 text-slate-400" /><span>SMTP 릴레이</span><span className={`ml-auto font-mono ${statusCls(smtpConnected)}`}>{smtpConnected ? '연결됨' : '미연결'}</span></div>
                    </>
                  );
                })()}
              </div>
              <p className="mt-3 text-xs text-slate-400 dark:text-slate-500">마지막 이벤트 {events[0] ? new Date(events[0].timestamp).toLocaleString('ko-KR') : '-'} · XAI 근거는 표 행의 [XAI 근거 보기]에서 확인</p>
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
