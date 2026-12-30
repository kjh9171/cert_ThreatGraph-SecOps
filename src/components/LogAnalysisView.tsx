import React, { useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Clock3,
  Database,
  Dices,
  Eye,
  Filter,
  Grid,
  Loader2,
  Network,
  Printer,
  ShieldCheck,
  TrendingUp,
  X,
} from 'lucide-react';
import type { AnalyzedEvent, AssetConfig, LabelStatus, OntologyChainResponse } from '../types/security';
import { secopsFetch } from '../lib/api-client';
import {
  enrichEvents,
  formatTimestamp,
  labelBadgeClass,
  severityLabel,
} from '../lib/eventEnrichment';
import { buildRiskExplanation, type RiskExplanation } from '../lib/riskExplainer';
import { OrgRiskScoreCard } from './OrgRiskScoreCard';
import { RiskReportView } from './RiskReportView';
import { XaiEvidenceDrawer } from './XaiEvidenceDrawer';

export interface SpecEngineOption {
  saturationK?: number;
  halfLifeHours?: number;
  baseScores?: Record<string, number>;
  assetCriticality?: Record<string, number>;
}

interface LogAnalysisViewProps {
  events: AnalyzedEvent[];
  assets: AssetConfig[];
  labelOverrides: Record<string, LabelStatus>;
  onPromoteGold: (eventId: string) => void;
  onNavigateToLabeling: () => void;
  /** [F04] ATT&CK 히트맵 딥링크 — 지정 시 공격 흐름/이벤트별 히트맵 이동 버튼 노출 */
  onOpenHeatmap?: (techniqueId: string) => void;
  /** 데모 모드 전용: 샘플 공격 캠페인(킬체인·집중 공격 포함) 생성. 미지정 시 버튼 미노출 */
  onSeedSampleEvents?: () => void;
  /** 명세 엔진 설정 — 지정 시 대시보드와 동일한 Risk/XAI 산출 방식 사용 */
  engine?: SpecEngineOption;
}

const LABEL_FILTERS: Array<'ALL' | LabelStatus> = [
  'ALL',
  'GOLD',
  'AI_PRELABELED',
  'BENIGN',
  'PENDING',
  // [F04] 근거 없는 미분류 이벤트의 검토 상태 — 검토 목록 필터에 노출한다.
  'UNKNOWN',
];

const LABEL_RANK: Record<LabelStatus, number> = {
  GOLD: 4,
  AI_PRELABELED: 3,
  PENDING: 2,
  BENIGN: 1,
  // UNKNOWN은 검토 대상이므로 BENIGN보다 위에 둔다(위험도 점수와 무관한 검토 큐).
  UNKNOWN: 1.5,
};

interface TimeBucket {
  key: string;
  /** 전체 라벨(MM-DD HH:00) — 바(title) 툴팁용 */
  label: string;
  /** [P1] X축 짧은 라벨(HH:00) — hideOverlap과 함께 사용 */
  hourLabel: string;
  /** [P1] 새 날짜의 첫 버킷 여부 — 날짜 경계 구분선 렌더링용 */
  isDayStart: boolean;
  total: number;
  riskSum: number;
}

interface PortStat {
  port: number;
  count: number;
  riskSum: number;
  attackCount: number;
}

interface AttackFlow {
  id: string;
  /** 이 흐름의 대표(최고 위험) 이벤트 ID — XAI 드로어 진입점 */
  eventId: string;
  srcIp: string;
  assetName: string;
  port: number;
  attackId: string;
  attackType: string;
  capecId: string;
  cweId: string;
  labelStatus: LabelStatus;
  maxRisk: number;
  count: number;
}

export const LogAnalysisView: React.FC<LogAnalysisViewProps> = ({
  events,
  assets,
  labelOverrides,
  onPromoteGold,
  onNavigateToLabeling,
  onOpenHeatmap,
  onSeedSampleEvents,
  engine,
}) => {
  const [labelFilter, setLabelFilter] = useState<'ALL' | LabelStatus>('ALL');
  const [xaiEventId, setXaiEventId] = useState<string | null>(null);
  const [reportOpen, setReportOpen] = useState(false);
  // [통합 파이프라인] 온톨로지 기반 5단계 공격 체인 패널 — 흐름별 대표 이벤트로 조회.
  const [chainEventId, setChainEventId] = useState<string | null>(null);
  const [chainData, setChainData] = useState<OntologyChainResponse | null>(null);
  const [chainLoading, setChainLoading] = useState(false);
  const [chainError, setChainError] = useState<string | null>(null);

  /** 온톨로지 5단계 체인 조회 — 실패해도 화면을 막지 않고 패널内に 오류를 표시한다. */
  const openOntologyChain = async (eventId: string) => {
    setChainEventId(eventId);
    setChainLoading(true);
    setChainError(null);
    setChainData(null);
    try {
      const data = await secopsFetch<OntologyChainResponse>(
        `/api/v1/ontology/chain/${encodeURIComponent(eventId)}`,
        {},
        { timeoutMs: 10_000 }
      );
      setChainData(data);
    } catch (err) {
      setChainError((err as Error).message || '공격 체인을 불러오지 못했습니다.');
    } finally {
      setChainLoading(false);
    }
  };

  const closeOntologyChain = () => {
    setChainEventId(null);
    setChainData(null);
    setChainError(null);
  };

  const enriched = useMemo(
    () => enrichEvents(events, assets, labelOverrides),
    [events, assets, labelOverrides]
  );

  const specOptions = engine
    ? {
        halfLifeHours: engine.halfLifeHours,
        baseScores: engine.baseScores,
        // assetClampMin/Max는 riskScore.ts 전역 상수(0.8~1.5)가 기본값으로 적용된다.
        assetCriticality: engine.assetCriticality,
      }
    : undefined;

  const xaiExplanation = useMemo<RiskExplanation | null>(() => {
    if (!xaiEventId) return null;
    const event = enriched.find((item) => item.id === xaiEventId);
    return event ? buildRiskExplanation(event, new Date(), specOptions) : null;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [xaiEventId, enriched, engine]);

  const filtered = useMemo(
    () => (labelFilter === 'ALL' ? enriched : enriched.filter((event) => event.labelStatus === labelFilter)),
    [enriched, labelFilter]
  );

  const labelCounts = useMemo(() => {
    const counts: Record<'ALL' | LabelStatus, number> = {
      ALL: enriched.length,
      GOLD: 0,
      AI_PRELABELED: 0,
      BENIGN: 0,
      PENDING: 0,
      UNKNOWN: 0,
    };
    for (const event of enriched) counts[event.labelStatus] += 1;
    return counts;
  }, [enriched]);

  const timeSeries = useMemo<TimeBucket[]>(() => {
    const buckets = new Map<string, TimeBucket>();
    for (const event of enriched) {
      const date = new Date(event.timestamp);
      if (Number.isNaN(date.getTime())) continue;
      const key = date.toISOString().slice(0, 13);
      const bucket = buckets.get(key) ?? {
        key,
        label: `${key.slice(5, 10)} ${key.slice(11, 13)}:00`,
        hourLabel: `${key.slice(11, 13)}:00`,
        isDayStart: false,
        total: 0,
        riskSum: 0,
      };
      bucket.total += 1;
      bucket.riskSum += event.riskScore;
      buckets.set(key, bucket);
    }
    const ordered = Array.from(buckets.values()).sort((a, b) => a.key.localeCompare(b.key));
    // [P1] 날짜 경계 마킹 — X축 라벨은 HH:mm만 남기고 날짜 문맥은 구분선/툴팁으로 보완한다.
    return ordered.map((bucket, index) => ({
      ...bucket,
      isDayStart: index > 0 && ordered[index - 1].key.slice(0, 10) !== bucket.key.slice(0, 10),
    }));
  }, [enriched]);

  const portStats = useMemo<PortStat[]>(() => {
    const buckets = new Map<number, PortStat>();
    for (const event of enriched) {
      const bucket = buckets.get(event.dstPort) ?? {
        port: event.dstPort,
        count: 0,
        riskSum: 0,
        attackCount: 0,
      };
      bucket.count += 1;
      bucket.riskSum += event.riskScore;
      if (event.attackId) bucket.attackCount += 1;
      buckets.set(event.dstPort, bucket);
    }
    return Array.from(buckets.values()).sort((a, b) => b.count - a.count || a.port - b.port);
  }, [enriched]);

  const flows = useMemo<AttackFlow[]>(() => {
    const grouped = new Map<string, AttackFlow>();
    for (const event of enriched) {
      if (!event.attackId || event.labelStatus === 'BENIGN') continue;
      const key = `${event.srcIp}|${event.dstAsset.assetId}|${event.dstPort}|${event.attackId}|${event.capecId}`;
      const current = grouped.get(key);
      if (!current) {
        grouped.set(key, {
          id: key,
          eventId: event.id,
          srcIp: event.srcIp,
          assetName: event.dstAsset.name,
          port: event.dstPort,
          attackId: event.attackId,
          attackType: event.attackType,
          capecId: event.capecId,
          cweId: event.cweId,
          labelStatus: event.labelStatus,
          maxRisk: event.riskScore,
          count: 1,
        });
      } else {
        current.count += 1;
        if (event.riskScore > current.maxRisk) {
          current.maxRisk = event.riskScore;
          current.eventId = event.id;
        }
        if (LABEL_RANK[event.labelStatus] > LABEL_RANK[current.labelStatus]) {
          current.labelStatus = event.labelStatus;
        }
      }
    }
    return Array.from(grouped.values())
      .sort((a, b) => b.maxRisk - a.maxRisk || b.count - a.count)
      .slice(0, 6);
  }, [enriched]);

  const maxBucket = Math.max(1, ...timeSeries.map((bucket) => bucket.total));
  const maxPort = Math.max(1, ...portStats.map((stat) => stat.count));
  const maxRisk = Math.max(0, ...enriched.map((event) => event.riskScore));
  const goldCount = labelCounts.GOLD;
  const tacticCount = new Set(enriched.map((event) => event.tacticId).filter(Boolean)).size;

  return (
    <div className="space-y-4">
      <section className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            로그 분석 &amp; 공격 흐름
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            수집 로그를 자산 중요도로 가중하고, 조직 위험도 지수·시계열·포트·5단계 공격 흐름·라벨 상태·XAI 근거를 함께 분석합니다.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {onSeedSampleEvents && (
            <button
              type="button"
              onClick={onSeedSampleEvents}
              title="다단계 킬체인·집중 공격을 포함한 샘플 이벤트 24건을 생성합니다 (데모 전용)"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Dices className="h-3.5 w-3.5" />
              데모 이벤트 생성
            </button>
          )}
          <button
            type="button"
            onClick={() => setReportOpen(true)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-blue-300 bg-white px-3 py-1.5 text-xs font-semibold text-blue-700 hover:bg-blue-50 dark:border-blue-800 dark:bg-slate-900 dark:text-blue-300 dark:hover:bg-blue-950/40"
          >
            <Printer className="h-3.5 w-3.5" />
            리포트 출력 (PDF)
          </button>
          <button
            type="button"
            onClick={onNavigateToLabeling}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"
          >
            <Database className="h-3.5 w-3.5" />
            데이터 라벨링 &amp; 지식 DB
          </button>
        </div>
      </section>

      <OrgRiskScoreCard
        events={enriched}
        saturationK={engine?.saturationK}
        engine={specOptions}
      />

      <section className="grid grid-cols-2 divide-y divide-slate-200 rounded-lg border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
        {[
          { label: '분석 이벤트', value: `${enriched.length}건`, sub: `필터 ${filtered.length}건`, icon: Activity, tone: 'text-slate-900 dark:text-slate-100' },
          { label: 'GOLD 라벨', value: `${goldCount}건`, sub: '지식 DB 적재 후보', icon: ShieldCheck, tone: 'text-emerald-700 dark:text-emerald-400' },
          { label: '최고 위험도', value: maxRisk.toFixed(1), sub: '자산 가중 반영', icon: TrendingUp, tone: 'text-red-700 dark:text-red-400' },
          { label: '탐지 전술', value: `${tacticCount}개`, sub: `공격 흐름 ${flows.length}건`, icon: Network, tone: 'text-blue-700 dark:text-blue-400' },
        ].map((metric) => {
          const Icon = metric.icon;
          return (
            <div key={metric.label} className="space-y-1 p-4">
              <div className="flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400">
                <Icon className="h-3.5 w-3.5" />
                {metric.label}
              </div>
              <div className={`font-mono text-2xl font-semibold tabular-nums ${metric.tone}`}>
                {metric.value}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">{metric.sub}</div>
            </div>
          );
        })}
      </section>

      <section className="grid grid-cols-1 gap-4 xl:grid-cols-5">
        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900 xl:col-span-3">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">시간대별 시계열 추이</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">1시간 버킷 · 이벤트 수</p>
            </div>
            <Clock3 className="h-4 w-4 text-slate-400" />
          </div>
          <div className="flex h-40 items-end gap-2 overflow-x-auto border-b border-slate-200 pb-1 dark:border-slate-800">
            {(() => {
              // [P1] hideOverlap — X축 라벨은 최대 8개까지만 노출(버킷 수에 따라 간격 축소).
              const labelStep = Math.max(1, Math.ceil(timeSeries.length / 8));
              return timeSeries.map((bucket, index) => {
                const height = Math.max(10, Math.round((bucket.total / maxBucket) * 130));
                const avgRisk = bucket.total ? bucket.riskSum / bucket.total : 0;
                const showLabel = index % labelStep === 0;
                return (
                  <div
                    key={bucket.key}
                    className={`flex min-w-[44px] flex-1 flex-col items-center justify-end gap-1 ${
                      bucket.isDayStart ? 'border-l border-slate-200 pl-1.5 dark:border-slate-700' : ''
                    }`}
                  >
                    <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                      {bucket.total}
                    </span>
                    <div
                      className="w-full rounded-t bg-blue-500/80 transition-all hover:bg-blue-600 dark:bg-blue-400/70 dark:hover:bg-blue-300"
                      style={{ height }}
                      title={`${bucket.label} · ${bucket.total}건 · 평균 위험 ${avgRisk.toFixed(1)}`}
                    />
                    {/* [P1] X축은 HH:mm(버킷 시간)만 표시 — 전체 MM-DD HH:00는 title 툴팁 제공 */}
                    <span className="whitespace-nowrap font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                      {showLabel ? (index === 0 ? bucket.label : bucket.hourLabel) : ''}
                    </span>
                  </div>
                );
              });
            })()}
            {timeSeries.length === 0 && (
              <div className="pb-6 text-xs text-slate-500 dark:text-slate-400">시계열로 표시할 이벤트가 없습니다.</div>
            )}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900 xl:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">목적지 포트 분포</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">443 · 5432 · 8080 · 22 포함</p>
            </div>
            <Network className="h-4 w-4 text-slate-400" />
          </div>
          <div className="space-y-2.5">
            {portStats.map((stat) => (
              <div key={stat.port} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono text-slate-700 dark:text-slate-300">:{stat.port}</span>
                  <span className="tabular-nums text-slate-500 dark:text-slate-400">
                    {stat.count}건 · 평균 {(stat.riskSum / stat.count).toFixed(1)}
                  </span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                  <div
                    className="h-full rounded-full bg-cyan-500 dark:bg-cyan-400"
                    style={{ width: `${Math.max(6, (stat.count / maxPort) * 100)}%` }}
                  />
                </div>
              </div>
            ))}
            {portStats.length === 0 && (
              <div className="text-xs text-slate-500 dark:text-slate-400">포트 정보가 없습니다.</div>
            )}
          </div>
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">5단계 공격 흐름</h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Src IP → Dst Asset:Port → ATT&amp;CK → CAPEC → CWE
            </p>
          </div>
          <Activity className="h-4 w-4 text-slate-400" />
        </div>

        {/* [통합 파이프라인] 온톨로지 5단계 공격 체인 패널 — 선택한 흐름의 대표 이벤트 기준 */}
        {chainEventId && (
          <div
            className="mb-3 rounded-lg border border-emerald-200 bg-emerald-50/40 p-3 dark:border-emerald-900/60 dark:bg-emerald-950/20"
            aria-label="온톨로지 5단계 공격 체인"
          >
            <div className="mb-2 flex items-center justify-between gap-2">
              <div className="min-w-0 text-xs font-semibold text-emerald-900 dark:text-emerald-200">
                온톨로지 5단계 공격 체인
                <span className="ml-1.5 font-mono font-normal text-emerald-700/80 dark:text-emerald-300/80">
                  {chainEventId}
                </span>
              </div>
              <button
                type="button"
                onClick={closeOntologyChain}
                aria-label="체인 패널 닫기"
                className="shrink-0 rounded p-1 text-emerald-700 hover:bg-emerald-100 dark:text-emerald-300 dark:hover:bg-emerald-900/40"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            {chainLoading && (
              <div className="flex items-center gap-2 text-xs text-emerald-700 dark:text-emerald-300" role="status">
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                온톨로지 체인을 조회하는 중…
              </div>
            )}
            {!chainLoading && chainError && (
              <p className="text-xs text-red-700 dark:text-red-400">{chainError}</p>
            )}
            {!chainLoading && chainData && (
              <div className="space-y-2">
                <div className="flex flex-wrap items-stretch gap-1">
                  {chainData.chain.map((step, index, steps) => (
                    <React.Fragment key={step.kind}>
                      <div className="min-w-[150px] flex-1 rounded border border-emerald-200 bg-white p-2 dark:border-emerald-800 dark:bg-slate-900">
                        <div className="text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                          {step.step}. {step.labelKo}
                        </div>
                        <div className="mt-0.5 break-all font-mono text-xs font-medium text-slate-800 dark:text-slate-200">
                          {step.value}
                        </div>
                        <div className="mt-0.5 text-[10px] leading-tight text-slate-500 dark:text-slate-400">
                          {step.detailKo}
                        </div>
                      </div>
                      {index < steps.length - 1 && (
                        <ArrowRight className="h-3 w-3 shrink-0 self-center text-emerald-500" />
                      )}
                    </React.Fragment>
                  ))}
                </div>
                <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                  {chainData.capec.map((item) => (
                    <span
                      key={item.id}
                      title={item.nameKo}
                      className="rounded-full border border-slate-200 bg-white px-1.5 py-px font-mono text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
                    >
                      {item.id}
                    </span>
                  ))}
                  {chainData.cve.map((item) => (
                    <span
                      key={item.id}
                      title={item.title}
                      className="rounded-full border border-amber-200 bg-amber-50 px-1.5 py-px font-mono text-amber-700 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-300"
                    >
                      {item.id}
                    </span>
                  ))}
                  <span className="rounded-full border border-slate-200 bg-white px-1.5 py-px text-slate-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400">
                    STIX {chainData.stix.specVersion} 개체 {chainData.stix.objects.length}건
                  </span>
                </div>
              </div>
            )}
          </div>
        )}

        <div className="flex gap-3 overflow-x-auto pb-1">
          {flows.map((flow) => {
            const severity = severityLabel(flow.maxRisk);
            return (
              <article
                key={flow.id}
                className="min-w-[520px] flex-1 rounded-lg border border-slate-200 p-3 dark:border-slate-800"
              >
                <header className="mb-2 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {flow.attackType}
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      {flow.count}건 · 최고 위험 {flow.maxRisk.toFixed(1)}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <span className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${severity.className}`}>
                      {severity.label}
                    </span>
                    <span className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${labelBadgeClass(flow.labelStatus)}`}>
                      {flow.labelStatus}
                    </span>
                    <button
                      type="button"
                      onClick={() => setXaiEventId(flow.eventId)}
                      title="이 흐름 대표 이벤트의 XAI 근거 보기"
                      className="inline-flex items-center gap-1 rounded border border-blue-200 px-1.5 py-0.5 text-xs font-semibold text-blue-700 transition-colors hover:bg-blue-50 dark:border-blue-800 dark:text-blue-300 dark:hover:bg-blue-950/40"
                    >
                      <Eye className="h-3 w-3" />
                      XAI
                    </button>
                    {/* [통합 파이프라인] 온톨로지 5단계 공격 체인(IP→자산→사용자→ATT&CK→CWE) */}
                    <button
                      type="button"
                      onClick={() => void openOntologyChain(flow.eventId)}
                      title="온톨로지 기반 5단계 공격 체인 보기"
                      className="inline-flex items-center gap-1 rounded border border-emerald-200 px-1.5 py-0.5 text-xs font-semibold text-emerald-700 transition-colors hover:bg-emerald-50 dark:border-emerald-800 dark:text-emerald-300 dark:hover:bg-emerald-950/40"
                    >
                      <ShieldCheck className="h-3 w-3" />
                      체인
                    </button>
                    {onOpenHeatmap && flow.attackId && (
                      <button
                        type="button"
                        onClick={() => onOpenHeatmap(flow.attackId)}
                        title="ATT&CK 히트맵에서 이 전술 보기"
                        className="inline-flex items-center gap-1 rounded border border-indigo-200 px-1.5 py-0.5 text-xs font-semibold text-indigo-700 transition-colors hover:bg-indigo-50 dark:border-indigo-800 dark:text-indigo-300 dark:hover:bg-indigo-950/40"
                      >
                        <Grid className="h-3 w-3" />
                        히트맵
                      </button>
                    )}
                  </div>
                </header>
                <div className="flex items-stretch gap-1">
                  {[
                    { label: '출발지 IP', value: flow.srcIp },
                    { label: '목적지 자산:포트', value: `${flow.assetName}:${flow.port}` },
                    { label: 'ATT&CK', value: flow.attackId },
                    { label: 'CAPEC', value: flow.capecId || '-' },
                    { label: 'CWE', value: flow.cweId || '-' },
                  ].map((step, index, steps) => (
                    <React.Fragment key={step.label}>
                      <div className="min-w-0 flex-1 rounded border border-slate-200 bg-slate-50 p-2 dark:border-slate-700 dark:bg-slate-800/60">
                        <div className="text-xs text-slate-500 dark:text-slate-400">{step.label}</div>
                        <div className="mt-0.5 break-all font-mono text-xs font-medium text-slate-800 dark:text-slate-200">
                          {step.value}
                        </div>
                      </div>
                      {index < steps.length - 1 && (
                        <ArrowRight className="h-3 w-3 shrink-0 self-center text-slate-400" />
                      )}
                    </React.Fragment>
                  ))}
                </div>
              </article>
            );
          })}
          {flows.length === 0 && (
            <div className="text-xs text-slate-500 dark:text-slate-400">공격 매핑이 있는 흐름이 없습니다.</div>
          )}
        </div>
      </section>

      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-2 border-b border-slate-200 p-4 dark:border-slate-800 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">수집 로그 &amp; 데이터 라벨</h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              각 이벤트에 공격 유형과 라벨 상태를 적용했습니다. Gold 확정 시 지식 DB로 축적됩니다.
            </p>
          </div>
          <div className="flex items-center gap-1 overflow-x-auto">
            <Filter className="mr-1 h-3.5 w-3.5 shrink-0 text-slate-400" />
            {LABEL_FILTERS.map((filter) => (
              <button
                key={filter}
                type="button"
                onClick={() => setLabelFilter(filter)}
                className={`whitespace-nowrap rounded px-2 py-1 text-xs font-semibold ${
                  labelFilter === filter
                    ? 'bg-blue-600 text-white'
                    : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700'
                }`}
              >
                {filter} {labelCounts[filter]}
              </button>
            ))}
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[980px] text-left text-xs">
            <thead className="bg-slate-50 text-xs uppercase tracking-wide text-slate-500 dark:bg-slate-800/60 dark:text-slate-400">
              <tr>
                <th className="px-3 py-2 font-semibold">시간</th>
                <th className="px-3 py-2 font-semibold">출발지</th>
                <th className="px-3 py-2 font-semibold">자산:포트</th>
                <th className="px-3 py-2 font-semibold">공격 유형</th>
                <th className="px-3 py-2 font-semibold">ATT&amp;CK / CAPEC / CWE</th>
                <th className="px-3 py-2 font-semibold">라벨</th>
                <th className="px-3 py-2 text-right font-semibold">위험도</th>
                <th className="px-3 py-2 text-right font-semibold">액션</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {filtered.map((event) => {
                const severity = severityLabel(event.riskScore);
                return (
                  <tr key={event.id} className="align-top hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-slate-500 dark:text-slate-400">
                      {formatTimestamp(event.timestamp)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-slate-700 dark:text-slate-300">
                      {event.srcIp}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                        {event.dstAsset.name}
                      </div>
                      <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        :{event.dstPort} · {event.assetWeight.toFixed(2)}x
                      </div>
                    </td>
                    <td className="max-w-[260px] px-3 py-2">
                      <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                        {event.attackType}
                      </div>
                      <code className="mt-0.5 block truncate text-xs text-slate-500 dark:text-slate-400" title={event.rawLogMasked}>
                        {event.rawLogMasked}
                      </code>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-xs text-slate-600 dark:text-slate-300">
                      {event.attackId || '-'} / {event.capecId || '-'} / {event.cweId || '-'}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <span className={`inline-flex rounded border px-1.5 py-0.5 text-xs font-semibold ${labelBadgeClass(event.labelStatus)}`}>
                        {event.labelStatus}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-right">
                      <span className={`inline-flex rounded border px-1.5 py-0.5 font-mono text-xs font-semibold tabular-nums ${severity.className}`}>
                        {event.riskScore.toFixed(1)}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-right">
                      {onOpenHeatmap && event.attackId && (
                        <button
                          type="button"
                          onClick={() => onOpenHeatmap(event.attackId)}
                          title="ATT&CK 히트맵에서 이 전술 보기"
                          className="mr-1 rounded border border-indigo-200 px-2 py-1 text-xs font-semibold text-indigo-700 transition-colors hover:bg-indigo-50 dark:border-indigo-800 dark:text-indigo-300 dark:hover:bg-indigo-950/40"
                        >
                          히트맵
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => setXaiEventId(event.id)}
                        className="mr-1 rounded border border-blue-200 px-2 py-1 text-xs font-semibold text-blue-700 transition-colors hover:bg-blue-50 dark:border-blue-800 dark:text-blue-300 dark:hover:bg-blue-950/40"
                      >
                        XAI 근거
                      </button>
                      <button
                        type="button"
                        disabled={event.labelStatus === 'GOLD' || event.labelStatus === 'BENIGN'}
                        onClick={() => onPromoteGold(event.id)}
                        className="rounded bg-emerald-600 px-2 py-1 text-xs font-semibold text-white hover:bg-emerald-700 disabled:cursor-not-allowed disabled:bg-slate-200 disabled:text-slate-400 dark:disabled:bg-slate-800"
                      >
                        {event.labelStatus === 'GOLD' ? 'GOLD' : 'Gold 확정'}
                      </button>
                    </td>
                  </tr>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-3 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
                    선택한 라벨에 해당하는 이벤트가 없습니다.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      <XaiEvidenceDrawer
        open={xaiEventId !== null && xaiExplanation !== null}
        explanation={xaiExplanation}
        onClose={() => setXaiEventId(null)}
      />

      <RiskReportView
        open={reportOpen}
        enriched={enriched}
        rawEvents={events}
        onClose={() => setReportOpen(false)}
        engine={engine}
      />
    </div>
  );
};
