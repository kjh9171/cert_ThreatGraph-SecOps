import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Database,
  GitBranch,
  Grid,
  Moon,
  Shield,
  ShieldAlert,
  Sun,
  CheckCircle2,
  AlertTriangle,
  X,
} from 'lucide-react';
import {
  ATTACK_TECHNIQUES,
  DEFAULT_LOG_COLLECTORS,
  INITIAL_BATCHES,
  INITIAL_EVENTS,
  MONITORED_ASSETS,
  computeKillChains,
} from './data/knowledgeBase';
import type {
  AnalyzedEvent,
  AttackTechnique,
  LogCollectionBatch,
  LogCollectorConfig,
  ThreatModelResult,
} from './types/security';
import { AttackNavigator } from './components/AttackNavigator';
import { OntologyExplorer } from './components/OntologyExplorer';
import { ThreatModelingView } from './components/ThreatModelingView';
import { DetectionKillChainView } from './components/DetectionKillChainView';
import { LogCollectionView } from './components/LogCollectionView';

type ActiveSection = 'navigator' | 'log-collection' | 'detection' | 'threat-model' | 'ontology';

const NAV_ITEMS: { id: ActiveSection; label: string; sub: string; icon: React.FC<{ className?: string }> }[] = [
  { id: 'navigator', label: 'ATT&CK 히트맵', sub: 'Navigator 매트릭스', icon: Grid },
  { id: 'log-collection', label: '로그 수집 설정', sub: '에이전트 · 경로 · 파이프라인', icon: Database },
  { id: 'detection', label: '킬체인 탐지 관제', sub: 'Sigma · LLM · 오탐억제', icon: Activity },
  { id: 'threat-model', label: '위협 모델링', sub: 'DevSecOps 게이트', icon: Shield },
  { id: 'ontology', label: '온톨로지 & STIX', sub: 'CAPEC · CWE · CVE', icon: GitBranch },
];

export default function App() {
  const [activeSection, setActiveSection] = useState<ActiveSection>('navigator');
  const [isDark, setIsDark] = useState(false);

  const [techniques, setTechniques] = useState<AttackTechnique[]>(ATTACK_TECHNIQUES);
  const [collectors, setCollectors] = useState<LogCollectorConfig[]>(DEFAULT_LOG_COLLECTORS);
  const [events, setEvents] = useState<AnalyzedEvent[]>(INITIAL_EVENTS);
  const [batches, setBatches] = useState<LogCollectionBatch[]>(INITIAL_BATCHES);
  const [threatModel, setThreatModel] = useState<ThreatModelResult | null>(null);
  const [inferringId, setInferringId] = useState<string | null>(null);
  const [toast, setToast] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [isDark]);

  const killChains = useMemo(() => computeKillChains(events), [events]);

  const metrics = useMemo(() => {
    const activeEvents = events.filter((e) => !e.suppressedAsNoise);
    const suppressedEvents = events.filter((e) => e.suppressedAsNoise);
    const maxChainScore = killChains[0]?.compositeScore ?? 0;

    const mappedCount = techniques.filter((t) => t.capecIds.length > 0).length;
    const mappingCoveragePct = Math.round((mappedCount / techniques.length) * 100);

    const officialCount = techniques.filter((t) => t.mappingStatus === 'official').length;
    const llmCount = techniques.filter((t) => t.mappingStatus === 'llm-inferred').length;

    return {
      activeEventsCount: activeEvents.length,
      suppressedCount: suppressedEvents.length,
      killChainCount: killChains.length,
      maxChainScore,
      mappingCoveragePct,
      officialCount,
      llmCount,
      monitoredAssetsCount: MONITORED_ASSETS.length,
    };
  }, [events, killChains, techniques]);

  const handleInferMapping = async (techniqueId: string) => {
    setInferringId(techniqueId);
    setToast(null);
    try {
      const resp = await fetch('/api/infer-mapping', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ techniqueId }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'CAPEC 추론 보완에 실패했습니다.');
      }

      const candidates = (data.candidates ?? []) as Array<{
        capecId: string;
        confidence: number;
        rationaleKo: string;
      }>;
      const inferredIds = candidates.map((c) => c.capecId);
      const topConfidence = candidates[0]?.confidence ?? 87;

      setTechniques((prev) =>
        prev.map((t) =>
          t.id === techniqueId
            ? {
                ...t,
                mappingStatus: 'llm-inferred',
                capecIds: Array.from(new Set([...t.capecIds, ...inferredIds])),
                inferredConfidence: topConfidence,
                mappingNoteKo: data.bridgeSummaryKo || candidates[0]?.rationaleKo,
              }
            : t
        )
      );

      setToast({
        type: 'success',
        message: `${techniqueId} 매핑 공백을 Gemini 추론으로 ${inferredIds.join(', ')}에 연결했습니다 (${topConfidence}% 신뢰도).`,
      });
    } catch (err) {
      setToast({
        type: 'error',
        message: (err as Error).message,
      });
    } finally {
      setInferringId(null);
    }
  };

  const handleAddAnalyzedBatch = (newEvents: AnalyzedEvent[], batch: LogCollectionBatch) => {
    setEvents((prev) => [...newEvents, ...prev]);
    setBatches((prev) => [batch, ...prev]);
    const activeAdded = newEvents.filter((e) => !e.suppressedAsNoise).length;
    const suppressedAdded = newEvents.filter((e) => e.suppressedAsNoise).length;
    setToast({
      type: 'success',
      message: `[${batch.name}] ${newEvents.length}건 정규화 완료 (활성 경보 ${activeAdded}건 · 노이즈 억제 ${suppressedAdded}건 · 장비군: ${batch.deviceCategories.join(', ')})`,
    });
  };

  const currentNav = NAV_ITEMS.find((n) => n.id === activeSection) ?? NAV_ITEMS[0];

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Sidebar */}
      <aside className="hidden lg:flex lg:w-[248px] lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="h-14 px-5 flex items-center border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-blue-600 shrink-0" />
            <span className="font-semibold text-sm tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap">
              ThreatGraph SecOps
            </span>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveSection(item.id)}
                className={`w-full text-left px-3 py-2.5 rounded-lg flex items-start gap-3 transition-colors ${
                  isActive
                    ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Icon className="w-4 h-4 mt-0.5 shrink-0" />
                <div className="min-w-0">
                  <div className="text-xs font-semibold whitespace-nowrap">{item.label}</div>
                  <div className="text-[11px] opacity-80 truncate">{item.sub}</div>
                </div>
              </button>
            );
          })}
        </nav>

        {/* Monitored Assets Summary */}
        <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
          <div className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
            관제 자산 중요도 가중치
          </div>
          <div className="space-y-1.5">
            {MONITORED_ASSETS.slice(0, 4).map((asset) => (
              <div
                key={asset.id}
                className="flex items-center justify-between text-[11px] text-slate-700 dark:text-slate-300"
              >
                <span className="truncate font-mono">{asset.name}</span>
                <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400 shrink-0">
                  {asset.criticalityWeight.toFixed(2)}x
                </span>
              </div>
            ))}
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-[248px] flex flex-col min-w-0">
        {/* Top Bar Contract */}
        <header className="h-14 sticky top-0 z-20 px-4 lg:px-6 flex items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 backdrop-blur-sm">
          <div className="flex items-center gap-3 min-w-0">
            <span className="lg:hidden font-semibold text-sm whitespace-nowrap">
              ThreatGraph SecOps
            </span>
            <span className="text-xs text-slate-400 hidden lg:inline">/</span>
            <span className="text-xs font-medium text-slate-700 dark:text-slate-200 truncate">
              {currentNav.label}
            </span>
            <span className="text-xs text-slate-400 hidden sm:inline">·</span>
            <span className="text-xs text-slate-500 dark:text-slate-400 hidden sm:inline truncate">
              ATT&amp;CK v16 × CAPEC v3.9 × STIX 2.1
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setIsDark((d) => !d)}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              aria-label="테마 전환"
            >
              {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            <button
              type="button"
              onClick={() => setActiveSection('threat-model')}
              className="px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
            >
              새 위협 모델링
            </button>
          </div>
        </header>

        {/* Mobile Navigation Strip */}
        <div className="lg:hidden px-4 py-2 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex items-center gap-1 overflow-x-auto">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setActiveSection(item.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md whitespace-nowrap shrink-0 ${
                activeSection === item.id
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-600 dark:text-slate-300 bg-slate-100 dark:bg-slate-800'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        {/* Main Viewport */}
        <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto space-y-5">
          {/* Feedback Notification */}
          {toast && (
            <div
              className={`px-4 py-2.5 rounded-lg border text-xs flex items-center justify-between gap-3 ${
                toast.type === 'success'
                  ? 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-300'
                  : 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-800 text-red-800 dark:text-red-300'
              }`}
            >
              <div className="flex items-center gap-2">
                {toast.type === 'success' ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                )}
                <span>{toast.message}</span>
              </div>
              <button type="button" onClick={() => setToast(null)} className="opacity-70 hover:opacity-100">
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          {/* Top 4-Column KPI Strip (single elevation, hairline grid, tabular numerals) */}
          <div className="grid grid-cols-2 lg:grid-cols-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">활성 킬체인 경보</div>
              <div className="flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-red-700 dark:text-red-400">
                  {metrics.killChainCount}건
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  / 억제 노이즈 {metrics.suppressedCount}건
                </span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                단일 이벤트 억제 · 연쇄 체인만 경보
              </div>
            </div>

            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">실시간 최고 킬체인 위협 점수</div>
              <div className="flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {metrics.maxChainScore}
                </span>
                <span className="text-xs font-mono text-slate-500 dark:text-slate-400">/ 100</span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                탐지 빈도 × 자산 중요도 가중치 반영
              </div>
            </div>

            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">ATT&amp;CK ↔ CAPEC 매핑 커버리지</div>
              <div className="flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-blue-700 dark:text-blue-400">
                  {metrics.mappingCoveragePct}%
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  공식 {metrics.officialCount} · AI보완 {metrics.llmCount}
                </span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                매핑 공백 구간 Gemini 유사도 추론 보완
              </div>
            </div>

            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-500 dark:text-slate-400">위협 모델링 &amp; DevSecOps 상태</div>
              <div className="flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  {threatModel ? `${threatModel.threats.length}건` : '대기'}
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  {threatModel ? `위험도 ${threatModel.overallRiskScore}점` : `자산 ${metrics.monitoredAssetsCount}개 관제`}
                </span>
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                설계 단계 CWE 차단 및 CI/CD 게이트 연계
              </div>
            </div>
          </div>

          {/* Active Workspace View */}
          {activeSection === 'navigator' && (
            <AttackNavigator
              techniques={techniques}
              events={events}
              batches={batches}
              threatModel={threatModel}
              onInferMapping={handleInferMapping}
              inferringId={inferringId}
              onNavigateToLogCollector={() => setActiveSection('log-collection')}
            />
          )}

          {activeSection === 'log-collection' && (
            <LogCollectionView
              collectors={collectors}
              batches={batches}
              events={events}
              onUpdateCollectors={setCollectors}
              onAddAnalyzedBatch={handleAddAnalyzedBatch}
              onNavigateToNavigator={() => setActiveSection('navigator')}
              onNavigateToKillChain={() => setActiveSection('detection')}
            />
          )}

          {activeSection === 'threat-model' && (
            <ThreatModelingView
              threatModel={threatModel}
              onModelGenerated={(result) => setThreatModel(result)}
              onNavigateToNavigator={() => setActiveSection('navigator')}
            />
          )}

          {activeSection === 'detection' && (
            <DetectionKillChainView
              events={events}
              batches={batches}
              killChains={killChains}
              onAddAnalyzedBatch={handleAddAnalyzedBatch}
              onNavigateToNavigator={() => setActiveSection('navigator')}
              onNavigateToLogConfig={() => setActiveSection('log-collection')}
            />
          )}

          {activeSection === 'ontology' && (
            <OntologyExplorer
              techniques={techniques}
              onInferMapping={handleInferMapping}
              inferringId={inferringId}
            />
          )}
        </main>
      </div>
    </div>
  );
}
