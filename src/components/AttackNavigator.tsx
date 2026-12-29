import React, { useEffect, useMemo, useState } from 'react';
import {
  Download,
  Sparkles,
  X,
  ShieldAlert,
  ArrowRight,
  CheckCircle2,
  AlertTriangle,
  HelpCircle,
  Upload,
} from 'lucide-react';
import {
  ATTACK_TACTICS,
  CAPEC_PATTERNS,
  CVE_RECORDS,
  CWE_WEAKNESSES,
  SIGMA_RULES,
} from '../data/knowledgeBase';
import type {
  AnalyzedEvent,
  AttackTechnique,
  DeviceCategory,
  LogCollectionBatch,
  ThreatModelResult,
} from '../types/security';

export type NavigatorLayerMode = 'detections' | 'threat-model' | 'mapping-coverage';

interface AttackNavigatorProps {
  techniques: AttackTechnique[];
  events: AnalyzedEvent[];
  batches: LogCollectionBatch[];
  threatModel: ThreatModelResult | null;
  onInferMapping: (techniqueId: string) => Promise<void>;
  inferringId: string | null;
  onNavigateToLogCollector: () => void;
  onNavigateToKnowledgeDb?: () => void;
  /** 선택 기법 이벤트를 위협 상세 분석으로 딥링크 */
  onOpenTechniqueAnalysis?: (techniqueId: string) => void;
  /** 선택 기법을 킬체인 관제로 딥링크 */
  onOpenTechniqueKillchain?: (techniqueId: string) => void;
}

const DEVICE_CATEGORY_OPTIONS: Array<'all' | DeviceCategory> = [
  'all',
  '단일 보안장비',
  'SIEM 장비',
  '네트워크 장비',
  '서버/클라우드',
  '데이터베이스',
];

export const AttackNavigator: React.FC<AttackNavigatorProps> = ({
  techniques,
  events,
  batches,
  threatModel,
  onInferMapping,
  inferringId,
  onNavigateToLogCollector,
  onNavigateToKnowledgeDb,
  onOpenTechniqueAnalysis,
  onOpenTechniqueKillchain,
}) => {
  const [layerMode, setLayerMode] = useState<NavigatorLayerMode>('detections');
  const [selectedTechId, setSelectedTechId] = useState<string>('T1190');
  const [deviceCategoryFilter, setDeviceCategoryFilter] = useState<'all' | DeviceCategory>('all');
  const [batchFilter, setBatchFilter] = useState<string>('all');
  const [periodStartFilter, setPeriodStartFilter] = useState<string>('');
  const [periodEndFilter, setPeriodEndFilter] = useState<string>('');

  // 딥링크: XAI 드로어에서 세션 스토리지에 지정한 기법을 마운트 시 선택
  useEffect(() => {
    const target = sessionStorage.getItem('highlightTechnique');
    if (!target) return;
    sessionStorage.removeItem('highlightTechnique');
    if (techniques.some((t) => t.id === target)) setSelectedTechId(target);
  }, [techniques]);

  const filteredEvents = useMemo(() => {
    const startMs = periodStartFilter ? Date.parse(periodStartFilter) : NaN;
    const endMs = periodEndFilter ? Date.parse(periodEndFilter) : NaN;

    return events.filter((evt) => {
      if (deviceCategoryFilter !== 'all' && evt.deviceCategory !== deviceCategoryFilter) return false;
      if (batchFilter !== 'all' && evt.ingestBatchId !== batchFilter) return false;
      const evtMs = Date.parse(evt.timestamp);
      if (!Number.isNaN(startMs) && evtMs < startMs) return false;
      if (!Number.isNaN(endMs) && evtMs > endMs) return false;
      return true;
    });
  }, [events, deviceCategoryFilter, batchFilter, periodStartFilter, periodEndFilter]);

  const activeEventsByTech = useMemo(() => {
    const map = new Map<
      string,
      { total: number; active: number; maxRisk: number; devices: Set<DeviceCategory> }
    >();
    for (const evt of filteredEvents) {
      const curr = map.get(evt.attackId) ?? {
        total: 0,
        active: 0,
        maxRisk: 0,
        devices: new Set<DeviceCategory>(),
      };
      curr.total += 1;
      if (!evt.suppressedAsNoise) {
        curr.active += 1;
      }
      curr.maxRisk = Math.max(curr.maxRisk, evt.assetRiskScore);
      curr.devices.add(evt.deviceCategory);
      map.set(evt.attackId, curr);
    }
    return map;
  }, [filteredEvents]);

  const threatModelByTech = useMemo(() => {
    const map = new Map<string, number>();
    if (!threatModel) return map;
    for (const item of threatModel.threats) {
      const prev = map.get(item.attackId) ?? 0;
      map.set(item.attackId, Math.max(prev, item.likelihoodScore));
    }
    return map;
  }, [threatModel]);

  const selectedTech = useMemo(
    () => techniques.find((t) => t.id === selectedTechId) ?? techniques[0],
    [techniques, selectedTechId]
  );

  const selectedTechEvents = useMemo(
    () => filteredEvents.filter((e) => e.attackId === selectedTech?.id),
    [filteredEvents, selectedTech]
  );

  const selectedTactic = useMemo(
    () => ATTACK_TACTICS.find((tac) => tac.id === selectedTech?.tacticId),
    [selectedTech]
  );

  const linkedCapecs = useMemo(() => {
    if (!selectedTech) return [];
    return CAPEC_PATTERNS.filter((c) => selectedTech.capecIds.includes(c.id));
  }, [selectedTech]);

  const linkedCwes = useMemo(() => {
    const ids = new Set(linkedCapecs.flatMap((c) => c.cweIds));
    return CWE_WEAKNESSES.filter((w) => ids.has(w.id));
  }, [linkedCapecs]);

  const linkedCves = useMemo(() => {
    const cweIds = new Set(linkedCwes.map((w) => w.id));
    return CVE_RECORDS.filter((v) => cweIds.has(v.cweId));
  }, [linkedCwes]);

  const linkedSigmas = useMemo(() => {
    if (!selectedTech) return [];
    return SIGMA_RULES.filter((s) => s.attackId === selectedTech.id);
  }, [selectedTech]);

  const exportNavigatorJson = () => {
    const layer = {
      name: `ThreatGraph SecOps - ${layerMode}`,
      versions: { attack: '16', navigator: '4.9.1', layer: '4.5' },
      domain: 'enterprise-attack',
      description: 'ATT&CK + CAPEC End-to-End Threat Governance Layer',
      techniques: techniques.map((t) => {
        const det = activeEventsByTech.get(t.id);
        const tm = threatModelByTech.get(t.id) ?? 0;
        const score =
          layerMode === 'detections'
            ? det?.active
              ? Math.round(det.maxRisk * 6)
              : 0
            : layerMode === 'threat-model'
            ? tm
            : t.mappingStatus === 'official'
            ? 100
            : t.mappingStatus === 'llm-inferred'
            ? t.inferredConfidence ?? 85
            : 10;

        return {
          techniqueID: t.id,
          tactic: ATTACK_TACTICS.find((tac) => tac.id === t.tacticId)?.shortName,
          score,
          color: score >= 75 ? '#dc2626' : score >= 40 ? '#d97706' : score > 0 ? '#2563eb' : '#e2e8f0',
          comment: `CAPEC: ${t.capecIds.join(', ') || 'Unmapped'} (${t.mappingStatus})`,
        };
      }),
    };

    const blob = new Blob([JSON.stringify(layer, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `attack-navigator-${layerMode}-layer.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const getCellPresentation = (tech: AttackTechnique) => {
    if (layerMode === 'detections') {
      const stats = activeEventsByTech.get(tech.id);
      if (!stats || stats.total === 0) {
        return {
          bg: 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800',
          accentText: 'text-slate-500 dark:text-slate-400',
          metricText: '0건',
        };
      }
      if (stats.active > 0 && stats.maxRisk >= 12) {
        return {
          bg: 'bg-red-50 dark:bg-red-950/40 border-red-300 dark:border-red-800/80',
          accentText: 'text-red-700 dark:text-red-300',
          metricText: `활성 ${stats.active}건 · ${stats.maxRisk}점`,
        };
      }
      if (stats.active > 0) {
        return {
          bg: 'bg-amber-50 dark:bg-amber-950/40 border-amber-300 dark:border-amber-800/80',
          accentText: 'text-amber-700 dark:text-amber-300',
          metricText: `활성 ${stats.active}건 · ${stats.maxRisk}점`,
        };
      }
      return {
        bg: 'bg-slate-100 dark:bg-slate-800/70 border-slate-300 dark:border-slate-700',
        accentText: 'text-slate-600 dark:text-slate-300',
        metricText: `억제 ${stats.total}건`,
      };
    }

    if (layerMode === 'threat-model') {
      const score = threatModelByTech.get(tech.id) ?? 0;
      if (score >= 75) {
        return {
          bg: 'bg-red-50 dark:bg-red-950/40 border-red-300 dark:border-red-800/80',
          accentText: 'text-red-700 dark:text-red-300',
          metricText: `노출 ${score}%`,
        };
      }
      if (score >= 40) {
        return {
          bg: 'bg-amber-50 dark:bg-amber-950/40 border-amber-300 dark:border-amber-800/80',
          accentText: 'text-amber-700 dark:text-amber-300',
          metricText: `노출 ${score}%`,
        };
      }
      if (score > 0) {
        return {
          bg: 'bg-blue-50 dark:bg-blue-950/40 border-blue-300 dark:border-blue-800/80',
          accentText: 'text-blue-700 dark:text-blue-300',
          metricText: `노출 ${score}%`,
        };
      }
      return {
        bg: 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800',
        accentText: 'text-slate-500 dark:text-slate-400',
        metricText: threatModel ? '해당 없음' : '모델 미실행',
      };
    }

    // mapping-coverage
    if (tech.mappingStatus === 'official') {
      return {
        bg: 'bg-emerald-50/70 dark:bg-emerald-950/30 border-emerald-300 dark:border-emerald-800/70',
        accentText: 'text-emerald-700 dark:text-emerald-300',
        metricText: `공식 매핑 ${tech.capecIds.length}개`,
      };
    }
    if (tech.mappingStatus === 'llm-inferred') {
      return {
        bg: 'bg-blue-50 dark:bg-blue-950/40 border-blue-300 dark:border-blue-800/80',
        accentText: 'text-blue-700 dark:text-blue-300',
        metricText: `LLM 추론 ${tech.inferredConfidence ?? 88}%`,
      };
    }
    return {
      bg: 'bg-amber-50 dark:bg-amber-950/40 border-amber-300 dark:border-amber-800/80',
      accentText: 'text-amber-700 dark:text-amber-300',
      metricText: '매핑 공백 (추론 필요)',
    };
  };

  return (
    <div className="space-y-4">
      {/* Toolbar & Heterogeneous Filters */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              MITRE ATT&amp;CK Navigator 히트맵 매트릭스
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              이기종 장비(방화벽·SIEM·네트워크·서버·DB)에서 수집된 로그와 위협 모델링 노출도를 전술별 히트맵으로 통합 시각화합니다.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* [F12+P1] 390px 모바일 대응: 모드 전환 세그먼트는 flex-wrap + gap-1.5,
                라벨은 짧게 축약하고 전체 설명은 title 툴팁으로 제공한다. */}
            <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg border border-slate-200 dark:border-slate-700">
              <button
                type="button"
                onClick={() => setLayerMode('detections')}
                title="이기종 로그 탐지 히트맵"
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  layerMode === 'detections'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                탐지 히트맵
              </button>
              <button
                type="button"
                onClick={() => setLayerMode('threat-model')}
                title="위협 모델 노출도"
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  layerMode === 'threat-model'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                위협 모델 노출도
              </button>
              <button
                type="button"
                onClick={() => setLayerMode('mapping-coverage')}
                title="CAPEC 매핑 공백 분석"
                className={`px-2.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  layerMode === 'mapping-coverage'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                매핑 공백
              </button>
            </div>

            <button
              type="button"
              onClick={onNavigateToLogCollector}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg bg-blue-600 text-white hover:bg-blue-700 transition-colors whitespace-nowrap shrink-0"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>로그 수집/업로드</span>
            </button>

            <button
              type="button"
              onClick={exportNavigatorJson}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Navigator JSON</span>
            </button>
          </div>
        </div>

        {/* Heterogeneous Device & Period Filters */}
        {layerMode === 'detections' && (
          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1">
              {DEVICE_CATEGORY_OPTIONS.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setDeviceCategoryFilter(cat)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                    deviceCategoryFilter === cat
                      ? 'bg-slate-900 dark:bg-blue-600 text-white border-slate-900 dark:border-blue-600'
                      : 'bg-slate-50 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                  }`}
                >
                  {cat === 'all' ? '전체 장비군' : cat}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs">
              <select
                value={batchFilter}
                onChange={(e) => setBatchFilter(e.target.value)}
                className="px-2.5 py-1 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-800 dark:text-slate-200"
              >
                <option value="all">전체 수집 배치 ({events.length}건)</option>
                {batches.map((b) => (
                  <option key={b.id} value={b.id}>
                    {b.name} ({b.totalLines}건)
                  </option>
                ))}
              </select>

              <input
                type="datetime-local"
                value={periodStartFilter}
                onChange={(e) => setPeriodStartFilter(e.target.value)}
                aria-label="필터 시작 일시"
                className="px-2 py-1 font-mono text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-800 dark:text-slate-200"
              />
              <span className="text-slate-400">~</span>
              <input
                type="datetime-local"
                value={periodEndFilter}
                onChange={(e) => setPeriodEndFilter(e.target.value)}
                aria-label="필터 종료 일시"
                className="px-2 py-1 font-mono text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-800 dark:text-slate-200"
              />
              {(deviceCategoryFilter !== 'all' || batchFilter !== 'all' || periodStartFilter || periodEndFilter) && (
                <button
                  type="button"
                  onClick={() => {
                    setDeviceCategoryFilter('all');
                    setBatchFilter('all');
                    setPeriodStartFilter('');
                    setPeriodEndFilter('');
                  }}
                  className="text-xs text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap"
                >
                  필터 초기화
                </button>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Main Split: Matrix + Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Matrix Scroll Grid */}
        <div className="xl:col-span-8 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
          <div className="overflow-x-auto p-3">
            <div className="grid grid-cols-12 gap-2 min-w-[1080px]">
              {ATTACK_TACTICS.map((tactic) => {
                const colTechs = techniques.filter((t) => t.tacticId === tactic.id);
                return (
                  <div key={tactic.id} className="flex flex-col gap-1.5">
                    <div className="pb-2 border-b border-slate-200 dark:border-slate-800">
                      <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        {tactic.id}
                      </div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate" title={tactic.name}>
                        {tactic.nameKo}
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                        {tactic.name}
                      </div>
                    </div>

                    <div className="flex flex-col gap-1.5">
                      {colTechs.map((tech) => {
                        const style = getCellPresentation(tech);
                        const isSelected = tech.id === selectedTech?.id;
                        return (
                          <button
                            key={tech.id}
                            type="button"
                            onClick={() => setSelectedTechId(tech.id)}
                            className={`text-left p-2 rounded border transition-all ${style.bg} ${
                              isSelected
                                ? 'ring-2 ring-blue-600 dark:ring-blue-500'
                                : 'hover:border-slate-400 dark:hover:border-slate-600'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-1">
                              <span className="font-mono text-xs font-semibold text-slate-800 dark:text-slate-200">
                                {tech.id}
                              </span>
                              <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                                {tech.capecIds.length}C
                              </span>
                            </div>
                            <div className="text-xs font-medium text-slate-900 dark:text-slate-100 leading-snug mt-0.5 line-clamp-2">
                              {tech.nameKo}
                            </div>
                            <div className={`text-xs font-medium mt-1 tabular-nums ${style.accentText}`}>
                              {style.metricText}
                            </div>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Legend Strip */}
          <div className="px-4 py-2.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 flex flex-wrap items-center justify-between gap-4 text-xs text-slate-600 dark:text-slate-400">
            <div className="flex flex-wrap items-center gap-4">
              {layerMode === 'mapping-coverage' ? (
                <>
                  <span className="inline-flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" /> 공식 1:1 CAPEC 매핑
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <Sparkles className="w-3.5 h-3.5 text-blue-600" /> LLM 시맨틱 유사도 추론 보완
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <HelpCircle className="w-3.5 h-3.5 text-amber-600" /> 매핑 공백 (AI 보완 가능)
                  </span>
                </>
              ) : (
                <>
                  <span className="inline-flex items-center gap-1.5">
                    <ShieldAlert className="w-3.5 h-3.5 text-red-600" /> 고위험 / 활성 킬체인
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-600" /> 중간 위험 / 노출 주의
                  </span>
                  <span>회색: 단일 노이즈 억제됨 · 흰색: 미탐지</span>
                </>
              )}
            </div>
            <span className="font-mono text-xs tabular-nums">
              Techniques: {techniques.length} · CAPEC: {CAPEC_PATTERNS.length}
            </span>
          </div>
        </div>

        {/* Side Technique -> CAPEC -> CWE Inspector */}
        {selectedTech && (
          <div className="xl:col-span-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-4 space-y-4">
            <div className="flex items-start justify-between gap-2 pb-3 border-b border-slate-200 dark:border-slate-800">
              <div>
                <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono">
                  <span>{selectedTactic?.id}</span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedTactic?.nameKo}</span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedTech.id}</span>
                </div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100 mt-1">
                  {selectedTech.nameKo}
                </h3>
                <div className="text-xs text-slate-500 dark:text-slate-400">{selectedTech.name}</div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedTechId(techniques[0].id)}
                className="p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 rounded"
                aria-label="기본 항목으로 초기화"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-300">
              {selectedTech.descriptionKo}
            </p>

            {/* Mapping Status & LLM Gap Bridger */}
            <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-200">
                  ATT&amp;CK ↔ CAPEC 매핑 상태
                </span>
                <span
                  className={`font-semibold ${
                    selectedTech.mappingStatus === 'official'
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : selectedTech.mappingStatus === 'llm-inferred'
                      ? 'text-blue-700 dark:text-blue-400'
                      : 'text-amber-700 dark:text-amber-400'
                  }`}
                >
                  {selectedTech.mappingStatus === 'official'
                    ? 'MITRE 공식 1:1 매핑'
                    : selectedTech.mappingStatus === 'llm-inferred'
                    ? `LLM 유사도 추론 (${selectedTech.inferredConfidence ?? 88}%)`
                    : '공식 매핑 공백'}
                </span>
              </div>
              {selectedTech.mappingNoteKo && (
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {selectedTech.mappingNoteKo}
                </p>
              )}
              {selectedTech.mappingStatus !== 'official' && (
                <button
                  type="button"
                  disabled={inferringId === selectedTech.id}
                  onClick={() => onInferMapping(selectedTech.id)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-60 transition-colors"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>
                    {inferringId === selectedTech.id
                      ? 'CAPEC 유사도 추론 실행 중...'
                      : 'CAPEC 유사도 추론 보완'}
                  </span>
                </button>
              )}
            </div>

            {/* Heterogeneous Log Telemetry Trace for this Technique */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs font-semibold text-slate-800 dark:text-slate-200">
                <span>수집된 이기종 장비 탐지 이력 ({selectedTechEvents.length})</span>
                <div className="flex items-center gap-2">
                  {selectedTechEvents.length > 0 && (
                    <button
                      type="button"
                      onClick={onNavigateToLogCollector}
                      className="text-xs font-medium text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      상세 로그 보기
                    </button>
                  )}
                  {onNavigateToKnowledgeDb && (
                    <button
                      type="button"
                      onClick={onNavigateToKnowledgeDb}
                      className="text-xs font-medium text-emerald-700 dark:text-emerald-400 hover:underline"
                    >
                      지식 DB 라벨 검수
                    </button>
                  )}
                  {onOpenTechniqueAnalysis && (
                    <button
                      type="button"
                      onClick={() => onOpenTechniqueAnalysis(selectedTechId)}
                      className="text-xs font-semibold text-blue-700 dark:text-blue-300 hover:underline"
                    >
                      위협 상세 분석 ({selectedTechId})
                    </button>
                  )}
                  {onOpenTechniqueKillchain && (
                    <button
                      type="button"
                      onClick={() => onOpenTechniqueKillchain(selectedTechId)}
                      className="text-xs font-medium text-red-600 dark:text-red-400 hover:underline"
                    >
                      킬체인에서 보기
                    </button>
                  )}
                </div>
              </div>
              {selectedTechEvents.length === 0 ? (
                <div className="text-xs text-slate-500 dark:text-slate-400 py-2 px-3 rounded border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-800/30">
                  현재 필터 조건(장비군·기간)에서 탐지된 로그가 없습니다.
                </div>
              ) : (
                <div className="space-y-1.5 max-h-[140px] overflow-y-auto">
                  {selectedTechEvents.slice(0, 4).map((evt) => (
                    <div
                      key={evt.id}
                      className="p-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-800/40 text-xs space-y-0.5"
                    >
                      <div className="flex items-center justify-between font-mono">
                        <span className="font-semibold text-slate-800 dark:text-slate-200">
                          {evt.deviceCategory} · {evt.sourceType}
                        </span>
                        <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                          {evt.assetRiskScore.toFixed(1)}점
                        </span>
                      </div>
                      <div className="font-mono text-xs text-slate-600 dark:text-slate-400 truncate">
                        {evt.rawLog}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Linked CAPEC Patterns */}
            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                연결된 CAPEC 공격 패턴 ({linkedCapecs.length})
              </div>
              {linkedCapecs.length === 0 ? (
                <div className="text-xs text-slate-500 dark:text-slate-400 py-3 border border-dashed border-slate-200 dark:border-slate-700 rounded text-center">
                  매핑된 CAPEC이 없습니다. 상단 AI 추론 보완을 실행하세요.
                </div>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                  {linkedCapecs.map((capec) => (
                    <div key={capec.id} className="p-2.5 space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-mono font-semibold text-blue-700 dark:text-blue-400">
                          {capec.id}
                        </span>
                        <span className="text-xs text-slate-500 dark:text-slate-400">
                          심각도 {capec.severity} · 가능성 {capec.likelihood}
                        </span>
                      </div>
                      <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                        {capec.nameKo} ({capec.name})
                      </div>
                      <div className="text-xs text-slate-600 dark:text-slate-400">
                        선행 조건: {capec.prerequisitesKo}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Linked CWE & DevSecOps Controls */}
            {linkedCwes.length > 0 && (
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  차단해야 할 CWE 약점 및 DevSecOps 게이트 ({linkedCwes.length})
                </div>
                <div className="space-y-2">
                  {linkedCwes.map((cwe) => (
                    <div
                      key={cwe.id}
                      className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-800/30 space-y-1"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {cwe.id}
                        </span>
                        <span className="text-xs text-slate-500 dark:text-slate-400">
                          {cwe.category}
                        </span>
                      </div>
                      <div className="text-xs font-medium text-slate-800 dark:text-slate-200">
                        {cwe.nameKo}
                      </div>
                      <div className="text-xs text-emerald-700 dark:text-emerald-400 flex items-center gap-1">
                        <ArrowRight className="w-3 h-3 shrink-0" />
                        <span>{cwe.devsecopsGate}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Related CVEs & Sigma */}
            {(linkedCves.length > 0 || linkedSigmas.length > 0) && (
              <div className="pt-2 border-t border-slate-200 dark:border-slate-800 space-y-1.5 text-xs">
                {linkedCves.length > 0 && (
                  <div className="text-slate-600 dark:text-slate-400">
                    <span className="font-medium text-slate-800 dark:text-slate-200">관련 CVE: </span>
                    <span className="font-mono">
                      {linkedCves.map((v) => `${v.id} (CVSS ${v.cvss})`).join(' · ')}
                    </span>
                  </div>
                )}
                {linkedSigmas.length > 0 && (
                  <div className="text-slate-600 dark:text-slate-400">
                    <span className="font-medium text-slate-800 dark:text-slate-200">탐지 Sigma 룰: </span>
                    <span className="font-mono">{linkedSigmas.map((s) => s.id).join(' · ')}</span>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
