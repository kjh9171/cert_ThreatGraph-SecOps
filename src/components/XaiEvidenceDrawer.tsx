/**
 * XAI 근거 상세 슬라이드오버 드로어.
 *
 * 위협 이벤트 클릭 시 우측에서 열리며 점수 분해, 자연어 판정 요약,
 * XSS 안전 페이로드 하이라이트, 키워드/기여도 차트, 권고 조치 체크리스트를 표시한다.
 */
import React, { useEffect } from 'react';
import { BrainCircuit, CheckCircle2, Copy, ListChecks, ShieldAlert, X } from 'lucide-react';
import type { RiskExplanation } from '../lib/riskExplainer';
import type { AnomalyMetricKind, LlmVerdictKind, ThreatLevel } from '../types/security';
import { familyLabel } from '../lib/riskExplainer';
import { RISK_LEVEL_META, resolveRiskLevel } from '../lib/riskScore';
import { formatTimestamp } from '../lib/eventEnrichment';
import { ATTACK_TACTICS, ATTACK_TECHNIQUES } from '../data/knowledgeBase';
import { SafePayloadViewer } from './SafePayloadViewer';

/** [Ingest Pipeline] 하이브리드 위협 등급 배지 스타일 */
const HYBRID_LEVEL_CLASS: Record<ThreatLevel, string> = {
  SAFE: 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300',
  CAUTION: 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300',
  WARNING: 'border-orange-200 bg-orange-50 text-orange-700 dark:border-orange-800 dark:bg-orange-950/40 dark:text-orange-300',
  CRITICAL: 'border-red-200 bg-red-50 text-red-700 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300',
};

/** [Ingest Pipeline] 이상도 지표 라벨 — 서버 AnomalyMetricKind 미러 */
const ANOMALY_METRIC_LABEL: Record<AnomalyMetricKind, string> = {
  request_rate: '시간당 요청율',
  endpoint_entropy: '엔드포인트 엔트로피',
  payload_length: '페이로드 길이',
};

/** [Ingest Pipeline] LLM 리뷰 판정 라벨 */
const LLM_VERDICT_LABEL: Record<LlmVerdictKind, string> = {
  malicious: '악성',
  suspicious: '의심',
  benign: '무해',
};

interface XaiEvidenceDrawerProps {
  open: boolean;
  explanation: RiskExplanation | null;
  onClose: () => void;
  /** 전체 상세페이지(/detections/[id])로 열기 */
  onOpenFullDetail?: (eventId: string) => void;
  /** 정탐(GOLD)/오탐(BENIGN) 즉시 확정 — 지정 시에만 버튼 노출 */
  onLabelEvent?: (eventId: string, label: 'GOLD' | 'BENIGN') => void;
  /** ATT&CK 히트맵에서 해당 기법으로 이동 */
  onOpenHeatmap?: (techniqueId: string) => void;
  /** [G4] 오탐 억제 토글(억제 ↔ 억제 해제) — 지정 시에만 버튼 노출 */
  onToggleSuppress?: (eventId: string) => void;
  /** [G4] 현재 억제 상태 — 버튼 라벨(오탐 억제/억제 해제) 분리에 사용 */
  suppressed?: boolean;
  /** [G5] STIX 번들 클립보드 복사 — 지정 시에만 버튼 노출 */
  onCopyStix?: (eventId: string) => void;
}

const BreakdownRow: React.FC<{ label: string; formula: string; value: string }> = ({
  label,
  formula,
  value,
}) => (
  <div className="flex items-center justify-between gap-3 border-b border-slate-100 py-1.5 last:border-b-0 dark:border-slate-800">
    <div className="min-w-0">
      <div className="text-xs font-medium text-slate-800 dark:text-slate-200">{label}</div>
      <div className="truncate font-mono text-xs text-slate-400 dark:text-slate-500">{formula}</div>
    </div>
    <div className="shrink-0 font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
      {value}
    </div>
  </div>
);

const MiniBar: React.FC<{
  label: string;
  ratio: number;
  valueText: string;
  barClass: string;
}> = ({ label, ratio, valueText, barClass }) => (
  <div className="space-y-1">
    <div className="flex items-center justify-between gap-2 text-xs">
      <span className="truncate font-mono text-slate-600 dark:text-slate-300" title={label}>
        {label}
      </span>
      <span className="shrink-0 tabular-nums text-slate-500 dark:text-slate-400">{valueText}</span>
    </div>
    <div className="h-1.5 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
      <div
        className={`h-full rounded-full ${barClass}`}
        style={{ width: `${Math.max(2, Math.min(100, ratio * 100))}%` }}
      />
    </div>
  </div>
);

export const XaiEvidenceDrawer: React.FC<XaiEvidenceDrawerProps> = ({
  open,
  explanation,
  onClose,
  onOpenFullDetail,
  onLabelEvent,
  onOpenHeatmap,
  onToggleSuppress,
  suppressed,
  onCopyStix,
}) => {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open || !explanation) return null;

  const { breakdown } = explanation;
  const level = resolveRiskLevel(breakdown.eventScore);
  const levelMeta = RISK_LEVEL_META[level];
  const factorMax = Math.max(0.001, ...explanation.charts.scoreFactors.values);
  const keywordMax = Math.max(0.001, ...explanation.charts.keywordImportance.values);

  return (
    <div className="fixed inset-0 z-50">
      <div
        className="absolute inset-0 bg-slate-950/40 backdrop-blur-[1px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label="XAI 근거 상세"
        className="absolute right-0 top-0 flex h-full w-full max-w-md flex-col border-l border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900"
      >
        <header className="flex items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <div className="flex min-w-0 items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
            <div className="min-w-0">
              <div className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                XAI 근거 상세
              </div>
              <div className="truncate font-mono text-xs text-slate-500 dark:text-slate-400">
                {explanation.eventId} · {explanation.attackId} · {explanation.capecId || '-'} ·{' '}
                {explanation.cweId || '-'}
              </div>
            </div>
          </div>
          {onOpenFullDetail && (
            <button
              type="button"
              onClick={() => onOpenFullDetail(explanation.eventId)}
              className="shrink-0 rounded-lg bg-blue-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"
            >
              전체 상세페이지로 열기
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            aria-label="닫기"
            className="rounded-lg border border-slate-200 p-1.5 text-slate-500 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            <X className="h-4 w-4" />
          </button>
        </header>

        <div className="flex-1 space-y-5 overflow-y-auto p-4">
          {/* 판정 요약 */}
          <section className="space-y-2">
            <div className="flex items-center gap-2">
              <span
                className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${levelMeta.badgeClass}`}
              >
                {levelMeta.labelKo} ({level})
              </span>
              <span className="rounded border border-slate-200 px-1.5 py-0.5 text-xs font-semibold text-slate-600 dark:border-slate-700 dark:text-slate-300">
                {familyLabel(explanation.family)}
              </span>
              <span className="ml-auto font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                {breakdown.eventScore.toFixed(1)}
                <span className="ml-1 text-xs font-normal text-slate-400">점 기여</span>
              </span>
            </div>
            <p className="rounded-lg border border-blue-100 bg-blue-50/60 p-3 text-xs leading-relaxed text-slate-700 dark:border-blue-900 dark:bg-blue-950/30 dark:text-slate-300">
              {explanation.summaryText}
            </p>
            {/* [G6] LLM 판정 근거 — 등급 + 근거 문장(결정론적 산출, SHAP/LIME 워커 대체 지점) */}
            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-800/40">
              <div className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200">
                <BrainCircuit className="h-3.5 w-3.5 shrink-0 text-blue-500 dark:text-blue-400" />
                LLM 판정 근거 (Verdict)
              </div>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                {explanation.llmVerdict}
              </p>
            </div>
            <div className="font-mono text-xs text-slate-500 dark:text-slate-400">
              {explanation.srcIp} → {explanation.assetName}:{explanation.dstPort} ·{' '}
              {formatTimestamp(explanation.timestamp)}
            </div>
            {(onLabelEvent || onOpenHeatmap || onToggleSuppress || onCopyStix) && (
              <div className="flex flex-wrap gap-1.5">
                {onLabelEvent && (
                  <>
                    <button type="button" onClick={() => onLabelEvent(explanation.eventId, 'GOLD')}
                      className="rounded-lg bg-emerald-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700">
                      정탐 확정 (GOLD)
                    </button>
                    <button type="button" onClick={() => onLabelEvent(explanation.eventId, 'BENIGN')}
                      className="rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-semibold text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800">
                      오탐 처리 (BENIGN)
                    </button>
                  </>
                )}
                {/* [G4] 오탐 억제 토글 — 조직 Risk Score 집계에서 제외(복구는 되돌리기) */}
                {onToggleSuppress && (
                  <button
                    type="button"
                    onClick={() => onToggleSuppress(explanation.eventId)}
                    aria-pressed={Boolean(suppressed)}
                    className={
                      suppressed
                        ? 'rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-xs font-semibold text-amber-700 hover:bg-amber-100 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'
                        : 'rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-semibold text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'
                    }
                  >
                    {suppressed ? '억제 해제' : '오탐 억제'}
                  </button>
                )}
                {/* [G5] STIX 번들 복사 — kbEngine.buildStixBundle 산출물을 클립보드에 기록 */}
                {onCopyStix && (
                  <button
                    type="button"
                    onClick={() => onCopyStix(explanation.eventId)}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-semibold text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                  >
                    <Copy className="h-3 w-3" />
                    STIX 복사
                  </button>
                )}
                {onOpenHeatmap && (
                  <button type="button" onClick={() => onOpenHeatmap(explanation.attackId)}
                    className="rounded-lg border border-blue-200 bg-blue-50 px-2.5 py-1.5 text-xs font-semibold text-blue-700 hover:bg-blue-100 dark:border-blue-900 dark:bg-blue-950/40 dark:text-blue-300">
                    히트맵 {explanation.attackId} 보기
                  </button>
                )}
              </div>
            )}
          </section>

          {/* ATT&CK 히트맵 맥락 — 이 이벤트의 기법이 히트맵 어디에 위치하는지 */}
          {(() => {
            const technique = ATTACK_TECHNIQUES.find((t) => t.id === explanation.attackId);
            const tactic = ATTACK_TACTICS.find((t) => t.id === technique?.tacticId);
            const sameTactic = technique ? ATTACK_TECHNIQUES.filter((t) => t.tacticId === technique.tacticId) : [];
            return (
              <section className="space-y-2">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    ATT&amp;CK 히트맵 맥락
                  </h4>
                  <span className="font-mono text-xs text-slate-400 dark:text-slate-500">
                    {tactic?.id ?? '-'} · {tactic?.nameKo ?? ''}
                  </span>
                </div>
                {technique ? (
                  <>
                    <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                      <div className="flex items-baseline gap-2">
                        <span className="font-mono text-sm font-bold text-red-600 dark:text-red-400">{technique.id}</span>
                        <span className="text-xs font-semibold text-slate-800 dark:text-slate-100">{technique.nameKo}</span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">{technique.descriptionKo}</p>
                      <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-xs">
                        <span className="rounded border border-slate-200 px-1.5 py-0.5 text-slate-600 dark:border-slate-700 dark:text-slate-300">{explanation.attackId}</span>
                        <span className="rounded border border-slate-200 px-1.5 py-0.5 text-slate-600 dark:border-slate-700 dark:text-slate-300">{explanation.capecId || 'CAPEC -'}</span>
                        <span className="rounded border border-slate-200 px-1.5 py-0.5 text-slate-600 dark:border-slate-700 dark:text-slate-300">{explanation.cweId || 'CWE -'}</span>
                        <span className={`rounded border px-1.5 py-0.5 font-semibold ${technique.mappingStatus === 'official' ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300' : 'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'}`}>
                          {technique.mappingStatus === 'official' ? '공식 매핑' : 'AI 추론 매핑'}
                        </span>
                      </div>
                    </div>
                    {sameTactic.length > 0 && (
                      <div>
                        <div className="mb-1 text-xs font-medium text-slate-400 dark:text-slate-500">
                          동일 전술({tactic?.nameKo}) 기법 — 현재 이벤트 위치 강조
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {sameTactic.map((t) => {
                            const isCurrent = t.id === explanation.attackId;
                            return (
                              <button
                                key={t.id}
                                type="button"
                                disabled={!onOpenHeatmap}
                                onClick={() => onOpenHeatmap?.(t.id)}
                                className={`rounded border px-1.5 py-1 font-mono text-xs font-semibold transition-colors ${
                                  isCurrent
                                    ? 'border-red-400 bg-red-50 text-red-700 ring-1 ring-red-300 dark:border-red-700 dark:bg-red-950/50 dark:text-red-300 dark:ring-red-800'
                                    : 'border-slate-200 text-slate-500 hover:border-blue-300 hover:text-blue-600 dark:border-slate-700 dark:text-slate-400 dark:hover:border-blue-800 dark:hover:text-blue-300'
                                }`}
                                title={t.nameKo}
                              >
                                {t.id}
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </>
                ) : (
                  <p className="rounded-lg border border-slate-200 p-3 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    카탈로그에 등록되지 않은 기법입니다. ({explanation.attackId} · {explanation.capecId} · {explanation.cweId})
                  </p>
                )}
              </section>
            );
          })()}

          {/* [Ingest Pipeline] 하이브리드 탐지 점수 분해 — 결정론적 규칙 60% + AI 이상도 40% */}
          {explanation.hybrid ? (
            <section className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  하이브리드 탐지 점수 (Hybrid Detection)
                </h4>
                <span
                  className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[11px] font-bold ${HYBRID_LEVEL_CLASS[explanation.hybrid.level]}`}
                >
                  {explanation.hybrid.level} · {explanation.hybrid.score}점
                </span>
              </div>

              <div className="space-y-2.5 rounded-lg border border-slate-200 px-3 py-2.5 dark:border-slate-800">
                <MiniBar
                  label={`결정론적 규칙 (가중치 ${Math.round(explanation.hybrid.deterministicWeight * 100)}%)`}
                  ratio={explanation.hybrid.ruleScore}
                  valueText={`${(explanation.hybrid.ruleScore * 100).toFixed(0)}% → 기여 ${(
                    explanation.hybrid.ruleScore * explanation.hybrid.deterministicWeight * 100
                  ).toFixed(1)}점`}
                  barClass="bg-blue-500 dark:bg-blue-400"
                />
                <MiniBar
                  label={`AI 이상도 (가중치 ${Math.round(explanation.hybrid.anomalyWeight * 100)}%)`}
                  ratio={explanation.hybrid.anomalyScore}
                  valueText={`${(explanation.hybrid.anomalyScore * 100).toFixed(0)}% → 기여 ${(
                    explanation.hybrid.anomalyScore * explanation.hybrid.anomalyWeight * 100
                  ).toFixed(1)}점`}
                  barClass="bg-violet-500 dark:bg-violet-400"
                />
                <div className="flex items-center justify-between gap-2 border-t border-slate-100 pt-2 dark:border-slate-800">
                  <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    combined = 0.6×rule + 0.4×anomaly
                  </span>
                  <span className="font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                    {(explanation.hybrid.combinedScore * 100).toFixed(1)} / 100
                  </span>
                </div>
              </div>

              {explanation.hybrid.matchedRules.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium text-slate-400 dark:text-slate-500">
                    적중 규칙 {explanation.hybrid.matchedRules.length}건 (결정론적 엔진)
                  </div>
                  {explanation.hybrid.matchedRules.map((rule) => (
                    <div
                      key={rule.ruleId}
                      className="rounded-lg border border-slate-200 px-3 py-2 dark:border-slate-800"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-semibold text-slate-800 dark:text-slate-100">
                          {rule.ruleNameKo}
                        </span>
                        <span className="shrink-0 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                          {rule.ruleId} · {(rule.score * 100).toFixed(0)}%
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap gap-1 font-mono text-[10px]">
                        <span className="rounded border border-slate-200 px-1 py-0.5 text-slate-500 dark:border-slate-700 dark:text-slate-400">
                          {rule.attackId}
                        </span>
                        <span className="rounded border border-slate-200 px-1 py-0.5 text-slate-500 dark:border-slate-700 dark:text-slate-400">
                          {rule.tacticId}
                        </span>
                        <span className="rounded border border-slate-200 px-1 py-0.5 text-slate-500 dark:border-slate-700 dark:text-slate-400">
                          {rule.capecId}
                        </span>
                        <span className="rounded border border-slate-200 px-1 py-0.5 text-slate-500 dark:border-slate-700 dark:text-slate-400">
                          {rule.cweId}
                        </span>
                      </div>
                      <p
                        className="mt-1.5 truncate font-mono text-[10px] text-slate-400 dark:text-slate-500"
                        title={rule.evidence}
                      >
                        근거: {rule.evidence}
                      </p>
                    </div>
                  ))}
                </div>
              )}

              {explanation.hybrid.anomalyReasons.length > 0 && (
                <div className="space-y-1">
                  <div className="text-[11px] font-medium text-slate-400 dark:text-slate-500">
                    이상도 발화 근거 {explanation.hybrid.anomalyReasons.length}건 (AI 엔진)
                  </div>
                  {explanation.hybrid.anomalyReasons.map((reason, index) => (
                    <div
                      key={`${reason.metric}-${index}`}
                      className="rounded-lg border border-slate-200 px-3 py-1.5 dark:border-slate-800"
                    >
                      <span className="font-mono text-[10px] font-semibold text-violet-600 dark:text-violet-400">
                        {ANOMALY_METRIC_LABEL[reason.metric] ?? reason.metric}
                      </span>
                      <span className="ml-2 text-[11px] text-slate-600 dark:text-slate-300">
                        {reason.textKo}
                      </span>
                      <span className="ml-1 font-mono text-[10px] tabular-nums text-slate-400 dark:text-slate-500">
                        ({reason.value.toFixed(2)} / 임계 {reason.threshold.toFixed(2)})
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {explanation.hybrid.llmReview ? (
                <div className="rounded-lg border border-violet-200 bg-violet-50/60 px-3 py-2 dark:border-violet-800 dark:bg-violet-950/30">
                  <div className="flex items-center gap-1.5">
                    <BrainCircuit className="h-3.5 w-3.5 text-violet-600 dark:text-violet-400" />
                    <span className="text-xs font-semibold text-violet-800 dark:text-violet-200">
                      LLM 리뷰: {LLM_VERDICT_LABEL[explanation.hybrid.llmReview.verdict]}
                    </span>
                    <span className="ml-auto font-mono text-[11px] tabular-nums text-violet-600 dark:text-violet-400">
                      {(explanation.hybrid.llmReview.confidence * 100).toFixed(0)}%
                    </span>
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-violet-700 dark:text-violet-300">
                    {explanation.hybrid.llmReview.reasonKo}
                  </p>
                </div>
              ) : null}
            </section>
          ) : null}

          {/* 점수 분해 */}
          <section className="space-y-1.5">
            <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              점수 분해 (Risk Score Breakdown)
            </h4>
            <div className="rounded-lg border border-slate-200 px-3 py-1 dark:border-slate-800">
              <BreakdownRow
                label="공격 심각도 (S_attack)"
                formula="baseSeverity × 2.5"
                value={`${breakdown.baseScore.toFixed(1)}점`}
              />
              <BreakdownRow
                label="AI 신뢰도 (C_model)"
                formula="detection confidence"
                value={`×${breakdown.confidence.toFixed(2)}`}
              />
              <BreakdownRow
                label="응답코드 계수 (M_status)"
                formula={
                  breakdown.statusCode !== null
                    ? `HTTP ${breakdown.statusCode}`
                    : '응답코드 미확인 → 중립'
                }
                value={`×${breakdown.statusMultiplier.toFixed(1)}`}
              />
              <BreakdownRow
                label="자산 중요도 (M_asset)"
                formula={explanation.assetName}
                value={`×${breakdown.assetMultiplier.toFixed(2)}`}
              />
              <BreakdownRow
                label="시간 감쇠 (e^-λΔt)"
                formula={`경과 ${breakdown.hoursElapsed.toFixed(1)}h · 반감기 6h`}
                value={`×${breakdown.timeDecay.toFixed(3)}`}
              />
              <BreakdownRow
                label="최종 개별 기여도 (E_i)"
                formula="S × C × M_status × M_asset × 감쇠"
                value={`${breakdown.eventScore.toFixed(1)}점`}
              />
            </div>
          </section>

          {/* 점수 산출 기여도 차트 */}
          <section className="space-y-2">
            <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              점수 산출 기여도 추이
            </h4>
            <div className="space-y-2">
              {explanation.charts.scoreFactors.labels.map((label, index) => (
                <MiniBar
                  key={label}
                  label={label}
                  ratio={explanation.charts.scoreFactors.values[index] / factorMax}
                  valueText={explanation.charts.scoreFactors.values[index].toFixed(2)}
                  barClass="bg-blue-500 dark:bg-blue-400"
                />
              ))}
            </div>
          </section>

          {/* 원본 페이로드 하이라이트 */}
          <section className="space-y-2">
            <div className="flex items-center justify-between">
              <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                원본 페이로드 (XSS 안전 하이라이트)
              </h4>
              <span className="text-xs text-slate-400 dark:text-slate-500">
                하이라이트 {explanation.highlights.length}개
              </span>
            </div>
            <SafePayloadViewer payload={explanation.payload} highlights={explanation.highlights} />
            {explanation.highlights.length === 0 && (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                탐지된 서명 키워드가 없습니다. 행동 패턴 기반으로 판정되었습니다.
              </p>
            )}
          </section>

          {/* 키워드별 중요도 차트 */}
          {explanation.charts.keywordImportance.labels.length > 0 && (
            <section className="space-y-2">
              <h4 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                키워드별 중요도 (상위 8)
              </h4>
              <div className="space-y-2">
                {explanation.charts.keywordImportance.labels.map((label, index) => (
                  <MiniBar
                    key={`${label}-${index}`}
                    label={label}
                    ratio={explanation.charts.keywordImportance.values[index] / keywordMax}
                    valueText={explanation.charts.keywordImportance.values[index].toFixed(1)}
                    barClass="bg-red-500/80 dark:bg-red-400/70"
                  />
                ))}
              </div>
            </section>
          )}

          {/* 권고 조치 */}
          <section className="space-y-2">
            <h4 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <ListChecks className="h-3.5 w-3.5 text-slate-400" />
              권고 조치 체크리스트
            </h4>
            <ul className="space-y-1.5">
              {explanation.recommendedActions.map((action) => (
                <li
                  key={action}
                  className="flex items-start gap-2 rounded-lg border border-slate-200 p-2.5 text-xs leading-relaxed text-slate-700 dark:border-slate-800 dark:text-slate-300"
                >
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  <span>{action}</span>
                </li>
              ))}
            </ul>
          </section>

          <p className="border-t border-slate-100 pt-3 text-xs leading-relaxed text-slate-400 dark:border-slate-800 dark:text-slate-500">
            휴리스틱 서명 기반 설명입니다. 운영 환경에서는 SHAP/LIME 워커 산출물
            (xai_explanations)을 동일 스키마로 대체하여 사용할 수 있습니다.
          </p>
        </div>
      </aside>
    </div>
  );
};
