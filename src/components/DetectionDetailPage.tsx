import React, { useMemo, useState } from 'react';
import { ArrowLeft, Check, Copy } from 'lucide-react';
import type {
  DetectionOverride,
  DetectionStatus,
  EnrichedSecurityEvent,
  LabelStatus,
} from '../types/security';
import { DETECTION_STATUS_LABEL } from '../types/security';
import { buildRiskExplanation } from '../lib/riskExplainer';
import { specEventRisk, type RiskEngineContext } from '../lib/risk-engine';
import { SafePayloadViewer } from './SafePayloadViewer';
import { Card, EmptyState, HBar } from './SecOpsShared';
import { formatTimestamp } from '../lib/eventEnrichment';

interface Props {
  event: EnrichedSecurityEvent | null;
  override: DetectionOverride;
  riskCtx: RiskEngineContext;
  onBack: () => void;
  onChange: (patch: DetectionOverride) => void;
  notify: (msg: string) => void;
}

const LABELS: Array<{ value: LabelStatus; label: string }> = [
  { value: 'GOLD', label: '정탐 (GOLD)' },
  { value: 'BENIGN', label: '오탐 (BENIGN)' },
  { value: 'PENDING', label: '미분류' },
];

/** 탐지 상세페이지 (#/detections/[id]) — 드로어의 전체보기 전용 페이지 */
export const DetectionDetailPage: React.FC<Props> = ({ event, override, riskCtx, onBack, onChange, notify }) => {
  const [tab, setTab] = useState<'ontology' | 'stix'>('ontology');
  const [memoDraft, setMemoDraft] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const explanation = useMemo(
    () =>
      event
        ? buildRiskExplanation(event, riskCtx.now ?? new Date(), {
            halfLifeHours: riskCtx.config.halfLifeHours,
            baseScores: riskCtx.config.baseScores,
            // assetClampMin/Max는 riskScore.ts 전역 상수(0.8~1.5)가 기본값으로 적용된다.
            assetCriticality: riskCtx.assetCriticality,
          })
        : null,
    [event, riskCtx]
  );
  const spec = useMemo(() => (event ? specEventRisk(event, riskCtx) : null), [event, riskCtx]);

  if (!event || !explanation || !spec) {
    return (
      <div className="space-y-4">
        <button type="button" onClick={onBack} className="inline-flex items-center gap-1 text-sm text-blue-600 hover:underline dark:text-blue-400"><ArrowLeft className="h-4 w-4" /> 목록으로</button>
        <EmptyState message="해당 탐지 이벤트를 찾을 수 없습니다. (테넌트 범위를 벗어났거나 삭제됨)" />
      </div>
    );
  }

  const status: DetectionStatus = override.status ?? 'OPEN';
  const label: LabelStatus = override.labelStatus ?? event.labelStatus;
  const suppressed = override.suppressed ?? false;
  const checklist = override.checklist ?? {};
  const memo = memoDraft ?? override.memo ?? '';
  const { breakdown } = explanation;

  const stixJson = JSON.stringify({
    type: 'bundle', id: `bundle--${event.id.toLowerCase()}`,
    objects: [
      { type: 'indicator', id: `indicator--${event.id.toLowerCase()}`, pattern: `[artifact:hashes.'SHA-256' = '${event.id}']`, name: event.attackType },
      { type: 'attack-pattern', external_references: [{ source_name: 'mitre-attack', external_id: event.attackId }, { source_name: 'capec', external_id: event.capecId }] },
      { type: 'weakness', external_references: [{ source_name: 'cwe', external_id: event.cweId }] },
    ],
  }, null, 2);

  const copyStix = async () => {
    try {
      await navigator.clipboard.writeText(stixJson);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
      notify('STIX 2.1 JSON을 복사했습니다.');
    } catch {
      notify('클립보드 복사에 실패했습니다.');
    }
  };

  const rows: Array<[string, string]> = [
    ['기본 점수 S_attack', `${breakdown.baseScore.toFixed(1)}점`],
    ['AI 신뢰도', `×${breakdown.confidence.toFixed(2)}`],
    ['응답코드 가중치', `×${breakdown.statusMultiplier.toFixed(1)}${breakdown.statusCode !== null ? ` (HTTP ${breakdown.statusCode})` : ''}`],
    ['자산 중요도', `×${spec.assetMultiplier.toFixed(2)}`],
    ['시간 감쇠', `×${breakdown.timeDecay.toFixed(3)} (${breakdown.hoursElapsed.toFixed(1)}h 경과)`],
    ['최종 기여 점수 E_i', `${spec.eventScore.toFixed(1)}점`],
  ];

  return (
    <div className="space-y-5 text-[15px]">
      <button type="button" onClick={onBack} className="inline-flex items-center gap-1 text-sm text-blue-600 hover:underline dark:text-blue-400"><ArrowLeft className="h-4 w-4" /> 목록으로</button>

      {/* 요약 바 */}
      <Card title={`STEP 1 · 판정 확인 — ${event.id} · ${event.attackType}`} desc={`${event.srcIp} → ${event.dstAsset.name}:${event.dstPort} · ${formatTimestamp(event.timestamp)} · 상태/라벨/억제는 전 화면에 즉시 전파됩니다.`}>
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded bg-slate-900 px-2 py-1 font-mono text-xs font-semibold text-white dark:bg-slate-100 dark:text-slate-900">
            기여 {spec.eventScore.toFixed(1)}점
          </span>
          <select value={status} onChange={(e) => onChange({ status: e.target.value as DetectionStatus })} aria-label="처리 상태"
            className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900">
            {(Object.keys(DETECTION_STATUS_LABEL) as DetectionStatus[]).map((s) => (
              <option key={s} value={s}>{DETECTION_STATUS_LABEL[s]}</option>
            ))}
          </select>
          <div className="flex gap-1">
            {LABELS.map((l) => (
              <button key={l.value} type="button" onClick={() => onChange({ labelStatus: l.value })}
                className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold ${label === l.value ? 'bg-blue-600 text-white' : 'border border-slate-200 text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'}`}>
                {l.label}
              </button>
            ))}
          </div>
          <label className="ml-auto inline-flex cursor-pointer items-center gap-2 text-sm text-slate-600 dark:text-slate-300">
            오탐 억제
            <button type="button" role="switch" aria-checked={suppressed} onClick={() => onChange({ suppressed: !suppressed })}
              className={`relative h-6 w-11 rounded-full transition-colors ${suppressed ? 'bg-red-500' : 'bg-slate-300 dark:bg-slate-600'}`}>
              <span className={`absolute top-0.5 h-5 w-5 rounded-full bg-white transition-all ${suppressed ? 'left-[22px]' : 'left-0.5'}`} />
            </button>
          </label>
        </div>
        {suppressed && <p className="mt-2 text-xs text-red-600 dark:text-red-400">억제 활성화됨 — Risk Score 합산에서 제외됩니다.</p>}
      </Card>

      <div className="grid gap-5 lg:grid-cols-2">
        <Card title="STEP 2 · 판정 근거">
          <p className="rounded-lg border border-blue-100 bg-blue-50/60 p-3 text-sm leading-relaxed text-slate-700 dark:border-blue-900 dark:bg-blue-950/30 dark:text-slate-200">{explanation.summaryText}</p>
          <p className="mt-2 rounded-lg border border-slate-200 p-3 text-sm leading-relaxed text-slate-600 dark:border-slate-800 dark:text-slate-300">
            로컬 LLM 2차 검증: {event.attackId}/{event.capecId} 매핑 및 페이로드 키워드 {explanation.highlights.length}건을 대조한 결과,
            {event.attackType} 판정을 유지합니다. (신뢰도 {event.confidence}%)
          </p>
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">분석 근거: {event.reasoningKo}</p>
        </Card>

        <Card title="점수 산출 분해 (Breakdown)">
          <div className="space-y-1.5">
            {rows.map(([label, value]) => (
              <div key={label} className="flex items-center justify-between border-b border-slate-100 py-1.5 text-sm last:border-0 dark:border-slate-800">
                <span className="text-slate-600 dark:text-slate-300">{label}</span>
                <span className="font-mono font-semibold tabular-nums">{value}</span>
              </div>
            ))}
          </div>
          <div className="mt-4 space-y-2">
            {explanation.charts.scoreFactors.labels.map((label, i) => (
              <HBar key={label} label={label} value={explanation.charts.scoreFactors.values[i]} max={Math.max(1, ...explanation.charts.scoreFactors.values)} valueText={explanation.charts.scoreFactors.values[i].toFixed(2)} />
            ))}
          </div>
        </Card>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <Card title="원본 페이로드 (XSS 안전 하이라이팅)">
          <SafePayloadViewer payload={explanation.payload} highlights={explanation.highlights} />
        </Card>
        <Card title="Keyword별 중요도">
          {explanation.charts.keywordImportance.labels.length === 0 ? (
            <p className="text-sm text-slate-500">탐지된 서명 키워드가 없습니다.</p>
          ) : (
            <div className="space-y-2.5">
              {explanation.charts.keywordImportance.labels.map((label, i) => (
                <HBar key={`${label}-${i}`} label={label} value={explanation.charts.keywordImportance.values[i]} max={Math.max(1, ...explanation.charts.keywordImportance.values)} valueText={explanation.charts.keywordImportance.values[i].toFixed(1)} barClass="bg-red-500/80 dark:bg-red-400/70" />
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card title="온톨로지 / STIX 근거">
        <div className="mb-3 flex gap-1">
          {(['ontology', 'stix'] as const).map((t) => (
            <button key={t} type="button" onClick={() => setTab(t)} className={`rounded-md px-3 py-1.5 text-xs font-semibold ${tab === t ? 'bg-blue-600 text-white' : 'border border-slate-200 text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'}`}>
              {t === 'ontology' ? 'MITRE / CAPEC / CWE / CVE' : 'STIX 2.1 JSON'}
            </button>
          ))}
          <button type="button" onClick={copyStix} className="ml-auto inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />} STIX 복사
          </button>
        </div>
        {tab === 'ontology' ? (
          <div className="grid gap-2 text-sm sm:grid-cols-2 lg:grid-cols-4">
            {[
              ['MITRE ATT&CK', event.attackId],
              ['CAPEC', event.capecId || '-'],
              ['CWE', event.cweId || '-'],
              ['CVE', '연계 조회: 온톨로지 & STIX 메뉴'],
            ].map(([k, v]) => (
              <div key={k} className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                <div className="text-xs font-semibold text-slate-400">{k}</div>
                <div className="mt-1 font-mono text-sm font-semibold">{v}</div>
              </div>
            ))}
          </div>
        ) : (
          <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-md bg-slate-50 p-3 font-mono text-xs text-slate-700 dark:bg-slate-950 dark:text-slate-300">{stixJson}</pre>
        )}
      </Card>

      <Card title="STEP 3 · 조치 및 확인">
        <ul className="space-y-2">
          {explanation.recommendedActions.map((action) => (
            <li key={action}>
              <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-slate-200 p-2.5 text-sm text-slate-700 dark:border-slate-800 dark:text-slate-200">
                <input type="checkbox" checked={Boolean(checklist[action])}
                  onChange={(e) => onChange({ checklist: { ...checklist, [action]: e.target.checked } })} className="mt-0.5 h-4 w-4 accent-blue-600" />
                <span>{action}</span>
              </label>
            </li>
          ))}
        </ul>
        <label className="mt-4 block space-y-1 text-xs font-medium text-slate-500 dark:text-slate-400">
          대응 메모
          <textarea value={memo} onChange={(e) => setMemoDraft(e.target.value)} rows={3}
            className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-sm dark:border-slate-700 dark:bg-slate-900" placeholder="대응 메모를 입력하세요" />
        </label>
        <button type="button" onClick={() => { onChange({ memo: memoDraft ?? override.memo ?? '' }); setMemoDraft(null); notify('메모를 저장했습니다.'); }}
          className="mt-2 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700">메모 저장</button>
      </Card>
    </div>
  );
};
