import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  Database,
  Download,
  GitBranch,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
} from 'lucide-react';
import type {
  AnalyzedEvent,
  AssetConfig,
  CustomKnowledgeRecord,
  LabelStatus,
} from '../types/security';
import {
  buildStixBundle,
  generateSigmaDrafts,
  searchKnowledge,
  toGoldJsonl,
} from '../lib/kbEngine';
import { enrichEvents, labelBadgeClass } from '../lib/eventEnrichment';
import {
  ASSET_CRITICALITY_MAX,
  ASSET_CRITICALITY_MIN,
  ASSET_CRITICALITY_STEP,
} from '../lib/validation';

interface DataLabelingKBViewProps {
  events: AnalyzedEvent[];
  assets: AssetConfig[];
  labelOverrides: Record<string, LabelStatus>;
  kbRecords: CustomKnowledgeRecord[];
  onUpdateAssetWeight: (assetId: string, weight: number) => void;
  onSetLabel: (eventId: string, status: LabelStatus) => void;
  onPromoteGold: (eventId: string) => void;
  /** [F04] 체크박스로 선택한 이벤트들을 GOLD로 일괄 확정(정규화 중복 제거 포함) */
  onPromoteGoldBatch?: (eventIds: string[]) => void;
}

function downloadText(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export const DataLabelingKBView: React.FC<DataLabelingKBViewProps> = ({
  events,
  assets,
  labelOverrides,
  kbRecords,
  onUpdateAssetWeight,
  onSetLabel,
  onPromoteGold,
  onPromoteGoldBatch,
}) => {
  const [query, setQuery] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  const enriched = useMemo(
    () => enrichEvents(events, assets, labelOverrides),
    [events, assets, labelOverrides]
  );
  const queue = useMemo(
    () =>
      enriched
        // [F04] UNKNOWN(근거 없음) 이벤트도 검토 큐에 노출한다.
        // 위험도 점수·킬체인에서는 제외되지만 분석가 라벨링 대상에는 포함되어야 한다.
        .filter(
          (event) =>
            event.labelStatus === 'PENDING' ||
            event.labelStatus === 'AI_PRELABELED' ||
            event.labelStatus === 'UNKNOWN'
        )
        .slice(0, 8),
    [enriched]
  );
  const ragMatches = useMemo(
    () => (query.trim() ? searchKnowledge(query, kbRecords, 3) : []),
    [query, kbRecords]
  );
  const sigmaDrafts = useMemo(() => generateSigmaDrafts(kbRecords, 2), [kbRecords]);
  const tenantId = kbRecords[0]?.tenantId ?? 'default';
  const stixBundle = useMemo(() => buildStixBundle(kbRecords, tenantId), [kbRecords, tenantId]);
  const stixCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const object of stixBundle.objects) {
      counts[object.type] = (counts[object.type] ?? 0) + 1;
    }
    return counts;
  }, [stixBundle]);

  const goldCount = kbRecords.filter((record) => record.labelStatus === 'GOLD').length;
  const attackGroups = new Set(
    kbRecords.filter((record) => record.attackId && record.capecId).map((record) => `${record.attackId}|${record.capecId}`)
  ).size;
  const tenants = new Set(kbRecords.map((record) => record.tenantId)).size;

  const handleCopy = async (text: string): Promise<void> => {
    try {
      await navigator.clipboard.writeText(text);
      setNotice('Sigma YAML을 클립보드에 복사했습니다.');
    } catch {
      setNotice('클립보드 복사에 실패했습니다.');
    }
  };

  return (
    <div className="space-y-4">
      <section className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            데이터 라벨링 &amp; 지식 DB
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Gold 라벨을 검수·축적하고, 로컬 RAG · Sigma · STIX 2.1 산출물을 미리 확인합니다.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => downloadText('gold-labels.jsonl', toGoldJsonl(kbRecords), 'application/x-ndjson')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            Gold JSONL
          </button>
          <button
            type="button"
            onClick={() => downloadText('stix-bundle.json', JSON.stringify(stixBundle, null, 2), 'application/json')}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700"
          >
            <GitBranch className="h-3.5 w-3.5" />
            STIX 2.1 내보내기
          </button>
        </div>
      </section>

      {notice && (
        <div className="flex items-center gap-2 rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 text-xs text-blue-800 dark:border-blue-800 dark:bg-blue-950/40 dark:text-blue-300">
          <CheckCircle2 className="h-3.5 w-3.5" />
          {notice}
        </div>
      )}

      <section className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <SlidersHorizontal className="h-3.5 w-3.5" />
              자산 중요도 가중치
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {ASSET_CRITICALITY_MIN.toFixed(2)}x ~ {ASSET_CRITICALITY_MAX.toFixed(2)}x · 변경 즉시 이벤트 위험도와 사이드바 가중치가 동기화됩니다.
            </p>
          </div>
        </div>
        {assets.length === 0 && (
          <div className="rounded-lg border border-dashed border-slate-200 px-3 py-6 text-center text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400">
            분석된 로그의 자산이 없습니다. 로그 파일을 업로드하면 해당 자산의 중요도 가중치를 조정할 수 있습니다.
          </div>
        )}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
          {assets.map((asset) => (
            <div key={asset.assetId} className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate text-xs font-semibold text-slate-800 dark:text-slate-200">
                    {asset.name}
                  </div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">{asset.tier}</div>
                </div>
                <span className="shrink-0 rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs font-semibold tabular-nums text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                  {asset.criticalityWeight.toFixed(2)}x
                </span>
              </div>
              <input
                type="range"
                min={ASSET_CRITICALITY_MIN}
                max={ASSET_CRITICALITY_MAX}
                step={ASSET_CRITICALITY_STEP}
                value={asset.criticalityWeight}
                onChange={(event) => onUpdateAssetWeight(asset.assetId, Number(event.target.value))}
                className="mt-3 w-full accent-blue-600"
                aria-label={`${asset.name} 중요도 가중치`}
              />
              <div className="mt-1 flex justify-between text-xs text-slate-400">
                <span>{ASSET_CRITICALITY_MIN.toFixed(2)}x</span>
                <span>{ASSET_CRITICALITY_MAX.toFixed(2)}x</span>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between border-b border-slate-200 p-4 dark:border-slate-800">
            <div>
              <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                <ShieldCheck className="h-3.5 w-3.5" />
                라벨링 검수 큐
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                PENDING → AI_PRELABELED → GOLD / BENIGN
              </p>
            </div>
            <span className="rounded bg-amber-50 px-2 py-0.5 text-xs font-semibold text-amber-700 dark:bg-amber-950/40 dark:text-amber-300">
              {queue.length}건 대기
            </span>
          </div>
          {queue.length > 0 && onPromoteGoldBatch && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-3 py-2 dark:border-slate-800 dark:bg-slate-800/40">
              <label className="flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">
                <input
                  type="checkbox"
                  checked={queue.every((event) => selectedIds.has(event.id))}
                  onChange={(e) =>
                    setSelectedIds(
                      e.target.checked ? new Set(queue.map((event) => event.id)) : new Set()
                    )
                  }
                  className="h-3.5 w-3.5 accent-blue-600"
                  aria-label="검수 큐 전체 선택"
                />
                전체선택
              </label>
              <button
                type="button"
                disabled={selectedIds.size === 0}
                onClick={() => {
                  onPromoteGoldBatch(Array.from(selectedIds));
                  setSelectedIds(new Set());
                }}
                className="rounded bg-emerald-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-emerald-700 disabled:cursor-not-allowed disabled:bg-slate-300 dark:disabled:bg-slate-700"
              >
                일괄 Gold 확정 ({selectedIds.size})
              </button>
            </div>
          )}
          <div className="divide-y divide-slate-100 dark:divide-slate-800">
            {queue.map((event) => (
              <div key={event.id} className="space-y-2 p-3">
                <div className="flex items-start justify-between gap-2">
                  {onPromoteGoldBatch && (
                    <label className="mt-0.5 flex shrink-0 items-center" title="일괄 Gold 확정 대상 선택">
                      <input
                        type="checkbox"
                        checked={selectedIds.has(event.id)}
                        onChange={(e) =>
                          setSelectedIds((prev) => {
                            const next = new Set(prev);
                            if (e.target.checked) next.add(event.id);
                            else next.delete(event.id);
                            return next;
                          })
                        }
                        className="h-3.5 w-3.5 accent-blue-600"
                        aria-label={`${event.id} 일괄 확정 대상 선택`}
                      />
                    </label>
                  )}
                  <div className="min-w-0">
                    <div className="truncate text-xs font-semibold text-slate-800 dark:text-slate-200">
                      {event.attackType} · {event.dstAsset.name}:{event.dstPort}
                    </div>
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      {event.srcIp} · 신뢰도 {event.confidence}% · 위험 {event.riskScore.toFixed(1)}
                    </div>
                  </div>
                  <span className={`shrink-0 rounded border px-1.5 py-0.5 text-xs font-semibold ${labelBadgeClass(event.labelStatus)}`}>
                    {event.labelStatus}
                  </span>
                </div>
                <code className="block truncate rounded bg-slate-50 px-2 py-1 text-xs text-slate-600 dark:bg-slate-800/60 dark:text-slate-300" title={event.rawLogMasked}>
                  {event.rawLogMasked}
                </code>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => onPromoteGold(event.id)}
                    className="rounded bg-emerald-600 px-2 py-1 text-xs font-semibold text-white hover:bg-emerald-700"
                  >
                    Gold 확정
                  </button>
                  <button
                    type="button"
                    onClick={() => onSetLabel(event.id, 'BENIGN')}
                    className="rounded border border-slate-200 px-2 py-1 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                  >
                    BENIGN
                  </button>
                  {event.labelStatus === 'PENDING' && (
                    <button
                      type="button"
                      onClick={() => onSetLabel(event.id, 'AI_PRELABELED')}
                      className="rounded border border-blue-200 px-2 py-1 text-xs font-semibold text-blue-700 hover:bg-blue-50 dark:border-blue-800 dark:text-blue-300 dark:hover:bg-blue-950/40"
                    >
                      AI 사전라벨
                    </button>
                  )}
                </div>
              </div>
            ))}
            {queue.length === 0 && (
              <div className="p-6 text-center text-xs text-slate-500 dark:text-slate-400">
                검수 대기 이벤트가 없습니다.
              </div>
            )}
          </div>
        </div>

        <div className="space-y-4">
          <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <Database className="h-3.5 w-3.5" />
              자체 지식 DB 현황
            </h3>
            <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
              {[
                { label: '레코드', value: `${kbRecords.length}` },
                { label: 'GOLD', value: `${goldCount}` },
                { label: 'ATT&CK/CAPEC 그룹', value: `${attackGroups}` },
                { label: '테넌트', value: `${tenants}` },
              ].map((item) => (
                <div key={item.label} className="rounded border border-slate-200 p-2 dark:border-slate-800">
                  <div className="text-xs text-slate-500 dark:text-slate-400">{item.label}</div>
                  <div className="font-mono text-sm font-semibold tabular-nums text-slate-800 dark:text-slate-200">
                    {item.value}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
              <Search className="h-3.5 w-3.5" />
              로컬 RAG 테스트
            </h3>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="예: UNION SELECT password FROM users"
              className="mt-2 w-full rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs text-slate-800 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
            <div className="mt-2 space-y-1.5">
              {ragMatches.map((match) => (
                <div key={match.record.recordId} className="rounded border border-slate-200 p-2 dark:border-slate-800">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs text-slate-700 dark:text-slate-300">
                      {match.record.recordId} · {match.record.attackId}/{match.record.capecId}
                    </span>
                    <span className="shrink-0 font-mono text-xs font-semibold tabular-nums text-blue-700 dark:text-blue-300">
                      {match.score.toFixed(4)}
                    </span>
                  </div>
                  <div className="mt-1 h-1 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                    <div className="h-full rounded-full bg-blue-500" style={{ width: `${Math.max(4, match.score * 100)}%` }} />
                  </div>
                </div>
              ))}
              {query.trim() && ragMatches.length === 0 && (
                <div className="text-xs text-slate-500 dark:text-slate-400">유사 사례가 없습니다.</div>
              )}
              {!query.trim() && (
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  Gold 레코드가 쌓일수록 검색 품질이 올라갑니다.
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      <section className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between border-b border-slate-200 p-4 dark:border-slate-800">
            <div>
              <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
                <Sparkles className="h-3.5 w-3.5" />
                Sigma YAML 미리보기
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                동일 (ATT&amp;CK, CAPEC) Gold 2건 이상 누적 시 합성
              </p>
            </div>
            {sigmaDrafts[0] && (
              <button
                type="button"
                onClick={() => void handleCopy(sigmaDrafts[0].yaml)}
                className="inline-flex items-center gap-1 rounded border border-slate-200 px-2 py-1 text-xs font-semibold text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <Copy className="h-3 w-3" />
                복사
              </button>
            )}
          </div>
          {sigmaDrafts[0] ? (
            <pre className="max-h-72 overflow-auto p-4 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
              {sigmaDrafts[0].yaml}
            </pre>
          ) : (
            <div className="flex items-start gap-2 p-4 text-xs text-slate-500 dark:text-slate-400">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              Gold 라벨이 2건 이상 누적되면 Sigma 초안이 생성됩니다.
            </div>
          )}
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-slate-100">
            <GitBranch className="h-3.5 w-3.5" />
            STIX 2.1 번들 요약
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            테넌트 {tenantId} · {stixBundle.objects.length}개 객체
          </p>
          <div className="mt-3 flex flex-wrap gap-1.5">
            {Object.entries(stixCounts).map(([type, count]) => (
              <span
                key={type}
                className="rounded border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300"
              >
                {type} {count}
              </span>
            ))}
            {stixBundle.objects.length === 0 && (
              <span className="text-xs text-slate-500 dark:text-slate-400">내보낼 Gold 레코드가 없습니다.</span>
            )}
          </div>
          <div className="mt-4 rounded border border-slate-200 bg-slate-50 p-3 text-xs leading-relaxed text-slate-600 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-400">
            <div className="font-semibold text-slate-700 dark:text-slate-300">Python 엔진 연동</div>
            <code className="mt-1 block whitespace-pre-wrap break-all">
              python3 -m custom_security_kb ingest --input gold-labels.jsonl --db kb.jsonl
            </code>
            <code className="mt-1 block whitespace-pre-wrap break-all">
              python3 -m custom_security_kb pipeline --events events.jsonl --db kb.jsonl --promote-gold
            </code>
          </div>
        </div>
      </section>
    </div>
  );
};
