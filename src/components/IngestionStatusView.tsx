import React, { useMemo, useState } from 'react';
import { Eye, FlaskConical, Pause, Play, Save, X } from 'lucide-react';
import type {
  EnrichedSecurityEvent,
  IngestStatusResponse,
  LogCollectorConfig,
  LogFormat,
  PipelineStatusResponse,
} from '../types/security';
import {
  filterEventsByRange,
  rangeBucketConfig,
  sortRecentFirst,
  type IngestionRange,
} from '../lib/ingestionRange';
import { extractKeywords } from '../lib/riskExplainer';
import { extractStatusCode } from '../lib/riskScore';
import { Card, EmptyState, HourlyBars, hourlyBuckets } from './SecOpsShared';
import { SafePayloadViewer } from './SafePayloadViewer';
import { formatTimestamp, labelBadgeClass } from '../lib/eventEnrichment';

interface Props {
  events: EnrichedSecurityEvent[];
  collectors: LogCollectorConfig[];
  /** 전역 기간(?range=) — 추이 버킷·수집 건수·상세 표에 반영된다 */
  range: IngestionRange;
  rangeLabel: string;
  /** 서버 파이프라인 상태(프로덕션 API 또는 데모 합성) — 없으면 상태 카드가 빈 안내를 표시 */
  pipelineStatus?: PipelineStatusResponse | null;
  /** [Ingest Pipeline] 웹훅 인제스트 버퍼/포맷 통계 서버 상태 — 없으면 빈 안내를 표시 */
  ingestStatus?: IngestStatusResponse | null;
  /** [운영 시뮬레이션] 실시간 샘플 스트림 카드 표시 여부 + 포맷별 수신 현황 */
  simulationActive?: boolean;
  sampleStats?: Record<string, { received: number; total: number }> | null;
  onToggleCollector: (id: string, enabled: boolean) => void;
  onNavigateToConfig: () => void;
  /** 파싱 설정 저장 (전역 스토어·감사로그에 전파) */
  onUpdateCollectorConfig?: (config: LogCollectorConfig) => void;
  notify?: (msg: string) => void;
}

const FORMAT_OPTIONS: Array<{ value: LogFormat; label: string }> = [
  { value: 'auto', label: '자동 감지 (auto)' },
  { value: 'clf', label: 'Apache CLF' },
  { value: 'json', label: 'JSON' },
  { value: 'csv', label: 'CSV' },
  { value: 'cef', label: 'CEF' },
  { value: 'syslog', label: 'Syslog' },
  { value: 'leef', label: 'LEEF' },
  { value: 'gelf', label: 'GELF' },
  { value: 'welf', label: 'WELF' },
  { value: 'kv', label: 'Key=Value' },
];

function defaultPattern(sourceType: string): string {
  if (/waf|nginx/i.test(sourceType)) return '%{IP:srcIp} %{IPORHOST:dstIp} "%{WORD:method} %{URIPATHPARAM:uri} HTTP/%{NUMBER:httpVersion}" %{NUMBER:statusCode}';
  if (/cef|siem/i.test(sourceType)) return 'CEF:0|%{WORD:vendor}|%{WORD:product}| src=%{IP:srcIp} dst=%{IP:dstIp} dpt=%{NUMBER:dstPort} msg=%{GREEDYDATA:message}';
  if (/firewall|ips/i.test(sourceType)) return '%{SYSLOGTIMESTAMP:timestamp} src=%{IP:srcIp} dst=%{IP:dstIp} sport=%{NUMBER:srcPort} dport=%{NUMBER:dstPort} proto=%{WORD:protocol}';
  return '%{IP:srcIp} %{GREEDYDATA:raw}';
}

interface ParserDraft {
  format: LogFormat;
  pattern: string;
  enabled: boolean;
}

interface ParsedField {
  key: string;
  value: string;
}

/** Raw 로그 1줄을 선택 포맷으로 파싱 테스트 (JSON 직파싱 + 휴리스틱 필드 추출) */
function testParse(raw: string, format: LogFormat): ParsedField[] {
  const text = raw.trim();
  if (!text) return [{ key: '결과', value: '입력된 Raw 데이터가 없습니다.' }];
  if (format === 'json') {
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const fields = Object.entries(parsed).slice(0, 10).map(([k, v]) => ({ key: k, value: String(v) }));
      return fields.length > 0 ? fields : [{ key: '결과', value: '빈 JSON 객체입니다.' }];
    } catch {
      return [{ key: '결과', value: 'JSON 파싱 실패 — 형식을 확인하세요.' }];
    }
  }
  const fields: ParsedField[] = [];
  const ip = text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
  const ips = [...text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)].map((m) => m[0]);
  const ts = text.match(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/);
  const method = text.match(/\b(GET|POST|PUT|PATCH|DELETE|HEAD)\s+(\S+)/);
  const status = extractStatusCode(text);
  const port = text.match(/(?:dpt|dst_port|port)[=:"']?\s*(\d{2,5})/i);
  if (ts) fields.push({ key: 'timestamp', value: ts[0] });
  if (ips[0]) fields.push({ key: 'src_ip', value: ips[0] });
  if (ips[1]) fields.push({ key: 'dst_ip', value: ips[1] });
  if (method) fields.push({ key: 'method / uri', value: `${method[1]} ${method[2]}` });
  if (status !== null) fields.push({ key: 'status_code', value: String(status) });
  if (port) fields.push({ key: 'dst_port', value: port[1] });
  if (ip && fields.length === 0) fields.push({ key: 'src_ip', value: ip[0] });
  fields.push({ key: 'raw_length', value: `${text.length} chars` });
  return fields.length > 1
    ? fields
    : [{ key: '결과', value: '필드를 추출하지 못했습니다. 파싱 패턴(Regex/Grok)을 수정해 다시 테스트하세요.' }, ...fields];
}

/** 수집 현황 (#2 /ingestion) — 수집기 상태·파싱 설정·Raw 테스트·EPS·수집 상세 */
export const IngestionStatusView: React.FC<Props> = ({
  events,
  collectors,
  range,
  rangeLabel,
  pipelineStatus = null,
  ingestStatus = null,
  simulationActive = false,
  sampleStats = null,
  onToggleCollector,
  onNavigateToConfig,
  onUpdateCollectorConfig,
  notify,
}) => {
  const [paused, setPaused] = useState<Record<string, boolean>>({});
  const [drafts, setDrafts] = useState<Record<string, ParserDraft>>({});
  const [testCollectorId, setTestCollectorId] = useState<string>('');
  const [testRaw, setTestRaw] = useState('192.168.10.44 - - [28/Dec/2026:03:14:48 +0900] "POST /api/v1/search HTTP/1.1" 200 512 "-" "curl/8.0"');
  const [parseResult, setParseResult] = useState<ParsedField[] | null>(null);
  const [detailId, setDetailId] = useState<string | null>(null);

  // [range 반영] 전역 기간(?range=)으로 이벤트를 거른 뒤 기간별 버킷으로 추이를 만든다.
  const rangeEvents = useMemo(() => filterEventsByRange(events, range), [events, range]);
  const bucketConfig = rangeBucketConfig(range);
  const hourly = useMemo(
    () =>
      hourlyBuckets(
        rangeEvents.map((e) => e.timestamp),
        bucketConfig.bucketHours,
        bucketConfig.bucketCount
      ),
    [rangeEvents, bucketConfig.bucketHours, bucketConfig.bucketCount]
  );
  const lastBucketCount = hourly[hourly.length - 1]?.count ?? 0;
  const recentEvents = useMemo(() => sortRecentFirst(rangeEvents).slice(0, 10), [rangeEvents]);

  // [F01 수정] 수집기가 없으면 목업(가짜) 수집기 행을 표시하지 않는다.
  // 빈 목록은 아래 EmptyState("등록된 수집기가 없습니다…")로 안내된다.
  const rows: LogCollectorConfig[] = collectors;

  const draftFor = (c: LogCollectorConfig): ParserDraft =>
    drafts[c.id] ?? {
      format: c.fileFormat,
      pattern: c.parserPattern ?? defaultPattern(c.sourceType),
      enabled: c.enabled,
    };

  const setDraft = (id: string, draft: ParserDraft) => setDrafts((d) => ({ ...d, [id]: draft }));

  const saveParser = (c: LogCollectorConfig) => {
    const draft = draftFor(c);
    if (onUpdateCollectorConfig) {
      onUpdateCollectorConfig({ ...c, fileFormat: draft.format, parserPattern: draft.pattern, enabled: draft.enabled });
    }
    notify?.(`${c.name} 파싱 설정을 저장했습니다. (${draft.format})`);
  };

  const runParseTest = () => {
    const target = rows.find((r) => r.id === testCollectorId) ?? rows[0];
    const format = target ? draftFor(target).format : 'auto';
    setParseResult(testParse(testRaw, format));
  };

  const detailEvent = detailId ? events.find((e) => e.id === detailId) ?? null : null;
  const inputCls = 'rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900';

  return (
    <div className="space-y-5 text-[15px]">
      <Card
        title="파이프라인 상태 (서버)"
        desc={
          pipelineStatus
            ? `기준 시각 ${formatTimestamp(pipelineStatus.generatedAt)} · 저장소 ${pipelineStatus.storageKind} · 이벤트 총 ${pipelineStatus.events.total}건(24h ${pipelineStatus.events.last24h}건)`
            : '서버 파이프라인 상태 (GET /api/v1/pipeline/status)'
        }
      >
        {pipelineStatus === null ? (
          <EmptyState message="파이프라인 상태를 불러오지 못했습니다. 로그인 상태와 서버 연결을 확인하세요." />
        ) : (
          <div className="grid gap-2 sm:grid-cols-3">
            {(
              [
                ['ingest', '수집'],
                ['api', 'API'],
                ['storage', '저장'],
              ] as const
            ).map(([stageId, stageLabel]) => {
              const stage = pipelineStatus.stages.find((s) => s.id === stageId);
              const dotClass =
                stage?.health === 'ok'
                  ? 'bg-emerald-500'
                  : stage?.health === 'degraded'
                    ? 'bg-amber-500'
                    : 'bg-slate-300 dark:bg-slate-600';
              return (
                <div key={stageId} className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                  <div className="flex items-center gap-2">
                    <span className={`h-2 w-2 rounded-full ${dotClass}`} aria-hidden="true" />
                    <span className="text-sm font-semibold text-slate-800 dark:text-slate-100">{stageLabel}</span>
                    <span className="ml-auto font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                      {stage?.metric ?? '-'}
                    </span>
                  </div>
                  <p className="mt-1.5 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                    {stage?.detail ?? '상태 정보 없음'}
                  </p>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* [Ingest Pipeline] 웹훅 인제스트 버퍼 진단 + 포맷별 감지/파싱 통계 */}
      <Card
        title="인제스트 버퍼 & 포맷 감지 통계 (Webhook)"
        desc={
          ingestStatus
            ? `백엔드 ${ingestStatus.queue.backend === 'redis' ? 'Redis Stream' : '인메모리 큐'} · 누적 소비 ${ingestStatus.queue.consumed}건 · 오류 ${ingestStatus.queue.errors}건`
            : '서버 인제스트 상태 (GET /api/v1/ingest/status)'
        }
      >
        {ingestStatus === null ? (
          <EmptyState message="인제스트 상태를 불러오지 못했습니다. 로그인 상태와 서버 연결을 확인하세요." />
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded border border-slate-200 px-2 py-1 font-mono text-[11px] text-slate-600 dark:border-slate-700 dark:text-slate-300">
                <span
                  className={`h-2 w-2 rounded-full ${
                    ingestStatus.queue.backend === 'redis'
                      ? ingestStatus.queue.redisConnected
                        ? 'bg-emerald-500'
                        : 'bg-amber-500'
                      : 'bg-blue-500'
                  }`}
                  aria-hidden="true"
                />
                {ingestStatus.queue.backend === 'redis' ? 'Redis Stream' : '인메모리 큐'}
              </span>
              {(
                [
                  ['큐 깊이', ingestStatus.queue.depth],
                  ['EPS(60s)', ingestStatus.queue.eps],
                  ['소비', ingestStatus.queue.consumed],
                  ['적재', ingestStatus.queue.enqueued],
                  ['폐기', ingestStatus.queue.dropped],
                  ['오류', ingestStatus.queue.errors],
                ] as const
              ).map(([label, value]) => (
                <span
                  key={label}
                  className="rounded border border-slate-200 px-2 py-1 font-mono text-[11px] tabular-nums text-slate-600 dark:border-slate-700 dark:text-slate-300"
                >
                  {label} <b className="text-slate-900 dark:text-slate-100">{value}</b>
                </span>
              ))}
            </div>
            {ingestStatus.formats.length === 0 ? (
              <EmptyState message="아직 포맷 감지 통계가 없습니다. 웹훅 인제스트가 발생하면 포맷별 통계가 여기에 표시됩니다." />
            ) : (
              <div className="space-y-1.5">
                {ingestStatus.formats.map((stat) => {
                  const fullPct = stat.total > 0 ? Math.round((stat.full / stat.total) * 100) : 0;
                  return (
                    <div
                      key={stat.format}
                      className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-800"
                    >
                      <span className="w-16 font-mono text-xs font-semibold uppercase text-slate-700 dark:text-slate-200">
                        {stat.format}
                      </span>
                      <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
                        총 {stat.total}건
                      </span>
                      <span className="font-mono text-xs tabular-nums text-emerald-600 dark:text-emerald-400">
                        FULL {stat.full}
                      </span>
                      <span className="font-mono text-xs tabular-nums text-amber-600 dark:text-amber-400">
                        PARTIAL {stat.partial}
                      </span>
                      <div className="ml-auto flex w-40 items-center gap-2">
                        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                          <div className="h-full rounded-full bg-emerald-500" style={{ width: `${fullPct}%` }} />
                        </div>
                        <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                          {fullPct}%
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </Card>

      {simulationActive && sampleStats ? (
        <Card
          title="실시간 샘플 스트림 (포맷별 주입 현황)"
          desc="포맷별 샘플 로그가 실제 분석 파이프라인을 거쳐 실시간으로 주입됩니다. 네트워크 패킷(NetFlow/Zeek)·WAF·FW·SIEM·서버·DB·K8s·클라우드 포맷을 포함합니다."
        >
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {Object.entries(sampleStats)
              .sort((a, b) => b[1].total - a[1].total)
              .map(([sourceType, stats]) => {
                const pct = stats.total > 0 ? Math.round((stats.received / stats.total) * 100) : 0;
                return (
                  <div key={sourceType} className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-slate-700 dark:text-slate-200">{sourceType}</span>
                      <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                        {stats.received}/{stats.total}건
                      </span>
                    </div>
                    <div className="mt-2 h-1.5 overflow-hidden rounded bg-slate-100 dark:bg-slate-800">
                      <div className="h-full rounded bg-emerald-500" style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
          </div>
        </Card>
      ) : null}

      <Card title="수집기 상태" desc="HTTP · SMTP · WAF · FW 수집기 활성/일시정지" right={
        <button type="button" onClick={onNavigateToConfig} className="rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">로그 수집 설정으로</button>
      }>
        {rows.length === 0 ? (
          <EmptyState message="등록된 수집기가 없습니다. 로그 수집 설정에서 포맷을 등록하세요." />
        ) : (
          <div className="space-y-2">
            {rows.map((r) => {
              const enabled = (draftFor(r).enabled) && !paused[r.id];
              return (
                <div key={r.id} className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 px-3 py-2.5 text-sm dark:border-slate-800">
                  <span className={`h-2.5 w-2.5 rounded-full ${enabled ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'}`} />
                  <span className="font-medium text-slate-800 dark:text-slate-100">{r.name}</span>
                  <span className="font-mono text-xs text-slate-500 dark:text-slate-400">{r.sourceType} · {draftFor(r).format.toUpperCase()}</span>
                  <span className="text-xs tabular-nums text-slate-500 dark:text-slate-400">최근 수집 {r.lastCollectedCount ?? rangeEvents.filter((e) => e.sourceType === r.sourceType).length}건 · {r.lastCollectedAt ?? '실시간'}</span>
                  <span className={`ml-auto rounded border px-1.5 py-0.5 text-xs font-semibold ${enabled ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-300' : 'border-slate-200 bg-slate-100 text-slate-500 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400'}`}>
                    {enabled ? '수집중' : '일시정지'}
                  </span>
                  <button type="button" onClick={() => { const next = !enabled; setPaused((p) => ({ ...p, [r.id]: !next })); setDraft(r.id, { ...draftFor(r), enabled: next }); onToggleCollector(r.id, next); }}
                    className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">
                    {enabled ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                    {enabled ? '일시정지' : '재개'}
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <Card title="파싱 설정 (포맷 · Grok/Regex 패턴)" desc="수집기별 파싱 규칙을 수정하면 이후 수집·분석에 즉시 적용됩니다.">
        {rows.length === 0 ? (
          <EmptyState message="파싱을 설정할 수집기가 없습니다." />
        ) : (
          <div className="space-y-3">
            {rows.map((c) => {
              const draft = draftFor(c);
              return (
                <div key={c.id} className="space-y-2 rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold">{c.name}</span>
                    <span className="font-mono text-xs text-slate-400">{c.sourceType}</span>
                    <select value={draft.format} onChange={(e) => setDraft(c.id, { ...draft, format: e.target.value as LogFormat })} className={inputCls} aria-label={`${c.name} 포맷`}>
                      {FORMAT_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                    </select>
                    <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400">
                      <input type="checkbox" checked={draft.enabled} onChange={(e) => setDraft(c.id, { ...draft, enabled: e.target.checked })} className="h-4 w-4 accent-blue-600" />
                      파이프라인 활성화
                    </label>
                    <button type="button" onClick={() => saveParser(c)} className="ml-auto inline-flex items-center gap-1 rounded-lg bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-700">
                      <Save className="h-3.5 w-3.5" /> 파싱 설정 저장
                    </button>
                  </div>
                  <input
                    value={draft.pattern}
                    onChange={(e) => setDraft(c.id, { ...draft, pattern: e.target.value })}
                    className={inputCls + ' w-full font-mono text-xs'}
                    aria-label={`${c.name} 파싱 패턴`}
                    placeholder="Grok/Regex 패턴"
                  />
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <Card title="Raw 데이터 파싱 테스트" desc="실제 수집될 Raw 로그 1줄을 붙여넣으면 선택한 수집기 포맷으로 필드 추출을 미리 검증합니다.">
        <div className="space-y-3">
          <div className="flex flex-wrap gap-2">
            <select value={testCollectorId} onChange={(e) => setTestCollectorId(e.target.value)} className={inputCls} aria-label="테스트 수집기">
              <option value="">수집기 선택</option>
              {rows.map((r) => <option key={r.id} value={r.id}>{r.name} ({draftFor(r).format})</option>)}
            </select>
            <button type="button" onClick={runParseTest} className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-3.5 py-1.5 text-sm font-semibold text-white hover:bg-blue-700">
              <FlaskConical className="h-4 w-4" /> 파싱 테스트
            </button>
          </div>
          <textarea value={testRaw} onChange={(e) => setTestRaw(e.target.value)} rows={3}
            className={inputCls + ' w-full font-mono text-xs'} aria-label="Raw 로그 입력" placeholder="Raw 로그 한 줄을 입력하세요 (JSON 포맷이면 JSON 객체)" />
          {parseResult && (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800">
              {parseResult.map((f) => (
                <div key={f.key} className="flex gap-3 border-b border-slate-100 px-3 py-2 text-sm last:border-0 dark:border-slate-800">
                  <span className="w-32 shrink-0 font-mono text-xs font-semibold text-slate-500 dark:text-slate-400">{f.key}</span>
                  <span className="min-w-0 break-all font-mono text-xs">{f.value}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </Card>

      <Card title={`이벤트 추이 (${rangeLabel})`} desc={`기간 내 ${rangeEvents.length}건 · 최근 구간 ${lastBucketCount}건/${bucketConfig.unitLabel} (${bucketConfig.bucketCount}개 구간)`}>
        {rangeEvents.length === 0 ? <EmptyState message="해당 기간의 이벤트 데이터가 없습니다." /> : <HourlyBars buckets={hourly} />}
      </Card>

      <Card title="수집 이벤트 상세 내역" desc={`${rangeLabel} 기준 최근 수집 이벤트 — 행 클릭 시 원본(Raw) 페이로드와 파싱 결과를 확인합니다.`}>
        {rangeEvents.length === 0 ? (
          <EmptyState message="해당 기간에 수집된 이벤트가 없습니다. 로그 수집 설정에서 파일을 업로드하세요." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] text-left text-sm">
              <thead><tr className="border-b border-slate-200 text-xs text-slate-500 dark:border-slate-800">
                <th className="py-2 pr-3 font-medium">수집 시각</th><th className="py-2 pr-3 font-medium">출발지 → 자산</th><th className="py-2 pr-3 font-medium">공격 유형</th><th className="py-2 pr-3 font-medium">소스</th><th className="py-2 pr-3 font-medium">라벨</th><th className="py-2 font-medium">상세</th>
              </tr></thead>
              <tbody>
                {recentEvents.map((e) => (
                  <tr key={e.id} className="cursor-pointer border-b border-slate-100 hover:bg-slate-50 dark:border-slate-800/60 dark:hover:bg-slate-800/40" onClick={() => setDetailId(e.id)}>
                    <td className="whitespace-nowrap py-2.5 pr-3 font-mono text-xs tabular-nums">{formatTimestamp(e.timestamp)}</td>
                    <td className="py-2.5 pr-3 font-mono text-xs">{e.srcIp} → {e.dstAsset.name}:{e.dstPort}</td>
                    <td className="py-2.5 pr-3"><span className="font-medium">{e.attackType}</span> <span className="font-mono text-xs text-slate-400">{e.attackId}</span></td>
                    <td className="py-2.5 pr-3 font-mono text-xs">{e.sourceType}</td>
                    <td className="py-2.5 pr-3"><span className={`rounded border px-1.5 py-0.5 text-xs font-semibold ${labelBadgeClass(e.labelStatus)}`}>{e.labelStatus}</span></td>
                    <td className="py-2.5">
                      <button type="button" onClick={(ev) => { ev.stopPropagation(); setDetailId(e.id); }} className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800">
                        <Eye className="h-3.5 w-3.5" /> Raw 보기
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {detailEvent && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4" role="dialog" aria-modal="true" aria-label="수집 이벤트 상세">
          <div className="max-h-[88vh] w-full max-w-2xl space-y-3 overflow-y-auto rounded-xl bg-white p-5 shadow-2xl dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <div>
                <div className="text-sm font-semibold">수집 이벤트 상세 · {detailEvent.id}</div>
                <div className="font-mono text-xs text-slate-400">{detailEvent.srcIp} → {detailEvent.dstAsset.name}:{detailEvent.dstPort} · {formatTimestamp(detailEvent.timestamp)}</div>
              </div>
              <button type="button" onClick={() => setDetailId(null)} aria-label="닫기" className="rounded-lg border border-slate-200 p-1.5 text-slate-500 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"><X className="h-4 w-4" /></button>
            </div>
            <div className="grid gap-2 text-sm sm:grid-cols-3">
              {[
                ['공격 유형', `${detailEvent.attackType} (${detailEvent.attackId})`],
                ['CAPEC / CWE', `${detailEvent.capecId || '-'} / ${detailEvent.cweId || '-'}`],
                ['수집 소스', detailEvent.sourceType],
                ['신뢰도', `${detailEvent.confidence}%`],
                ['라벨', detailEvent.labelStatus],
                ['응답 코드', (() => { const s = extractStatusCode(detailEvent.rawLogMasked); return s !== null ? String(s) : '확인 불가'; })()],
              ].map(([k, v]) => (
                <div key={k} className="rounded-lg border border-slate-200 p-2.5 dark:border-slate-800">
                  <div className="text-xs font-semibold text-slate-400">{k}</div>
                  <div className="mt-0.5 font-mono text-xs">{v}</div>
                </div>
              ))}
            </div>
            <div className="text-xs font-semibold text-slate-500 dark:text-slate-400">원본 Raw 페이로드 (XSS 안전 하이라이팅)</div>
            <SafePayloadViewer payload={detailEvent.rawLogMasked} highlights={extractKeywords(detailEvent.rawLogMasked, detailEvent.confidence)} />
            <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">{detailEvent.reasoningKo}</p>
          </div>
        </div>
      )}
    </div>
  );
};
