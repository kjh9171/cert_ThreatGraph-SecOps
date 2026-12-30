/**
 * Step 1-③ 인제스트 컨슈머 파이프라인 — 정규화 → 탐지 → 하이브리드 점수 → 영속화.
 *
 * 메시지당 처리 흐름(queueAdapter의 BatchHandler 계약):
 * 1. normalizeLine: 포맷 감지/파싱 → NormalizedSecurityEvent (Step 2).
 * 2. evaluateDeterministic: 블랙리스트/페이로드 룰/슬라이딩 윈도우 (Step 3-①).
 * 3. assessAnomaly: Z-score 이상도 + 조건부 LLM 리뷰 (Step 3-②).
 * 4. scoreHybrid: 0.6×rule + 0.4×anomaly → 0~100 + 등급 (Step 3-③).
 * 5. AnalyzedEvent 스키마 + 탐지 메타데이터(format/parseStatus/matchedRules/
 *    anomalyReasons/llmReview/combinedScore/threatLevel)를 payload로 싣는다.
 *    → app.ts의 isAnalyzedEventPayload 경계 검증을 통과하므로 buildDetectionContract
 *      와 프론트 XAI 드로어가 기존 경로 그대로 동작한다.
 * 6. 감사 로그 writeAudit(FORCE RLS 경로).
 *
 * 실패 의미론:
 * - 이벤트 단위 실패는 배치 전체를 멈추지 않는다(이벤트별 try/catch, 실패 수 계수).
 * - 영속화 실패는 throw한다 — queueAdapter가 오류를 계수하고 메시지를 폐기한다.
 *
 * rawLog 영속화 관행은 기존 /api 인제스트 경로를 따른다(app.ts: rawLog: item.line
 * 원문 보존) — 마스킹은 LLM 전송 경계에서만 적용된다(aiAnomalyEngine).
 */
import type {
  AnalyzedEvent,
  DeviceCategory,
  LogFormat,
  LogSourceType,
} from '../../src/types/security.ts';
import { computeIngestionEventScore } from '../../src/lib/riskScore.ts';
import { getPersistStore } from '../db/persistStore.ts';
// [P0 트리아지 에이전트] 읽기 전용 자동 트리아지 — 배치 영속화 후 비차단 후처리.
import { runTriageForBatch, toTriageSourceEvent } from '../services/triageAgent.ts';
// [P2 자율 응답 엔진] 복합 트리거 + 비파괴 액션 한정 자동 대응(킬스위치 기본 off).
import { runAutoRespondForBatch, toAutoRespondCandidate } from '../services/autoRespond.ts';
// [통합 파이프라인 Step 2] 킬체인 상관분석 → 인시던트 승격(audit_logs 재사용 영속화).
import { runKillChainCorrelation } from '../detection/killChainCorrelator.ts';
import {
  normalizeLine,
  type NormalizedSecurityEvent,
  type ParseStatus,
} from '../parser/normalizer.ts';
import {
  evaluateDeterministic,
  type DetectionRuleMatch,
} from '../detection/deterministicEngine.ts';
import {
  assessAnomaly,
  type AnomalyReason,
  type LlmReview,
} from '../detection/aiAnomalyEngine.ts';
import { scoreHybrid, type HybridDetectionResult, type ThreatLevel } from '../detection/hybridScorer.ts';
import type { IngestItem } from './queueAdapter.ts';

// ---------------------------------------------------------------------------
// 포맷 → 소스/장비 카테고리 매핑
// ---------------------------------------------------------------------------

const SOURCE_BY_FORMAT: Record<
  LogFormat,
  { sourceType: LogSourceType; deviceCategory: DeviceCategory }
> = {
  auto: { sourceType: 'SIEM-CEF', deviceCategory: 'SIEM 장비' },
  syslog: { sourceType: 'Linux-Audit', deviceCategory: '서버/클라우드' },
  cef: { sourceType: 'SIEM-CEF', deviceCategory: 'SIEM 장비' },
  json: { sourceType: 'SIEM-CEF', deviceCategory: 'SIEM 장비' },
  csv: { sourceType: 'SIEM-CEF', deviceCategory: 'SIEM 장비' },
  leef: { sourceType: 'SIEM-CEF', deviceCategory: 'SIEM 장비' },
  clf: { sourceType: 'Nginx', deviceCategory: '단일 보안장비' },
  welf: { sourceType: 'Windows-Event', deviceCategory: '서버/클라우드' },
  gelf: { sourceType: 'SIEM-CEF', deviceCategory: 'SIEM 장비' },
  kv: { sourceType: 'Firewall/IPS', deviceCategory: '네트워크 장비' },
};

// ---------------------------------------------------------------------------
// 페이로드 타입 — AnalyzedEvent + 탐지 메타데이터
// ---------------------------------------------------------------------------

export interface IngestedEventPayload extends AnalyzedEvent {
  /** 웹훅 인제스트 이벤트는 항상 realtime */
  collectionMode: 'realtime';
  format: LogFormat;
  parseStatus: ParseStatus;
  templateId: string;
  templatePattern: string;
  ruleScore: number;
  anomalyScore: number;
  combinedScore: number;
  threatLevel: ThreatLevel;
  matchedRules: DetectionRuleMatch[];
  anomalyReasons: AnomalyReason[];
  llmReview: LlmReview | null;
}

// ---------------------------------------------------------------------------
// 포맷별 파싱 통계(테넌트 스코프) — Step 4 프론트 위젯의 데이터 원천
// ---------------------------------------------------------------------------

interface FormatStatCounters {
  total: number;
  full: number;
  partial: number;
}

export interface FormatStat extends FormatStatCounters {
  format: LogFormat;
}

const tenantFormatStats = new Map<string, Map<LogFormat, FormatStatCounters>>();

function bumpFormatStat(tenantId: string, event: NormalizedSecurityEvent): void {
  let byFormat = tenantFormatStats.get(tenantId);
  if (!byFormat) {
    byFormat = new Map<LogFormat, FormatStatCounters>();
    tenantFormatStats.set(tenantId, byFormat);
  }
  const counters = byFormat.get(event.format) ?? { total: 0, full: 0, partial: 0 };
  counters.total += 1;
  if (event.parseStatus === 'FULL') counters.full += 1;
  else counters.partial += 1;
  byFormat.set(event.format, counters);
}

/** 테넌트별 포맷 감지/파싱 통계 — total 내림차순. */
export function getFormatStats(tenantId: string): FormatStat[] {
  const byFormat = tenantFormatStats.get(tenantId);
  if (!byFormat) return [];
  return Array.from(byFormat.entries())
    .map(([format, counters]) => ({ format, ...counters }))
    .sort((a, b) => b.total - a.total);
}

export function resetIngestionStatsForTests(): void {
  tenantFormatStats.clear();
}

// ---------------------------------------------------------------------------
// 페이로드 조립
// ---------------------------------------------------------------------------

function matchedByFor(hybrid: HybridDetectionResult): AnalyzedEvent['matchedBy'] {
  if (hybrid.matchedRules.length > 0) {
    return hybrid.llmReview?.verdict === 'malicious' ? 'Sigma + LLM' : 'Sigma Rule';
  }
  if (hybrid.llmReview) return 'LLM Classifier';
  return 'Local Heuristic';
}

function buildReasoningKo(hybrid: HybridDetectionResult): string {
  const parts: string[] = [];
  for (const rule of hybrid.matchedRules) parts.push(rule.ruleNameKo);
  for (const reason of hybrid.anomalyReasons) parts.push(reason.textKo);
  if (hybrid.llmReview) {
    parts.push(`LLM 검토(${hybrid.llmReview.verdict}): ${hybrid.llmReview.reasonKo}`);
  }
  if (parts.length === 0) parts.push('결정론적 규칙·이상도 모두 관측되지 않음 — 정상 이벤트');
  return `위협 등급 ${hybrid.level}(${hybrid.score}점). ${parts.join(' / ')}`;
}

/**
 * 정규화 이벤트 → 하이브리드 탐지 Payload 조립 — 인제스트 컨슈머와 오프라인
 * 백테스트 하네스(scripts/backtest_p2_gate.ts)가 동일 체계를 쓰도록 export한다.
 * I/O 없음(순수 계산) — 영속화는 호출자(handleIngestBatch)가 담당한다.
 */
export async function buildPayload(
  event: NormalizedSecurityEvent,
  tenantId: string,
  refMs: number
): Promise<IngestedEventPayload> {
  const det = evaluateDeterministic(event, { tenantId, nowMs: refMs });
  const anom = await assessAnomaly(event, {
    tenantId,
    nowMs: refMs,
    ruleScore: det.ruleScore,
  });
  const hybrid = scoreHybrid(det, anom);

  const topRule =
    [...hybrid.matchedRules].sort((a, b) => b.score - a.score)[0] ?? null;
  const source = SOURCE_BY_FORMAT[event.format] ?? SOURCE_BY_FORMAT.auto;
  // baseSeverity 0~10 — 결합 점수(0~1)를 10점 척도로 환산한다.
  const baseSeverity = Math.max(0, Math.min(10, Math.round(hybrid.combinedScore * 10)));
  // AnalyzedEvent.confidence/computeIngestionEventScore는 0~100 척도를 쓴다(app.ts 관행).
  const confidencePct = Math.round(hybrid.combinedScore * 100);

  return {
    id: event.eventId,
    timestamp: event.timestamp,
    sourceType: source.sourceType,
    deviceCategory: source.deviceCategory,
    collectionMode: 'realtime',
    connectorId: 'ingest-webhook',
    assetId: event.assetId,
    targetAssetName: event.destinationIp || undefined,
    dstIp: event.destinationIp || undefined,
    dstPort: event.destinationPort || undefined,
    sourceIp: event.sourceIp,
    userName: event.userName || undefined,
    rawLog: event.raw,
    attackId: topRule?.attackId ?? 'UNKNOWN',
    tacticId: topRule?.tacticId ?? 'UNKNOWN',
    capecId: topRule?.capecId ?? 'UNKNOWN',
    cweId: topRule?.cweId ?? 'UNKNOWN',
    matchedBy: matchedByFor(hybrid),
    sigmaRuleId: topRule?.ruleId,
    confidence: confidencePct,
    baseSeverityScore: baseSeverity,
    assetRiskScore: computeIngestionEventScore({
      baseSeverity,
      confidence: confidencePct,
      rawLog: event.raw,
    }),
    suppressedAsNoise: false,
    reasoningKo: buildReasoningKo(hybrid),
    format: event.format,
    parseStatus: event.parseStatus,
    templateId: event.templateId,
    templatePattern: event.templatePattern,
    ruleScore: det.ruleScore,
    anomalyScore: anom.anomalyScore,
    combinedScore: hybrid.combinedScore,
    threatLevel: hybrid.level,
    matchedRules: hybrid.matchedRules,
    anomalyReasons: hybrid.anomalyReasons,
    llmReview: hybrid.llmReview,
  };
}

// ---------------------------------------------------------------------------
// 공개 엔트리포인트 — queueAdapter BatchHandler
// ---------------------------------------------------------------------------

export async function handleIngestBatch(
  tenantId: string,
  items: IngestItem[],
  ingestedAt: string
): Promise<void> {
  const parsedMs = Date.parse(ingestedAt);
  const refMs = Number.isFinite(parsedMs) ? parsedMs : Date.now();

  const payloads: Array<{ id: string; payload: IngestedEventPayload }> = [];
  let failed = 0;
  for (let index = 0; index < items.length; index += 1) {
    try {
      const event = normalizeLine(items[index].raw, {
        format: items[index].format ?? 'auto',
        now: ingestedAt,
        sequence: index,
      });
      const payload = await buildPayload(event, tenantId, refMs);
      payloads.push({ id: payload.id, payload });
      bumpFormatStat(tenantId, event);
    } catch (err) {
      failed += 1;
      console.error(
        `[ingest-pipeline] 이벤트 처리 실패(tenant=${tenantId} idx=${index}):`,
        err instanceof Error ? err.message : err
      );
    }
  }

  if (payloads.length === 0) return; // 빈 배치는 saveEvents가 throw한다 — 사전 차단.
  await getPersistStore().saveEvents(tenantId, payloads);
  void getPersistStore()
    .writeAudit(tenantId, {
      actorEmail: 'ingest-webhook@system.local',
      action: 'events_ingested',
      detail: { count: payloads.length, failed, batchItems: items.length },
    })
    .catch((err: unknown) => {
      console.error('[ingest-pipeline] 감사 로그 기록 실패:', err);
    });

  // [P0 트리아지 에이전트] CRITICAL/WARNING 포함 배치 → 읽기 전용 자동 트리아지.
  // 비차단(void+catch): 트리아지 실패가 인제스트 응답/큐 소비를 죽이지 않는다.
  // 실행 권한은 없음 — 산출물은 audit_logs('agent_triage') 기록 + triage/alerts 노출만.
  void runTriageForBatch(
    tenantId,
    payloads.map(({ id, payload }) => toTriageSourceEvent(id, payload))
  ).catch((err: unknown) => {
    console.error('[triage-agent] 배치 트리아지 실패:', err);
  });

  // [P2 자율 응답 엔진] 복합 트리거 적중 배치 → 비파괴 액션 한정 자동 대응.
  // 비차단(void+catch): 자동 응답 실패가 인제스트 응답/큐 소비를 죽이지 않는다.
  // 킬스위치(기본 off)·드라이런(기본 on)·테넌트 예산/쿨다운은 엔진 내부에서 강제되며,
  // 파괴적 액션은 허용목록 수준에서 배제된다(autoRespond.ts).
  void runAutoRespondForBatch(
    tenantId,
    payloads.map(({ payload }) => toAutoRespondCandidate(payload))
  ).catch((err: unknown) => {
    console.error('[auto-respond] 배치 자동 응답 실패:', err);
  });

  // [통합 파이프라인 Step 2] 킬체인 상관분석 — 저장 이벤트 전체를 다시 묶어
  // 다단계 전술(2단계 이상) 흐름을 인시던트로 승격한다(audit_logs 재사용 영속화).
  // 비차단(void+catch): 상관분석 실패가 인제스트 응답/큐 소비를 죽이지 않는다.
  // 테넌트별 직렬 큐가 중복 실행을 막으므로 배치마다 호출해도 안전하다.
  void runKillChainCorrelation(tenantId).catch((err: unknown) => {
    console.error('[kill-chain-correlator] 배치 상관분석 실패:', err);
  });
}