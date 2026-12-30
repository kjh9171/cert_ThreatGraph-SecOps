/**
 * [통합 파이프라인] 킬체인 상관분석 → 인시던트 승격 엔진(서버 측).
 *
 * Step 2(하이브리드 탐지) 완료 후의 비차단 후처리다: handleIngestBatch가 배치
 * 영속화 직후 호출하며, 테넌트의 저장된 이벤트 전체를 `src/lib/killChain.ts`
 * 공용 엔진(프론트 computeKillChains와 동일 구현)으로 묶는다.
 *
 * 승격 규칙(명세):
 * - 묶음 키 = tenantId + srcIp + 대상 자산, 시간 창 기본 30분(인접 이벤트 간격
 *   초과 시 새 흐름으로 분리).
 * - `uniqueTacticCount >= 2`(서로 다른 전술 2단계 이상)인 흐름만 인시던트로
 *   승격한다. 단일 전술 반복은 스캔/노이즈로 간주해 승격 억제(저우선순위).
 * - riskScore = min(100, max(assetRiskScore) × 1.25) — 흐름 내 최고 기여 점수에
 *   연쇄 보너스 25%를 가산한다.
 *
 * 영속화 설계(신규 테이블 없음):
 * - audit_logs 재사용: action='kill_chain_incident', target=인시던트 ID,
 *   detail=인시던트 레코드 전체(+변경 감지용 signature).
 * - append-only 상태 머신: 상태가 바뀔 때마다 version+1로 새 행을 추가한다.
 *   loadAudit는 최신순(created_at DESC)이므로 ID별 첫 행 = 최신 상태.
 * - 무변경 배치에서는 audit을 쓰지 않는다(스팸 방지) — signature 비교.
 *
 * 동시성: 테넌트별 직렬 큐(인프로미스 체이닝)로 동일 테넌트의 상관분석이
 * 겹치지 않는다. 실패는 호출자(pipeline)가 catch해 인제스트를 죽이지 않는다.
 */
import { ATTACK_TACTICS } from '../../src/data/knowledgeBase.ts';
import {
  DEFAULT_KILL_CHAIN_WINDOW_MINUTES,
  groupKillChainFlows,
} from '../../src/lib/killChain.ts';
import type {
  AnalyzedEvent,
  KillChainIncidentRecord,
  SeverityLevel,
} from '../../src/types/security.ts';
import { getPersistStore, type AuditEntryRow } from '../db/persistStore.ts';

/** 킬체인 인시던트 감사 로그 action — GET /api/v1/incidents 재구성·파이프라인 상태 집계의 기준. */
export const KILL_CHAIN_INCIDENT_AUDIT_ACTION = 'kill_chain_incident';

/** 시스템(상관분석기)_origin 감사 로그 actor — 웹훅 인제스트 actor 관행과 동일. */
const CORRELATOR_ACTOR = 'kill-chain-correlator@system.local';

/** audit detail에 실리는 스테이지/이벤트 ID 상한 — 장시간 창·대량 배치의 detail 폭 보호. */
const MAX_STAGES = 100;

const VALID_SEVERITIES: readonly SeverityLevel[] = ['critical', 'high', 'medium', 'low'];
const VALID_STATUSES: readonly string[] = ['Active', 'Investigating', 'Contained'];

/** 전술 ID → 한국어 이름(모듈 로드 시 1회 구성). */
const TACTIC_NAME_BY_ID = new Map(ATTACK_TACTICS.map((tactic) => [tactic.id, tactic.nameKo]));

/** 저장 payload → AnalyzedEvent 방어적 변환(경계 검증 — app.ts isAnalyzedEventPayload와 동일 기준). */
function toAnalyzedEvent(payload: unknown): AnalyzedEvent | null {
  if (typeof payload !== 'object' || payload === null) return null;
  const candidate = payload as Partial<AnalyzedEvent>;
  if (
    typeof candidate.id !== 'string' ||
    candidate.id.length === 0 ||
    typeof candidate.timestamp !== 'string' ||
    typeof candidate.sourceIp !== 'string' ||
    typeof candidate.rawLog !== 'string' ||
    typeof candidate.attackId !== 'string'
  ) {
    return null;
  }
  return payload as AnalyzedEvent;
}

function finiteNumber(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function stringOr(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

/**
 * 인시던트 상태 지문 — eventIds·스테이지·점수·등급·상태의 스냅샷.
 * 동일 지문이면 상태 변화가 없다고 보고 audit을 쓰지 않는다(append-only 스팸 방지).
 */
function incidentSignature(record: KillChainIncidentRecord): string {
  return JSON.stringify({
    e: record.eventIds,
    s: record.stages,
    r: record.riskScore,
    v: record.severity,
    t: record.status,
  });
}

/**
 * 킬체인 흐름 1개 → 승격 인시던트 레코드 조립.
 *
 * riskScore 명세 공식: min(100, max(assetRiskScore) × 1.25).
 * assetRiskScore는 computeIngestionEventScore 산출물(이론적 상한 ≈ 25×1.5=37.5)이므로
 * 등급 임계값(35/25/12)은 이 스케일에 맞춰 보정했다 — 2전술 체인은 통상 medium,
 * 고중심성 다단계 체인에서 high/Active로 승격된다.
 */
function buildIncidentRecord(
  flow: {
    killChainId: string;
    key: { sourceIp: string };
    events: AnalyzedEvent[];
    uniqueTacticCount: number;
  },
  previous: KillChainIncidentRecord | null,
  nowIso: string
): KillChainIncidentRecord {
  const sorted = flow.events;
  const capped = sorted.slice(-MAX_STAGES);
  const stages = capped.map((event) => ({
    tacticId: event.tacticId,
    tacticNameKo: TACTIC_NAME_BY_ID.get(event.tacticId) ?? event.tacticId,
    attackId: event.attackId,
    capecId: event.capecId,
    eventId: event.id,
    timestamp: event.timestamp,
    userName: typeof event.userName === 'string' && event.userName.length > 0 ? event.userName : undefined,
  }));

  const maxScore = sorted.reduce(
    (acc, event) => Math.max(acc, finiteNumber(event.assetRiskScore)),
    0
  );
  const riskScore = Math.min(100, Math.round(maxScore * 1.25));
  const severity: SeverityLevel =
    riskScore >= 35 ? 'critical' : riskScore >= 25 ? 'high' : riskScore >= 12 ? 'medium' : 'low';
  const lastEvent = sorted[sorted.length - 1];
  const assetName = lastEvent.targetAssetName || lastEvent.dstIp || lastEvent.assetId;

  return {
    id: flow.killChainId,
    titleKo:
      flow.uniqueTacticCount >= 4
        ? `다단계 클라우드 침투 킬체인 (${flow.uniqueTacticCount}개 전술 연쇄 탐지)`
        : `연쇄 공격 체인 감지 (${flow.uniqueTacticCount}단계 전술 연계)`,
    assetId: lastEvent.assetId,
    assetName,
    sourceIp: flow.key.sourceIp,
    stages,
    compositeScore: riskScore,
    severity,
    status: riskScore >= 35 ? 'Active' : 'Investigating',
    recommendedActionKo:
      `즉시 공격 IP(${flow.key.sourceIp}) Egress/Ingress 차단, 관련 자격 증명 회전 및 ` +
      `영향 자산(${assetName}) 격리 검토가 필요합니다.`,
    version: previous ? previous.version + 1 : 1,
    riskScore,
    tacticIds: Array.from(new Set(sorted.map((event) => event.tacticId))).sort(),
    eventIds: capped.map((event) => event.id),
    firstSeenAt: previous?.firstSeenAt ?? nowIso,
    updatedAt: nowIso,
  };
}

/**
 * 감사 로그 행 → 인시던트 레코드 방어적 파싱.
 * 필수 필드(id)가 없거나 계약과 다르면 폐기(null) — 존재하지 않는 값을 추측하지 않는다.
 */
export function parseIncidentRow(row: AuditEntryRow): KillChainIncidentRecord | null {
  const detail = row.detail ?? {};
  const id = stringOr(detail.id) || row.target;
  if (!id) return null;
  const stagesRaw = Array.isArray(detail.stages) ? detail.stages : [];
  const stages = stagesRaw
    .filter((stage): stage is Record<string, unknown> => typeof stage === 'object' && stage !== null)
    .map((stage) => ({
      tacticId: stringOr(stage.tacticId),
      tacticNameKo: stringOr(stage.tacticNameKo) || stringOr(stage.tacticId),
      attackId: stringOr(stage.attackId),
      capecId: stringOr(stage.capecId),
      eventId: stringOr(stage.eventId),
      timestamp: stringOr(stage.timestamp),
      ...(typeof stage.userName === 'string' && stage.userName.length > 0
        ? { userName: stage.userName }
        : {}),
    }));
  const severity = VALID_SEVERITIES.includes(detail.severity as SeverityLevel)
    ? (detail.severity as SeverityLevel)
    : 'medium';
  const status = VALID_STATUSES.includes(stringOr(detail.status))
    ? (stringOr(detail.status) as KillChainIncidentRecord['status'])
    : 'Investigating';
  const version = Math.max(1, Math.floor(finiteNumber(detail.version, 1)));
  const riskScore = Math.max(0, Math.min(100, Math.round(finiteNumber(detail.riskScore))));
  return {
    id,
    titleKo: stringOr(detail.titleKo) || '킬체인 인시던트',
    assetId: stringOr(detail.assetId),
    assetName: stringOr(detail.assetName) || undefined,
    sourceIp: stringOr(detail.sourceIp),
    stages,
    compositeScore: Math.max(0, Math.min(100, Math.round(finiteNumber(detail.compositeScore, riskScore)))),
    severity,
    status,
    recommendedActionKo: stringOr(detail.recommendedActionKo),
    version,
    riskScore,
    tacticIds: Array.isArray(detail.tacticIds)
      ? detail.tacticIds.filter((value): value is string => typeof value === 'string')
      : [],
    eventIds: Array.isArray(detail.eventIds)
      ? detail.eventIds.filter((value): value is string => typeof value === 'string')
      : [],
    firstSeenAt: stringOr(detail.firstSeenAt) || row.createdAt,
    updatedAt: stringOr(detail.updatedAt) || row.createdAt,
  };
}

/** 인시던트 레코드 + 변경 감지 지문 — 상관분석기 내부 상태 비교용. */
export interface IncidentState {
  record: KillChainIncidentRecord;
  signature: string;
}

/**
 * 테넌트의 최신 인시던트 상태 조회 — audit_logs(actionPrefix) 최신순 행에서
 * ID별 첫 행(=최신 version)을 adopt한다. GET /api/v1/incidents·파이프라인 상태가 공용.
 */
export async function loadLatestIncidentStates(tenantId: string, limit = 1000): Promise<IncidentState[]> {
  const rows = await getPersistStore().loadAudit(tenantId, {
    limit,
    actionPrefix: KILL_CHAIN_INCIDENT_AUDIT_ACTION,
  });
  const states: IncidentState[] = [];
  const seen = new Set<string>();
  for (const row of rows) {
    const record = parseIncidentRow(row);
    if (!record || seen.has(record.id)) continue; // 최신순 첫 행만 adopt
    seen.add(record.id);
    states.push({ record, signature: stringOr(row.detail?.signature) });
  }
  return states.sort(
    (a, b) => b.record.updatedAt.localeCompare(a.record.updatedAt) || a.record.id.localeCompare(b.record.id)
  );
}

/** 최신 인시던트 레코드 목록 — API 응답용(지문 제외). */
export async function loadLatestIncidentRecords(tenantId: string, limit = 1000): Promise<KillChainIncidentRecord[]> {
  const states = await loadLatestIncidentStates(tenantId, limit);
  return states.map((state) => state.record);
}

/**
 * 테넌트 1회의 상관분석 실행 — 저장 이벤트 전체를 다시 묶어 승격/갱신이 필요한
 * 인시던트만 audit에 append한다.
 * @returns audit에 기록한(신규 승격+상태 변경) 인시던트 수
 */
export async function correlateTenantKillChains(tenantId: string): Promise<number> {
  const store = getPersistStore();
  const [stored, previousStates] = await Promise.all([
    store.loadEvents(tenantId),
    loadLatestIncidentStates(tenantId),
  ]);

  const events: AnalyzedEvent[] = [];
  for (const entry of stored) {
    const event = toAnalyzedEvent(entry.payload);
    if (event) events.push(event);
  }

  const previousById = new Map(previousStates.map((state) => [state.record.id, state]));
  const flows = groupKillChainFlows(events, {
    tenantId,
    windowMinutes: DEFAULT_KILL_CHAIN_WINDOW_MINUTES,
  });

  const nowIso = new Date().toISOString();
  let promoted = 0;
  for (const flow of flows) {
    // 킬체인 성립 조건: 서로 다른 전술 2단계 이상 — 단일 전술 반복은 승격 억제.
    if (flow.uniqueTacticCount < 2) continue;
    const previous = previousById.get(flow.killChainId) ?? null;
    const record = buildIncidentRecord(flow, previous?.record ?? null, nowIso);
    const signature = incidentSignature(record);
    if (previous && previous.signature === signature) continue; // 무변경 — audit spam 방지
    promoted += 1;
    await store.writeAudit(tenantId, {
      actorEmail: CORRELATOR_ACTOR,
      action: KILL_CHAIN_INCIDENT_AUDIT_ACTION,
      target: record.id,
      detail: { ...record, signature },
    });
  }
  return promoted;
}

// ---------------------------------------------------------------------------
// 테넌트별 직렬 큐 — 동일 테넌트의 상관분석 중복 실행 방지(인프로미스 체이닝)
// ---------------------------------------------------------------------------

const tenantQueues = new Map<string, Promise<void>>();

/**
 * 킬체인 상관분석 실행(비차단 엔트리포인트) — 테넌트 큐에 직렬로 편입된다.
 * 반환 promise는 실패할 수 있다(호출자는 void+catch로 인제스트를 보호).
 */
export function runKillChainCorrelation(tenantId: string): Promise<void> {
  const previous = tenantQueues.get(tenantId) ?? Promise.resolve();
  const task = previous
    .catch(() => undefined)
    .then(() => correlateTenantKillChains(tenantId))
    .then(() => undefined);
  tenantQueues.set(tenantId, task);
  const settle = () => {
    if (tenantQueues.get(tenantId) === task) tenantQueues.delete(tenantId);
  };
  void task.then(settle, settle);
  return task;
}

/** 테스트 격리용 — 테넌트 큐 상태 초기화. */
export function resetKillChainCorrelationForTests(): void {
  tenantQueues.clear();
}