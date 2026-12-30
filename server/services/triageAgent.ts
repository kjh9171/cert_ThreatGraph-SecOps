/**
 * [P0 트리아지 에이전트] 읽기 전용 자동 트리아지 — 인제스트 배치 영속화 후 비차단 후처리.
 *
 * 설계 원칙:
 * - 읽기 전용: 이 모듈은 어떤 SOAR 액션도 실행하지 않는다. 산출물(요약+추천 조치)은
 *   audit_logs(action='agent_triage')에 기록되고 GET /api/v1/triage/alerts 로 노출된다.
 *   실제 실행은 기존 승인 게이트(approved:true + requireRole('admin','responder'))를
 *   통과한 사람이 수동 승인할 때만 일어난다.
 * - 프롬프트 인젝션 방어: LLM 에비던스에 원시 로그(rawLog)를 절대 싣지 않는다.
 *   구조화 필드(공격 ID·IP·점수·시각)만 전달하며 질문 지시문은 고정 문자열이다.
 * - 결정론적 폴백: LLM(루프백 전용 copilotLlm)이 쿨다운/한도/장애로 null을 반환하면
 *   규칙 기반 한국어 요약을 그대로 기록한다(503을 던지지 않는다).
 * - 테넌트 격리: writeAudit/loadAudit 는 모두 tenantId 스코프다.
 */
import { isIP } from 'node:net';
import { getPersistStore } from '../db/persistStore.ts';
import { generateCopilotAnswer, type CopilotEvidenceItem } from './copilotLlm.ts';
// [P1] 증거 팩 — ATT&CK 공식 카탈로그(빌드 타임 변환 산출물, 버전 핀)와 공유 타입.
// attackCatalog.ts는 프론트엔드 번들 제외 원칙(헤더 주석)을 지키되, 서버(tsx)에서는
// check-attack-ids.ts와 동일한 selective import 선례대로 사용한다.
import { OFFICIAL_TACTICS, OFFICIAL_TECHNIQUES } from '../../src/data/generated/attackCatalog.ts';
import type {
  TriageAttackMapping,
  TriageEvidencePack,
  TriageReasoning,
  TriageSimilarEvent,
} from '../../src/types/security.ts';

/** 트리아지 이력의 감사 로그 action 값 — loadAudit(actionPrefix) 필터와 일치. */
export const TRIAGE_AGENT_AUDIT_ACTION = 'agent_triage';

/** 트리아지를 트리거하는 위협 등급 — SAFE/CAUTION 은 에이전트를 태우지 않는다(노이즈 방지). */
const TRIAGE_TRIGGER_LEVELS = new Set(['CRITICAL', 'WARNING']);

/** 테넌트당 LLM 호출 최소 간격 — 인제스트 폭주 시 일일 쿼터/브레이커 고갈을 막는다. */
const TRIAGE_LLM_MIN_INTERVAL_MS = 120_000;

/** LLM 에비던스에 싣는 플래그 이벤트 상한. */
const TRIAGE_MAX_EVIDENCE = 5;

/** 추천 조치 1건 — soar/execute 계약(action/target)과 호환되는 제안 형식. */
export interface TriageRecommendedAction {
  action: string;
  target: string;
  rationale: string;
}

/** 트리아지 입력 이벤트 — 페이로드에서 방어적으로 추출한 구조화 필드만 담는다. */
export interface TriageSourceEvent {
  id: string;
  sourceIp: string;
  threatLevel: string;
  attackId: string;
  assetName: string;
  /** 0~100 척도(combinedScore×100) — LLM 에비던스의 riskScore 용. */
  riskScore: number;
  timestamp: string;
}

/**
 * 임의 페이로드(미검증 unknown)에서 TriageSourceEvent 를 안전 추출한다.
 * 필드 누락/타입 불일치는 빈 문자열·0 으로 정규화한다 — 존재하지 않는 값을 추측하지 않는다.
 */
export function toTriageSourceEvent(id: string, payload: unknown): TriageSourceEvent {
  const row = (payload ?? {}) as Record<string, unknown>;
  const str = (key: string): string => (typeof row[key] === 'string' ? (row[key] as string) : '');
  const combined = typeof row.combinedScore === 'number' ? (row.combinedScore as number) : 0;
  return {
    id,
    sourceIp: str('sourceIp'),
    threatLevel: str('threatLevel'),
    attackId: str('attackId'),
    assetName: str('targetAssetName') || str('assetId') || 'Unknown',
    riskScore: Math.round(Math.max(0, Math.min(100, combined * 100))),
    timestamp: str('timestamp'),
  };
}

/**
 * 외부 공용 IP 판별 — block_ip 추천 후보 선별용.
 * 사설(RFC1918)/루프백/링크 로컬/CGNAT 대역과 'Unknown'·비IP 값은 제외한다.
 * SOAR 실행 자체는 서버의 approved+requireRole 게이트가 별도 강제한다.
 */
export function isExternalPublicIp(value: string): boolean {
  if (!value || value === 'Unknown') return false;
  const version = isIP(value);
  if (version === 0) return false;
  if (version === 6) {
    const lower = value.toLowerCase();
    if (lower === '::1' || lower.startsWith('fe80') || /^f[cd]/.test(lower)) return false;
    return true;
  }
  const [a, b] = value.split('.').map(Number);
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 169 && b === 254) return false; // 링크 로컬
  if (a === 172 && b >= 16 && b <= 31) return false; // RFC1918
  if (a === 192 && b === 168) return false; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT(RFC6598)
  return true;
}

/**
 * 결정론적 추천 조치 파생 — copilot/analyze 와 트리아지 에이전트가 공유한다.
 * 외부 소스 IP 상위 3건 block_ip + CRITICAL 존재 시 notify_telegram.
 * 실행 권한을 부여하지 않는 '제안'이며, 실행은 승인 모달 경유 수동 게이트를 통과해야 한다.
 */
export function deriveTriageRecommendedActions(
  events: TriageSourceEvent[]
): TriageRecommendedAction[] {
  const srcIpCounts = new Map<string, number>();
  let criticalCount = 0;
  for (const event of events) {
    if (event.threatLevel === 'CRITICAL') criticalCount += 1;
    if (isExternalPublicIp(event.sourceIp)) {
      srcIpCounts.set(event.sourceIp, (srcIpCounts.get(event.sourceIp) ?? 0) + 1);
    }
  }
  const recommendedActions: TriageRecommendedAction[] = [];
  const topIps = [...srcIpCounts.entries()].sort((a, b) => b[1] - a[1]);
  for (const [ip, count] of topIps.slice(0, 3)) {
    recommendedActions.push({
      action: 'block_ip',
      target: ip,
      rationale: `최근 ${events.length}건 중 ${count}회 출현한 외부 소스 IP`,
    });
  }
  if (criticalCount > 0) {
    recommendedActions.push({
      action: 'notify_telegram',
      target: 'security-channel',
      rationale: `CRITICAL 등급 이벤트 ${criticalCount}건 감지`,
    });
  }
  return recommendedActions;
}

// ---------------------------------------------------------------------------
// [P1 트리아지 증거 팩] ATT&CK 매핑 · 유사 이벤트 · 판정 근거(reasoning trace)
//
// 원칙:
// - 카탈로그 매핑은 버전 핀된 공식 산출물만 사용한다. 미등록 ID는 techniqueName=null
//   로 정직 표기하고, 폐기/취소 기법은 deprecatedOrRevoked=true로 무효 표시한다
//   (추측 매핑 금지 — check-attack 규율과 동일).
// - 유사 이벤트는 persistStore.loadEvents(tenantId)의 테넌트 스코프 결과에서만 조회한다
//   (크로스 테넌트 조회 구조적으로 불가). 원시 로그(payload)는 노출하지 않고
//   toTriageSourceEvent로 추출한 구조화 필드만 싣는다.
// - reasoning trace는 결정론적 한국어 단계다. LLM 산출물을 근거로 삼지 않는다.
// ---------------------------------------------------------------------------

/** 기법 ID → 카탈로그 항목(폐기/취소 포함 전체 — 무효 판별까지 한 번에 수행) */
const TECHNIQUE_BY_ID = new Map(OFFICIAL_TECHNIQUES.map((technique) => [technique.id, technique]));

/** 전술 ID → 카탈로그 항목(폐기 전술 제외) */
const TACTIC_BY_ID = new Map(
  OFFICIAL_TACTICS.filter((tactic) => !tactic.deprecated).map((tactic) => [tactic.id, tactic])
);

/** 증거 팩에 싣는 기법 매핑 상한(가독성 + detail 크기). */
const EVIDENCE_MAX_ATTACKS = 5;

/** 증거 팩에 싣는 유사 이벤트 목록 상한(총 건수는 similarEventCount로 별도 표기). */
const EVIDENCE_MAX_SIMILAR = 10;

/**
 * 플래그 이벤트의 기법 ID를 공식 카탈로그에 매핑한다.
 * 출현 횟수 상위 최대 EVIDENCE_MAX_ATTACKS건. 카탈로그 미등록 기법은
 * techniqueName=null로 남긴다(화면에서 '카탈로그 미등록'으로 정직 표기).
 */
export function buildTriageAttackMapping(flagged: TriageSourceEvent[]): TriageAttackMapping[] {
  const counts = new Map<string, number>();
  for (const event of flagged) {
    if (!event.attackId || event.attackId === 'UNKNOWN') continue;
    counts.set(event.attackId, (counts.get(event.attackId) ?? 0) + 1);
  }
  const top = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, EVIDENCE_MAX_ATTACKS);
  return top.map(([attackId, eventCount]) => {
    const technique = TECHNIQUE_BY_ID.get(attackId);
    const tacticIds = technique ? technique.tacticIds : [];
    return {
      attackId,
      techniqueName: technique ? technique.name : null,
      tacticIds,
      tacticNames: tacticIds
        .map((id) => TACTIC_BY_ID.get(id)?.name)
        .filter((name): name is string => typeof name === 'string'),
      deprecatedOrRevoked: technique ? technique.deprecated || technique.revoked : false,
      eventCount,
    };
  });
}

/**
 * 현재 배치 외 '유사 이벤트'를 조회한다 — 동일 소스 IP 또는 동일 기법이 1개 이상
 * 일치하는 테넌트 이벤트. loadEvents(tenantId)는 테넌트 스코프이므로 교차 테넌트
 * 노출은 구조적으로 차단된다. 스토어 장애 시에도 트리아지 산출물을 지키기 위해
 * 빈 결과로 강등한다(throws 하지 않음).
 */
export async function buildTriageSimilarEvents(
  tenantId: string,
  flagged: TriageSourceEvent[]
): Promise<{ events: TriageSimilarEvent[]; count: number }> {
  const flaggedIds = new Set(flagged.map((event) => event.id));
  const sourceIps = new Set(
    flagged.map((event) => event.sourceIp).filter((ip) => ip !== '' && ip !== 'Unknown')
  );
  const attackIds = new Set(
    flagged.map((event) => event.attackId).filter((id) => id !== '' && id !== 'UNKNOWN')
  );
  try {
    const persisted = await getPersistStore().loadEvents(tenantId);
    const matched: TriageSimilarEvent[] = [];
    const seenIds = new Set<string>();
    for (const row of persisted) {
      if (flaggedIds.has(row.id) || seenIds.has(row.id)) continue;
      const ev = toTriageSourceEvent(row.id, row.payload);
      const ipMatch = ev.sourceIp !== '' && sourceIps.has(ev.sourceIp);
      const attackMatch = ev.attackId !== 'UNKNOWN' && attackIds.has(ev.attackId);
      if (!ipMatch && !attackMatch) continue;
      seenIds.add(row.id);
      matched.push({
        eventId: row.id,
        sourceIp: ev.sourceIp,
        attackId: ev.attackId,
        threatLevel: ev.threatLevel,
        timestamp: ev.timestamp,
      });
    }
    // ISO-8601 문자열은 사전순 == 시간순 — 최신순 정렬 후 상한 자른다.
    matched.sort((a, b) => (a.timestamp < b.timestamp ? 1 : a.timestamp > b.timestamp ? -1 : 0));
    return { events: matched.slice(0, EVIDENCE_MAX_SIMILAR), count: matched.length };
  } catch (err) {
    console.warn('[triage-agent] 유사 이벤트 조회 실패 — 증거 팩을 빈 상태로 강등:', err);
    return { events: [], count: 0 };
  }
}

/**
 * 추천 조치별 결정론적 한국어 판정 근거(reasoning trace)를 파생한다.
 * 각 단계는 사람이 승인 전에 검증할 수 있는 사실(출현 횟수·카탈로그 매핑·유사 이벤트
 * 수)만 인용하며, 실행은 승인 게이트를 통과해야 함을 명시한다.
 */
export function buildTriageReasoning(
  flagged: TriageSourceEvent[],
  recommendedActions: TriageRecommendedAction[],
  attackMapping: TriageAttackMapping[],
  similarEventCount: number
): TriageReasoning[] {
  const srcIpCounts = new Map<string, number>();
  let criticalCount = 0;
  for (const event of flagged) {
    if (event.threatLevel === 'CRITICAL') criticalCount += 1;
    if (isExternalPublicIp(event.sourceIp)) {
      srcIpCounts.set(event.sourceIp, (srcIpCounts.get(event.sourceIp) ?? 0) + 1);
    }
  }
  const attackLabel =
    attackMapping.length > 0
      ? attackMapping
          .map((m) => `${m.attackId}${m.techniqueName ? `(${m.techniqueName})` : '(카탈로그 미등록)'}`)
          .join(', ')
      : 'ATT&CK 매핑 없음(기법 미상)';

  return recommendedActions.map((rec) => {
    const steps: string[] = [];
    if (rec.action === 'block_ip') {
      const count = srcIpCounts.get(rec.target) ?? 0;
      steps.push(
        `플래그 이벤트 ${flagged.length}건 중 외부 공용 IP ${rec.target}이(가) ${count}회 출현`
      );
      steps.push(`ATT&CK 매핑: ${attackLabel}`);
      steps.push(
        similarEventCount > 0
          ? `유사 이벤트 ${similarEventCount}건(동일 소스 IP 또는 기법)이 현재 배치 외 확인됨`
          : '동일 소스 IP/기법의 유사 이벤트는 감지되지 않음(단발성 출현 가능)'
      );
      steps.push(
        `block_ip 실행 시 해당 IP의 유입 트래픽이 차단됩니다. 실행은 승인 게이트(approved:true + admin/responder 역할)를 통과해야 합니다.`
      );
    } else if (rec.action === 'notify_telegram') {
      steps.push(`CRITICAL 등급 이벤트 ${criticalCount}건 감지`);
      steps.push(`ATT&CK 매핑: ${attackLabel}`);
      steps.push(`보안 담당자 채널로 즉시 통보하며, 실행 이력은 감사 로그에 기록됩니다.`);
    } else {
      steps.push(rec.rationale);
      steps.push(
        `실행은 승인 게이트(approved:true + admin/responder 역할)를 통과해야 합니다.`
      );
    }
    return { action: rec.action, target: rec.target, steps };
  });
}

/**
 * runTriageForBatch용 증거 팩 조립 — 매핑은 동기, 유사 이벤트는 스토어 조회(비동기).
 * similarCount는 reasoning에도 인용되므로 조립 순서에 의미가 있다.
 */
async function buildTriageEvidencePack(
  tenantId: string,
  flagged: TriageSourceEvent[],
  recommendedActions: TriageRecommendedAction[]
): Promise<TriageEvidencePack> {
  const attackMapping = buildTriageAttackMapping(flagged);
  const similar = await buildTriageSimilarEvents(tenantId, flagged);
  return {
    attackMapping,
    similarEvents: similar.events,
    similarEventCount: similar.count,
    reasoning: buildTriageReasoning(flagged, recommendedActions, attackMapping, similar.count),
  };
}

/** runTriageForBatch 산출물 — 테스트 단정과 감사 로그 detail 의 단일 소스. */
export interface TriageRunResult {
  summary: string;
  source: 'llm' | 'deterministic';
  model: string | null;
  recommendedActions: TriageRecommendedAction[];
  criticalCount: number;
  warningCount: number;
  eventIds: string[];
  /** [P1] 증거 팩 — ATT&CK 매핑·유사 이벤트·판정 근거(원클릭 승인 검증용) */
  evidence: TriageEvidencePack;
}

const lastLlmAtMsByTenant = new Map<string, number>();

/** 테스트 격리용 — 테넌트별 LLM 쿨다운 상태 초기화. */
export function resetTriageAgentForTests(): void {
  lastLlmAtMsByTenant.clear();
}

/** 트리아지 에이전트 킬 스위치 — TRIAGE_AGENT_ENABLED=false 이면 비활성(기본 활성, 읽기 전용). */
export function isTriageAgentEnabled(): boolean {
  return (process.env.TRIAGE_AGENT_ENABLED ?? 'true').toLowerCase() !== 'false';
}

/**
 * 인제스트 배치 후처리 트리아지 — CRITICAL/WARNING 이벤트가 1건 이상이면 요약을
 * 생성해 audit_logs(action='agent_triage')에 기록하고 결과를 반환한다.
 * 해당 없으면 null(감사 로그 미작성). 호출부(pipeline)는 void + catch 로 비차단 실행한다.
 */
export async function runTriageForBatch(
  tenantId: string,
  events: TriageSourceEvent[]
): Promise<TriageRunResult | null> {
  if (!isTriageAgentEnabled()) return null;

  const flagged = events.filter((event) => TRIAGE_TRIGGER_LEVELS.has(event.threatLevel));
  if (flagged.length === 0) return null;

  const criticalCount = flagged.filter((event) => event.threatLevel === 'CRITICAL').length;
  const warningCount = flagged.length - criticalCount;

  const attackCounts = new Map<string, number>();
  for (const event of flagged) {
    if (event.attackId && event.attackId !== 'UNKNOWN') {
      attackCounts.set(event.attackId, (attackCounts.get(event.attackId) ?? 0) + 1);
    }
  }
  const topAttack = [...attackCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;

  const recommendedActions = deriveTriageRecommendedActions(flagged);

  // [P1] 증거 팩 조립 — ATT&CK 매핑(동기) + 유사 이벤트(테넌트 스코프 스토어 조회).
  // 실패 시에도 트리아지 산출물(요약·추천)은 유지되어야 하므로 buildTriageSimilarEvents
  // 는 예외를 던지지 않고 빈 결과로 강등한다.
  const evidence = await buildTriageEvidencePack(tenantId, flagged, recommendedActions);

  // 1차: 결정론적 요약(항상 생성 — LLM 실패 시 이 값이 최종 산출물이 된다).
  let summary =
    `고위험 이벤트 ${flagged.length}건 감지(CRITICAL ${criticalCount} / WARNING ${warningCount})` +
    (topAttack ? `, 최다 기법 ${topAttack}` : '') +
    (recommendedActions.length > 0
      ? `. 추천 조치 ${recommendedActions.length}건(외부 IP 차단·통보)이 제안되었습니다.`
      : '') +
    ' Copilot 패널에서 확인 후 수동 승인해 주세요.';
  let source: 'llm' | 'deterministic' = 'deterministic';
  let model: string | null = null;

  // 2차: LLM 요약 enrich — 테넌트당 쿨다운 내에서는 호출하지 않는다(쿼터 보호).
  const now = Date.now();
  const lastLlmAtMs = lastLlmAtMsByTenant.get(tenantId) ?? 0;
  if (now - lastLlmAtMs >= TRIAGE_LLM_MIN_INTERVAL_MS) {
    lastLlmAtMsByTenant.set(tenantId, now);
    try {
      const evidence: CopilotEvidenceItem[] = flagged.slice(0, TRIAGE_MAX_EVIDENCE).map((event) => ({
        id: event.id,
        attackId: event.attackId || 'UNKNOWN',
        attackType: event.attackId || 'UNKNOWN',
        srcIp: event.sourceIp || 'Unknown',
        dstAssetName: event.assetName,
        riskScore: event.riskScore,
        timestamp: event.timestamp,
      }));
      const llmResult = await generateCopilotAnswer(
        tenantId,
        '새로 유입된 고위험 보안 이벤트들을 한국어 3~4문장으로 트리아지하고, 우선순위와 즉각 대응 방향을 제시해 주세요.',
        {
          org: {
            score: Math.round((flagged.reduce((sum, event) => sum + event.riskScore, 0) / flagged.length) * 10) / 10,
            level: criticalCount > 0 ? 'CRITICAL' : 'WARNING',
            eventCount: flagged.length,
            topAttackType: topAttack,
          },
          totalActive: flagged.length,
          evidence,
        }
      );
      if (llmResult) {
        summary = llmResult.answer;
        source = 'llm';
        model = llmResult.model;
      }
    } catch (err) {
      // LLM 실패는 정상 폴백 경로다 — 결정론적 요약으로 계속 진행한다.
      console.warn('[triage-agent] LLM 요약 실패 — 결정론적 폴백:', err);
    }
  }

  const result: TriageRunResult = {
    summary,
    source,
    model,
    recommendedActions,
    criticalCount,
    warningCount,
    eventIds: flagged.map((event) => event.id),
    evidence,
  };

  await getPersistStore().writeAudit(tenantId, {
    actorEmail: 'triage-agent@system.local',
    action: TRIAGE_AGENT_AUDIT_ACTION,
    target: flagged[0]?.id ?? '',
    detail: {
      eventIds: result.eventIds,
      criticalCount,
      warningCount,
      topAttackType: topAttack,
      summary,
      source,
      model,
      recommendedActions,
      evidence,
    },
  });

  return result;
}
