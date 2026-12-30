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

/** runTriageForBatch 산출물 — 테스트 단정과 감사 로그 detail 의 단일 소스. */
export interface TriageRunResult {
  summary: string;
  source: 'llm' | 'deterministic';
  model: string | null;
  recommendedActions: TriageRecommendedAction[];
  criticalCount: number;
  warningCount: number;
  eventIds: string[];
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
    },
  });

  return result;
}
