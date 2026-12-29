/**
 * [Phase 1] AI Copilot(베타) — 결정론적 규칙 엔진.
 *
 * 설계 원칙(환각 금지):
 * - Gemini 대화형/실커넥터는 Phase 2. Phase 1은 현재 대시보드 데이터
 *   (Risk Score·이벤트·SOAR 실행 이력)만으로 신뢰할 수 있는 답을 생성한다.
 * - 모든 출력은 순수 함수 — 입력 데이터 외에는 아무것도 추측하지 않는다.
 * - 추천 액션은 점수된 활성 이벤트에서 결정론적으로 파생되며,
 *   최근 실행 이력과 (action, target) 중복은 제거한다.
 *
 * 활성(위협) 이벤트 판정 기준은 대시보드와 동일하다:
 *   labelStatus !== 'BENIGN' && labelStatus !== 'UNKNOWN' && attackId !== 'UNKNOWN'
 */
import type {
  AnalyzedEvent,
  EnrichedSecurityEvent,
  PipelineStageHealth,
  PipelineStageId,
  PipelineStageStatus,
  PipelineStatusResponse,
  SoarAction,
  SoarExecutionRecord,
} from '../types/security';
import type { OrgRiskScoreResult } from './riskScore';
import { RISK_LEVEL_META } from './riskScore';
import { soarActionLabel } from './soar';

// ---------------------------------------------------------------------------
// 추천 액션 파생
// ---------------------------------------------------------------------------

/**
 * 자격 증명 공격 패턴 — 공식 ATT&CK 카탈로그(knowledgeBase.ts)에 근거:
 * - T1078(유효 계정 도용) → CAPEC-115/151
 * - T1110(무차별 대입/크리덴셜 스터핑) → CAPEC-49
 * - T1574(JWT/OAuth 토큰 탈취) → CAPEC-196/63
 */
const CREDENTIAL_ATTACK_IDS: ReadonlySet<string> = new Set(['T1078', 'T1110', 'T1574']);
const CREDENTIAL_CAPEC_IDS: ReadonlySet<string> = new Set([
  'CAPEC-49',
  'CAPEC-115',
  'CAPEC-151',
  'CAPEC-196',
  'CAPEC-63',
]);

/** 같은 소스 IP에 이 수 이상의 활성 이벤트가 모이면 IP 차단을 추천한다. */
const BLOCK_MIN_EVENTS = 2;
/** 조직 Risk Score가 이 값 이상이면 Telegram 즉시 알림을 추천한다. */
const ORG_NOTIFY_SCORE = 60;
/** 추천 최대 건수 — 대시보드 사이드패널 가독성 한계. */
const MAX_RECOMMENDATIONS = 4;

export interface CopilotRecommendation {
  /** 결정론적 ID — `${action}:${target}` (실행 이력 중복 제거 키와 동일) */
  id: string;
  action: SoarAction;
  target: string;
  rationaleKo: string;
  /** 근거 이벤트 ID (없으면 빈 배열) */
  evidenceEventIds: string[];
  severity: 'high' | 'medium' | 'low';
}

export interface CopilotInput {
  events: EnrichedSecurityEvent[];
  org: OrgRiskScoreResult;
  recentExecutions: SoarExecutionRecord[];
}

/** 활성(위협) 이벤트 — 대시보드 Active 집계와 동일 기준. */
export function isActiveThreatEvent(event: EnrichedSecurityEvent): boolean {
  return (
    event.labelStatus !== 'BENIGN' &&
    event.labelStatus !== 'UNKNOWN' &&
    event.attackId !== 'UNKNOWN'
  );
}

function sumRiskScore(events: EnrichedSecurityEvent[]): number {
  return events.reduce((sum, event) => sum + event.riskScore, 0);
}

/**
 * Recommended Actions 파생 규칙(우선순위 순, 최대 4건):
 * 1. 점수된 이벤트 ≥2건인 상위 srcIp → block_ip (최대 2건)
 * 2. 자격 증명 공격 패턴 감지 → revoke_credentials (최대 1건, 타깃=대상 자산명)
 * 3. 최고 위험 이벤트 → create_ticket
 * 4. 조직 Risk Score ≥ 60 → notify_telegram
 * 최근 실행 이력과 (action, target) 중복은 제거한다.
 */
export function deriveCopilotRecommendations(input: CopilotInput): CopilotRecommendation[] {
  const active = input.events.filter(isActiveThreatEvent);
  const executedKeys = new Set(
    input.recentExecutions.map((record) => `${record.action}:${record.target}`)
  );
  const recommendations: CopilotRecommendation[] = [];

  const push = (rec: CopilotRecommendation): void => {
    if (recommendations.length >= MAX_RECOMMENDATIONS) return;
    const key = `${rec.action}:${rec.target}`;
    if (executedKeys.has(key)) return;
    executedKeys.add(key);
    recommendations.push(rec);
  };

  // 1) 상위 공격 IP → IP 차단 (이벤트 수 ≥ 2, 합산 위험도 내림차순, 최대 2건)
  const byIp = new Map<string, EnrichedSecurityEvent[]>();
  for (const event of active) {
    const list = byIp.get(event.srcIp) ?? [];
    list.push(event);
    byIp.set(event.srcIp, list);
  }
  const topIps = [...byIp.entries()]
    .filter(([, list]) => list.length >= BLOCK_MIN_EVENTS)
    .sort((a, b) => sumRiskScore(b[1]) - sumRiskScore(a[1]))
    .slice(0, 2);
  for (const [srcIp, list] of topIps) {
    const total = sumRiskScore(list);
    push({
      id: `block_ip:${srcIp}`,
      action: 'block_ip',
      target: srcIp,
      rationaleKo: `${srcIp}에서 활성 위협 이벤트 ${list.length}건(합산 위험도 ${Math.round(total)}점)이 감지되었습니다. 방화벽 차단을 권장합니다.`,
      evidenceEventIds: list.slice(0, 5).map((event) => event.id),
      severity: 'high',
    });
  }

  // 2) 자격 증명 공격 패턴 → 자격 증명 폐기 (최대 1건)
  const credentialEvent = active.find(
    (event) =>
      CREDENTIAL_ATTACK_IDS.has(event.attackId) || CREDENTIAL_CAPEC_IDS.has(event.capecId)
  );
  if (credentialEvent) {
    const assetName = credentialEvent.dstAsset.name;
    push({
      id: `revoke_credentials:${assetName}`,
      action: 'revoke_credentials',
      target: assetName,
      rationaleKo: `${assetName}에서 자격 증명 공격 패턴(${credentialEvent.attackId}/${credentialEvent.capecId})이 감지되었습니다. 관련 자격 증명·세션의 즉시 폐기를 권장합니다.`,
      evidenceEventIds: [credentialEvent.id],
      severity: 'high',
    });
  }

  // 3) 최고 위험 이벤트 → 티켓 생성
  const topEvent = active.reduce<EnrichedSecurityEvent | null>(
    (best, event) => (!best || event.riskScore > best.riskScore ? event : best),
    null
  );
  if (topEvent) {
    push({
      id: `create_ticket:${topEvent.id}`,
      action: 'create_ticket',
      target: `[SecOps] ${topEvent.attackType} 대응 — ${topEvent.dstAsset.name}`,
      rationaleKo: `최고 위험 이벤트입니다(${topEvent.id} · ${topEvent.attackType} · 위험도 ${Math.round(topEvent.riskScore)}점). 티켓을 생성해 후속 조치를 추적하는 것을 권장합니다.`,
      evidenceEventIds: [topEvent.id],
      severity: topEvent.riskScore >= 50 ? 'high' : 'medium',
    });
  }

  // 4) 조직 Risk Score ≥ 60 → Telegram 즉시 알림
  if (input.org.score >= ORG_NOTIFY_SCORE) {
    push({
      id: 'notify_telegram:org',
      action: 'notify_telegram',
      target: '조직 Risk Score 경보',
      rationaleKo: `조직 위험도가 ${input.org.score}점에 도달했습니다. 보안팀 즉시 알림(Telegram) 전송을 권장합니다.`,
      evidenceEventIds: [],
      severity: input.org.score >= 80 ? 'high' : 'medium',
    });
  }

  return recommendations;
}

// ---------------------------------------------------------------------------
// 결정론적 Q&A (키워드 규칙 기반 — 데이터 외 추측 금지)
// ---------------------------------------------------------------------------

export interface CopilotAnswer {
  question: string;
  answerKo: string;
  /** 근거로 인용한 이벤트 ID(있을 때만) */
  eventIds: string[];
  /** [Phase 2] 답변 출처 — LLM(인용 검증 통과) 또는 결정론 폴백. 규칙 엔진 자체는 미설정. */
  source?: 'llm' | 'deterministic';
}

interface CopilotContext {
  events: EnrichedSecurityEvent[];
  org: OrgRiskScoreResult;
  recentExecutions: SoarExecutionRecord[];
}

function topAttackSummary(active: EnrichedSecurityEvent[]): string {
  const counts = new Map<string, { count: number; score: number }>();
  for (const event of active) {
    const entry = counts.get(event.attackType) ?? { count: 0, score: 0 };
    entry.count += 1;
    entry.score += event.riskScore;
    counts.set(event.attackType, entry);
  }
  const ranked = [...counts.entries()].sort((a, b) => b[1].score - a[1].score);
  if (ranked.length === 0) return '';
  return ranked
    .slice(0, 3)
    .map(([type, entry]) => `${type} ${entry.count}건(${Math.round(entry.score)}점)`)
    .join(', ');
}

function topIpSummary(active: EnrichedSecurityEvent[]): string {
  const byIp = new Map<string, { count: number; score: number; assets: Set<string> }>();
  for (const event of active) {
    const entry = byIp.get(event.srcIp) ?? { count: 0, score: 0, assets: new Set<string>() };
    entry.count += 1;
    entry.score += event.riskScore;
    entry.assets.add(event.dstAsset.name);
    byIp.set(event.srcIp, entry);
  }
  const ranked = [...byIp.entries()].sort((a, b) => b[1].score - a[1].score);
  if (ranked.length === 0) return '';
  const [srcIp, entry] = ranked[0] as [string, { count: number; score: number; assets: Set<string> }];
  return `${srcIp} — 이벤트 ${entry.count}건, 합산 위험도 ${Math.round(entry.score)}점, 대상 자산 ${entry.assets.size}개`;
}

/**
 * 키워드 규칙 Q&A — 규칙 우선순위:
 * 1) risk/위험도/점수/레벨 → 조직 Risk Score 요약
 * 2) ip/공격자/출처 → 최고 위험 소스 IP
 * 3) 공격 유형/취약/무엇이 → 공격 유형 TOP3
 * 4) 권장/조치/먼저/대응 → Recommended Actions 요약
 * 5) soar/실행/차단 이력 → 최근 실행 이력 요약
 * 6) 이벤트/건수/수집/24시간 → 수집·이벤트 통계
 * 7) 도우미/도움/무엇을 할 수 → 기능 소개
 * 해당 없으면 null — 없는 답을 지어내지 않는다.
 */
export function answerCopilotQuestion(questionRaw: string, context: CopilotContext): CopilotAnswer | null {
  const question = questionRaw.trim();
  if (question.length === 0) return null;
  const q = question.toLowerCase();
  const active = context.events.filter(isActiveThreatEvent);
  const respond = (answerKo: string, eventIds: string[] = []): CopilotAnswer => ({
    question,
    answerKo,
    eventIds,
  });

  const noData = '현재 활성 위협 이벤트가 없어 답변할 데이터가 없습니다. 로그를 수집한 후 다시 질문해 주세요.';

  // 1) 조직 위험도
  if (/(risk|위험도|위험 점수|점수|레벨|level)/.test(q)) {
    if (active.length === 0 && context.org.eventCount === 0) return respond(noData);
    const levelKo = RISK_LEVEL_META[context.org.level].labelKo;
    return respond(
      `현재 조직 Risk Score는 ${context.org.score}점(${levelKo})입니다. ` +
        `기간 내 이벤트 ${context.org.eventCount}건이 반영되었습니다.` +
        (context.org.topAttackType
          ? ` 최다 공격 유형은 ${context.org.topAttackType}입니다.`
          : '')
    );
  }

  // 2) 최고 위험 IP
  if (/(ip|공격자|공격 ip|출처|source)/.test(q)) {
    if (active.length === 0) return respond(noData);
    return respond(`가장 위험한 공격 원본은 ${topIpSummary(active)}입니다.`);
  }

  // 3) 공격 유형
  if (/(공격 유형|공격 종류|유형|취약|공격)/.test(q)) {
    if (active.length === 0) return respond(noData);
    return respond(`최근 공격 유형 TOP3는 ${topAttackSummary(active)}입니다.`);
  }

  // 4) 권장 조치
  if (/(권장|조치|먼저|대응|무엇을 해야|액션|추천)/.test(q)) {
    const recommendations = deriveCopilotRecommendations({
      events: context.events,
      org: context.org,
      recentExecutions: context.recentExecutions,
    });
    if (recommendations.length === 0) {
      return respond('현재 조건에서 즉시 실행할 추천 조치가 없습니다. 대시보드를 주시하다가 신규 위협이 감지되면 추천이 갱신됩니다.');
    }
    const lines = recommendations
      .map((rec, index) => `${index + 1}. ${soarActionLabel(rec.action)} → ${rec.target}`)
      .join('\n');
    return respond(`추천 대응 조치 ${recommendations.length}건:\n${lines}`, recommendations.flatMap((rec) => rec.evidenceEventIds));
  }

  // 5) SOAR 실행 이력
  if (/(soar|실행 이력|차단 이력|응답 이력)/.test(q)) {
    if (context.recentExecutions.length === 0) {
      return respond('최근 24시간 SOAR 실행 이력이 없습니다. Recommended Actions에서 승인 실행하면 이력을 여기서 확인할 수 있습니다.');
    }
    const latest = context.recentExecutions[0] as SoarExecutionRecord;
    return respond(
      `최근 SOAR 실행 ${context.recentExecutions.length}건이 기록되어 있습니다. ` +
        `가장 최근: ${soarActionLabel(latest.action)} → ${latest.target} (${latest.status === 'executed' ? '실행 완료' : '실패'}, ${latest.executedAt})`
    );
  }

  // 6) 수집/이벤트 통계
  if (/(이벤트|건수|수집|로그|24시간|today)/.test(q)) {
    const dayAgo = Date.now() - 24 * 3_600_000;
    const last24h = context.events.filter((event) => {
      const ts = Date.parse(event.timestamp);
      return Number.isFinite(ts) && ts >= dayAgo;
    }).length;
    return respond(
      `총 ${context.events.length}건의 이벤트가 파이프라인에 적재되었고, 최근 24시간에는 ${last24h}건이 수집되었습니다. ` +
        `그중 활성 위협 이벤트는 ${active.length}건입니다.`
    );
  }

  // 7) 기능 소개
  if (/(도우미|도움|무엇을 할 수|뭘 할 수|capability|help)/.test(q)) {
    return respond(
      '저는 현재 대시보드 데이터 기반 Copilot입니다. 질문 예시: "현재 위험도는?", "가장 위험한 IP는?", "공격 유형 TOP은?", "먼저 무엇을 해야 하나?", "SOAR 실행 이력 알려줘". LLM 대화형 응답(Phase 2)은 근거 이벤트 인용 가드와 함께 서버에서 생성되며, LLM에 도달할 수 없으면 이 규칙 엔진으로 폴백합니다.'
    );
  }

  return null;
}

// ---------------------------------------------------------------------------
// [Phase 2] LLM 대화형 — 서버 라우팅(루프백 전용) + 결정론 폴백
// ---------------------------------------------------------------------------

/** 서버(copilotLlm.ts)가 허용하는 근거 이벤트 압축 형태와 동일 구조. */
export interface CopilotEvidenceItem {
  id: string;
  attackId: string;
  attackType: string;
  srcIp: string;
  dstAssetName: string;
  riskScore: number;
  timestamp: string;
}

export interface CopilotLlmContext {
  org: {
    score: number;
    level: string;
    eventCount: number;
    topAttackType: string | null;
  };
  totalActive: number;
  evidence: CopilotEvidenceItem[];
}

/** 근거 이벤트 최대 전송 건수 — 서버 검증 상한과 동일. */
const MAX_REMOTE_EVIDENCE = 20;

/**
 * LLM 전송용 압축 컨텍스트 생성 — 활성 위협 이벤트를 위험도 순으로 최대 20건만
 * 보낸다(원문 로그는 전송하지 않는다). 서버가 다시 스키마 검증한다.
 */
export function buildCopilotLlmContext(input: CopilotInput): CopilotLlmContext {
  const active = input.events
    .filter(isActiveThreatEvent)
    .sort((a, b) => b.riskScore - a.riskScore);
  return {
    org: {
      score: input.org.score,
      level: input.org.level,
      eventCount: input.org.eventCount,
      topAttackType: input.org.topAttackType,
    },
    totalActive: active.length,
    evidence: active.slice(0, MAX_REMOTE_EVIDENCE).map((event) => ({
      id: event.id,
      attackId: event.attackId,
      attackType: event.attackType,
      srcIp: event.srcIp,
      dstAssetName: event.dstAsset.name,
      riskScore: Math.round(event.riskScore * 10) / 10,
      timestamp: event.timestamp,
    })),
  };
}

export interface CopilotRemoteAnswer {
  answer: string;
  source: 'llm';
  citations: string[];
}

/**
 * 서버 LLM Copilot에 질문한다. 네트워크 오류·비정상 응답·형식 불일치면 null을
 * 반환하므로 호출부는 결정론적 규칙 엔진(answerCopilotQuestion)으로 폴백한다.
 */
export async function askCopilotRemote(
  questionRaw: string,
  input: CopilotInput,
  fetchFn: typeof fetch = fetch
): Promise<CopilotRemoteAnswer | null> {
  const question = questionRaw.trim();
  if (question.length === 0) return null;
  try {
    const resp = await fetchFn('/api/v1/copilot/ask', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify({ question, context: buildCopilotLlmContext(input) }),
      signal: AbortSignal.timeout(30_000),
    });
    if (!resp.ok) return null;
    const body = (await resp.json()) as {
      source?: unknown;
      answer?: unknown;
      citations?: unknown;
    };
    if (body.source !== 'llm' || typeof body.answer !== 'string' || body.answer.trim().length === 0) {
      return null;
    }
    const citations = Array.isArray(body.citations)
      ? body.citations.filter((citation): citation is string => typeof citation === 'string')
      : [];
    return { answer: body.answer, source: 'llm', citations };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 데모 모드용 파이프라인 상태 합성 (서버 GET /api/v1/pipeline/status의 로컬 등가물)
// ---------------------------------------------------------------------------

/**
 * DEMO_MODE에서는 세션/API가 없으므로 로컬 이벤트·실행 이력으로 동일한
 * 스테이지 규칙을 합성한다. 프로덕션에서는 서버 응답을 그대로 사용한다.
 */
export function synthesizePipelineStatus(input: {
  events: AnalyzedEvent[];
  executions: SoarExecutionRecord[];
  generatedAt?: string;
}): PipelineStatusResponse {
  const now = Date.now();
  const dayAgo = now - 24 * 3_600_000;
  let eventsLast24h = 0;
  const attackTypes24h = new Set<string>();
  for (const event of input.events) {
    const ts = Date.parse(event.timestamp);
    if (!Number.isFinite(ts)) continue;
    if (ts >= dayAgo && ts <= now + 60_000) {
      eventsLast24h += 1;
      if (event.attackId && event.attackId !== 'UNKNOWN') attackTypes24h.add(event.attackId);
    }
  }
  let soarLast24h = 0;
  for (const record of input.executions) {
    const ts = Date.parse(record.executedAt);
    if (Number.isFinite(ts) && ts >= dayAgo) soarLast24h += 1;
  }
  const eventsTotal = input.events.length;
  const stages: PipelineStageStatus[] = [
    {
      id: 'ingest' as PipelineStageId,
      health: (eventsLast24h > 0 ? 'ok' : 'idle') as PipelineStageHealth,
      detail:
        eventsLast24h > 0
          ? `최근 24시간 SIEM/EDR에서 이벤트 ${eventsLast24h}건 수집(데모)`
          : '최근 24시간 신규 수집 없음(데모)',
      metric: eventsLast24h,
    },
    {
      id: 'api' as PipelineStageId,
      health: 'ok' as PipelineStageHealth,
      detail: `REST API 누적 ${eventsTotal}건 전달(데모 시뮬레이션)`,
      metric: eventsTotal,
    },
    {
      id: 'storage' as PipelineStageId,
      health: 'ok' as PipelineStageHealth,
      detail: `로컬 상태 저장소 · 이벤트 ${eventsTotal}건 보존(데모)`,
      metric: eventsTotal,
    },
    {
      id: 'visualize' as PipelineStageId,
      health: 'ok' as PipelineStageHealth,
      detail: '통합 대시보드 ↔ AI Copilot 실시간 동기화',
    },
    {
      id: 'insight' as PipelineStageId,
      health: (attackTypes24h.size > 0 ? 'ok' : 'idle') as PipelineStageHealth,
      detail:
        attackTypes24h.size > 0
          ? `최근 24시간 위협 유형 ${attackTypes24h.size}종 파생(데모)`
          : '최근 24시간 파생된 위협 인사이트 없음(데모)',
      metric: attackTypes24h.size,
    },
    {
      id: 'response' as PipelineStageId,
      health: (soarLast24h > 0 ? 'ok' : 'idle') as PipelineStageHealth,
      detail:
        soarLast24h > 0
          ? `최근 24시간 SOAR 실행 ${soarLast24h}회(데모 시뮬레이션)`
          : '최근 24시간 SOAR 실행 없음(데모)',
      metric: soarLast24h,
    },
  ];
  return {
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    stages,
    events: { total: eventsTotal, last24h: eventsLast24h },
    soar: { total: input.executions.length, last24h: soarLast24h },
    analysis: {
      llmEnabled: true,
      dailyLimit: 0,
      usedToday: 0,
      cacheSize: 0,
      inflight: 0,
      breakerOpen: false,
      requestsAttempted: 0,
      requestsSucceeded: 0,
    },
    storageKind: 'file',
  };
}