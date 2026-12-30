/**
 * [P2 자율 응답 엔진] — 복합 트리거 + 비파괴 액션 한정 자동 대응(P3 영속화 반영).
 *
 * 설계 원칙(kill switch 기본 off — 게이트 ② 관측 종료 전까지 프로덕션에서 꺼져 있다):
 * - 킬스위치: AGENT_AUTO_RESPOND_ENABLED가 정확히 'true'일 때만 동작한다(fail-closed).
 *   드라이런: AGENT_AUTO_DRY_RUN이 기본 on — 실행 의도를 감사 로그로만 남기고
 *   실제 전송은 하지 않는다. 'false'를 명시할 때만 라이브 실행.
 * - 트리거는 P2 재보정으로 확정된 복합 트리거(`da5f133`)로 고정한다:
 *   결정론 규칙 적중 ≥1 + combinedScore ≥ 임계(기본 0.5).
 *   백테스트 게이트 ① 근거: benign 자동 실행률 0.0%(204건 정답셋).
 * - 액션 허용목록은 비파괴 액션으로 한정한다(notify_telegram/create_ticket).
 *   파괴적 액션(block_ip/isolate_subnet/revoke_credentials)은 코드 수준에서
 *   영구 배제다 — 설정으로 켤 수 없는 경계다(OWASP 최소 권한 원칙).
 *   정책 액션은 AGENT_AUTO_ACTION으로 선택한다(기본 notify_telegram) —
 *   create_ticket 선택 시 실제 반영은 운영자 커넥터(SOAR_CONNECTOR_URL)에
 *   위임한다(soar/execute와 동일 어댑터·동일 정직성 규칙).
 * - 예산: 테넌트당 슬라이딩 윈도우 한도(기본 5회/10분). 쿨다운: (테넌트, 발신 IP)당
 *   기본 5분. 예산은 전송 전에 예약하고 반납하지 않는다 — 실패가 예산을 갉아먹지
 *   않는 상한(cap) 시맨틱이라 장애 시 fan-out이 증폭되지 않는다.
 * - [P3] 예산/쿨다운은 persistStore(auto_respond_state 테이블/dev 파일)에
 *   영속화된다 — 재시작 후에도 복구된다. 테넌트별 첫 사용 시 1회 수화(hydrate)하고,
 *   예약 성공마다 스냅샷을 직렬화 체인으로 저장한다(fire-and-forget).
 *   수화 실패 시 fail-closed: 상태를 모르는 배치에서는 자동 응답을 실행하지 않는다.
 * - rawLog/프롬프트 인젝션: 감사 기록과 Telegram 텍스트에는 원시 로그를 절대 싣지
 *   않는다 — 구조화 필드(검증된 IP·공격 ID·점수·룰 ID·시각)만 전달한다.
 *   발신 IP는 isIP 검증 통과 후에만 텍스트/기록에 포함된다.
 * - 테넌트 격리: 예산/쿨다운 상태는 tenantId 키로 스코프되고(RLS FORCE), 감사
 *   기록은 writeAudit(FORCE RLS) 경로를 타므로 교차 테넌트 누출 경로가 없다.
 * - 실행 주체는 agent-auto@system.local로 고정 — 사람 승인 기록(soar_executed)과
 *   구분되며, 사후 리뷰 큐(GET /api/v1/agent/auto-responses)의 감사 대상이다.
 * - LLM은 자동 경로에 없다(결정론적 트리거만) — P3 피드백 루프에서 검토.
 */
import { isIP } from 'node:net';
import { randomUUID } from 'node:crypto';
import type { AuditEntryRow, AutoRespondStateSnapshot } from '../db/persistStore.ts';
import { getPersistStore } from '../db/persistStore.ts';
import { sendTelegramMessage } from './telegramNotifier.ts';
import { buildSoarWebhookPayload, notifySoarExecution } from './soarWebhook.ts';
import { executeSoarConnector } from './soarConnector.ts';
import type { SoarAction, SoarConnectorStatus, SoarExecutionRecord } from '../../src/types/security.ts';

/** 자동 응답 실행 기록의 감사 로그 action 값 — loadAudit(actionPrefix) 필터와 일치. */
export const AUTO_RESPOND_AUDIT_ACTION = 'agent_auto_respond';

/** 자동 응답 실행 주체 — 사람 승인 기록과 구분되는 고정 식별자. */
export const AUTO_RESPOND_ACTOR = 'agent-auto@system.local';

/** 비파괴 액션 허용목록 — 파괴적 액션은 의도적 배제(변경 금지, 코드 검토 게이트). */
export const AUTO_RESPOND_ALLOWED_ACTIONS: readonly SoarAction[] = ['notify_telegram', 'create_ticket'];

/** 자동 응답의 기본 정책 액션 — AGENT_AUTO_ACTION으로 ALLOWED 내 액션만 교체 가능(P3). */
const AUTO_RESPOND_DEFAULT_ACTION: SoarAction = 'notify_telegram';

/** 자동 응답 실행 상태 — 'dry_run'은 의도 기록만, 'pending'은 커넥터 미배선. */
export type AutoRespondStatus = 'sent' | 'failed' | 'pending' | 'dry_run';

/** 복합 트리거 정보 — 재보정 확정 스펙(mode는 'composite'로 고정). */
export interface AutoRespondTriggerInfo {
  mode: 'composite';
  scoreThreshold: number;
  combinedScore: number;
  matchedRuleIds: string[];
}

/** 자동 응답 실행 기록 — audit_logs(detail)에 저장되고 리뷰 큐에서 재파싱된다. */
export interface AutoRespondRecord {
  executionId: string;
  action: SoarAction;
  target: string;
  detectionId: string;
  attackId: string;
  threatLevel: string;
  trigger: AutoRespondTriggerInfo;
  dryRun: boolean;
  status: AutoRespondStatus;
  connectorStatus: SoarConnectorStatus;
  note: string;
  executedAt: string;
  error?: string;
}

/** 엔진 설정 — readAutoRespondConfig가 배치마다 다시 읽는다(토클은 재시작 없이 반영). */
export interface AutoRespondConfig {
  enabled: boolean;
  dryRun: boolean;
  /** [P3] 정책 액션 — 비파괴 허용목록으로 검증되며 기본 notify_telegram. */
  action: SoarAction;
  scoreThreshold: number;
  budgetMax: number;
  budgetWindowMs: number;
  cooldownMs: number;
}

function parseNumberEnv(raw: string | undefined, fallback: number, min: number, max: number): number {
  const value = Number(raw);
  if (!Number.isFinite(value) || value < min || value > max) return fallback;
  return value;
}

/**
 * 정책 액션 파싱 — ALLOWED_ACTIONS(비파괴 한정) 밖의 값은 모두 기본값 폴백.
 * 파괴적 액션은 허용목록에 없으므로 설정으로 절대 선택될 수 없다(fail-closed).
 */
function parseActionEnv(raw: string | undefined): SoarAction {
  if (typeof raw === 'string' && (AUTO_RESPOND_ALLOWED_ACTIONS as readonly string[]).includes(raw)) {
    return raw as SoarAction;
  }
  return AUTO_RESPOND_DEFAULT_ACTION;
}

/**
 * 설정 읽기 — 전부 fail-closed.
 * - enabled: 'true' 이외의 값은 모두 off(오입력·미설정·'1' 모두 비활성).
 * - dryRun: 'false'를 명시할 때만 off — 즉 기본은 의도 기록만.
 * - action: 허용목록 내 문자열만 수용, 그 외는 notify_telegram 기본값.
 */
export function readAutoRespondConfig(env: NodeJS.ProcessEnv = process.env): AutoRespondConfig {
  return {
    enabled: env.AGENT_AUTO_RESPOND_ENABLED === 'true',
    dryRun: env.AGENT_AUTO_DRY_RUN !== 'false',
    action: parseActionEnv(env.AGENT_AUTO_ACTION),
    scoreThreshold: parseNumberEnv(env.AGENT_AUTO_SCORE_THRESHOLD, 0.5, 0, 1),
    budgetMax: Math.round(parseNumberEnv(env.AGENT_AUTO_BUDGET_MAX, 5, 1, 1000)),
    budgetWindowMs: Math.round(parseNumberEnv(env.AGENT_AUTO_BUDGET_WINDOW_MIN, 10, 1, 1440)) * 60_000,
    cooldownMs: Math.round(parseNumberEnv(env.AGENT_AUTO_COOLDOWN_MIN, 5, 1, 1440)) * 60_000,
  };
}

// ---------------------------------------------------------------------------
// 트리거 판정 — 복합 트리거(규칙 적중 ≥1 + combinedScore ≥ 임계)로 고정
// ---------------------------------------------------------------------------

export interface AutoTriggerInput {
  combinedScore: number;
  matchedRuleCount: number;
  sourceIp: string;
}

export type AutoTriggerReason = 'ok' | 'trigger_miss' | 'target_invalid';

export interface AutoTriggerResult {
  autoRespond: boolean;
  reason: AutoTriggerReason;
}

/**
 * 복합 트리거 판정 — 규칙 적중과 combinedScore가 모두 성립해야 하며,
 * 타깃(sourceIp)이 실재 IP여야만한다('Unknown'/비IP는 노이즈 — 스킵).
 */
export function evaluateAutoTrigger(input: AutoTriggerInput, cfg: AutoRespondConfig): AutoTriggerResult {
  if (input.matchedRuleCount < 1 || input.combinedScore < cfg.scoreThreshold) {
    return { autoRespond: false, reason: 'trigger_miss' };
  }
  if (isIP(input.sourceIp) === 0) {
    return { autoRespond: false, reason: 'target_invalid' };
  }
  return { autoRespond: true, reason: 'ok' };
}

// ---------------------------------------------------------------------------
// 예산/쿨다운 — 프로세스 메모리 런타임 + persistStore 스냅샷([P3] 영속화)
//
// 런타임이 단일 진실 원천이다(tryAcquire는 동기 원자적 예약). 테넌트별 스냅샷은
// persistStore(auto_respond_state 테이블 / dev 파일)에 저장되고, 재시작 후 첫
// 사용 시 ensureHydrated가 수화한다. 저장 실패는 실행을 막지 않는다(감사 로그가
// 권위 기록) — 단, 수화 실패는 fail-closed라 상태를 모르는 배치에서는 실행하지 않는다.
// ---------------------------------------------------------------------------

export type AutoAcquireFailure = 'budget_exhausted' | 'cooldown';

/** 테넌트별 예산/쿨다운 예약기 — tryAcquire는 원자적으로 예약한다(반납 없음). */
export class AutoRespondState {
  private budget = new Map<string, number[]>();
  private cooldown = new Map<string, number>();
  /** [P3] 상태가 수화된 테넌트 — 이후 배치는 메모리 상태를 직접 사용한다. */
  private hydrated = new Set<string>();
  /** [P3] 진행 중 수화 중복 제거 — 동일 테넌트 동시 ensureHydrated는 한 Promise를 공유한다. */
  private hydrating = new Map<string, Promise<void>>();
  /** [P3] 직렬화 저장 체인 — 동시 스냅샷 저장의 기록 유실을 막는다(이전 실패는 다음을 막지 않음). */
  private persistChain: Promise<void> = Promise.resolve();

  /**
   * [P3] 수화 — persistStore에서 테넌트의 예산/쿨다운을 복구한다(첫 사용 1회).
   * 동일 테넌트의 동시 호출은 single-flight로 중복 제거된다.
   * @throws 스토어 읽기 실패 시 전파 — 호출부(runAutoRespondForBatch)가 fail-closed한다.
   */
  async ensureHydrated(tenantId: string): Promise<void> {
    if (this.hydrated.has(tenantId)) return;
    const inflight = this.hydrating.get(tenantId);
    if (inflight) return inflight;
    const task = (async (): Promise<void> => {
      try {
        const snapshot = await getPersistStore().loadAutoRespondState(tenantId);
        if (snapshot) {
          const stamps = this.budget.get(tenantId) ?? [];
          for (const ms of snapshot.budgetStamps) stamps.push(ms);
          this.budget.set(tenantId, stamps);
          for (const [sourceIp, lastRunMs] of snapshot.cooldown) {
            this.cooldown.set(`${tenantId}|${sourceIp}`, lastRunMs);
          }
        }
        this.hydrated.add(tenantId);
      } finally {
        this.hydrating.delete(tenantId);
      }
    })();
    this.hydrating.set(tenantId, task);
    return task;
  }

  /**
   * 예산+쿨다운을 동시에 검사하고 통과하면 즉시 예약한다.
   * 실패 reasons: 예산 소진(budget_exhausted) / 쿨다운 내(cooldown).
   */
  tryAcquire(tenantId: string, sourceIp: string, nowMs: number, cfg: AutoRespondConfig): { ok: true } | { ok: false; reason: AutoAcquireFailure } {
    const cooldownKey = `${tenantId}|${sourceIp}`;
    const lastRun = this.cooldown.get(cooldownKey);
    if (lastRun !== undefined && nowMs - lastRun < cfg.cooldownMs) {
      return { ok: false, reason: 'cooldown' };
    }
    const stamps = (this.budget.get(tenantId) ?? []).filter((ms) => nowMs - ms < cfg.budgetWindowMs);
    if (stamps.length >= cfg.budgetMax) {
      this.budget.set(tenantId, stamps);
      return { ok: false, reason: 'budget_exhausted' };
    }
    stamps.push(nowMs);
    this.budget.set(tenantId, stamps);
    this.cooldown.set(cooldownKey, nowMs);
    return { ok: true };
  }

  /**
   * [P3] 스냅샷 저장 — 현재 예산/쿨다운을 persistStore에 기록한다.
   * 저장 전에 윈도우 만료 항목은 제거한다(행 크기 상한 유지). 체인으로 직렬화되며
   * 반환 Promise는 절대 reject하지 않는다(실패는 로그만) — 테스트는 await하고,
   * 운영 경로(runAutoRespondForBatch)는 fire-and-forget으로 사용한다.
   */
  schedulePersist(tenantId: string, cfg: AutoRespondConfig, nowMs: number = Date.now()): Promise<void> {
    const budgetStamps = (this.budget.get(tenantId) ?? []).filter((ms) => nowMs - ms < cfg.budgetWindowMs);
    const prefix = `${tenantId}|`;
    const cooldown: Array<[string, number]> = [];
    for (const [key, lastRunMs] of this.cooldown) {
      if (!key.startsWith(prefix)) continue;
      if (nowMs - lastRunMs < cfg.cooldownMs) cooldown.push([key.slice(prefix.length), lastRunMs]);
    }
    const task = this.persistChain
      .catch(() => {
        // 이전 저장 실패가 후속 저장을 막지 않는다(에러는 아래에서 이미 기록됨).
      })
      .then(async (): Promise<void> => {
        try {
          await getPersistStore().saveAutoRespondState(tenantId, { budgetStamps, cooldown });
        } catch (err) {
          console.error(
            '[auto-respond] 예산/쿨다운 영속화 실패:',
            err instanceof Error ? err.message : err
          );
        }
      });
    this.persistChain = task;
    return task;
  }

  /**
   * [P3] 직렬화 저장 체인이 비워질(drain) 때까지 대기한다.
   * 저장 실패는 이미 체인 안에서 삼켰으므로 이 Promise는 절대 reject하지 않는다.
   * 용도: 프로세스 종료 시 drain, 테스트 격리(clear 후 유잉 쓰기로 재오염 방지).
   */
  async idle(): Promise<void> {
    await this.persistChain.catch(() => {
      // 체인 내부에서 이미 기록/삼켰다 — 방어적으로 무시한다.
    });
  }

  /** 테스트 격리용 — 상태(수화/저장 체인 포함)를 완전히 비운다. */
  reset(): void {
    this.budget.clear();
    this.cooldown.clear();
    this.hydrated.clear();
    this.hydrating.clear();
    this.persistChain = Promise.resolve();
  }
}

/** 모듈 싱글턴 — 배치 처리가 공유한다(테스트는 resetAutoRespondStateForTests로 격리). */
export const autoRespondState = new AutoRespondState();

export function resetAutoRespondStateForTests(): void {
  autoRespondState.reset();
}

// ---------------------------------------------------------------------------
// 후보 추출 — 인제스트 payload → 엔진 최소 입력(원시 로그는 추출하지 않는다)
// ---------------------------------------------------------------------------

export interface AutoRespondCandidate {
  id: string;
  sourceIp: string;
  timestamp: string;
  attackId: string;
  threatLevel: string;
  combinedScore: number;
  matchedRuleIds: string[];
}

/**
 * IngestedEventPayload → AutoRespondCandidate 방어적 추출.
 * toTriageSourceEvent와 동일 규율 — 없는 필드는 기본값으로 채운다.
 */
export function toAutoRespondCandidate(payload: unknown): AutoRespondCandidate {
  const row = (payload ?? {}) as Record<string, unknown>;
  const str = (key: string): string => (typeof row[key] === 'string' ? (row[key] as string) : '');
  const combined = typeof row.combinedScore === 'number' ? (row.combinedScore as number) : 0;
  const matchedRules = Array.isArray(row.matchedRules) ? (row.matchedRules as unknown[]) : [];
  const matchedRuleIds: string[] = [];
  for (const rule of matchedRules) {
    const ruleId = (rule ?? {}) as Record<string, unknown>;
    if (typeof ruleId.ruleId === 'string' && matchedRuleIds.length < 20) {
      matchedRuleIds.push(ruleId.ruleId);
    }
  }
  return {
    id: str('id'),
    sourceIp: str('sourceIp'),
    timestamp: str('timestamp'),
    attackId: str('attackId'),
    threatLevel: str('threatLevel'),
    combinedScore: combined,
    matchedRuleIds,
  };
}

// ---------------------------------------------------------------------------
// 실행 — 감사 기록(필수) + 라이브 모드에서만 실제 전송/커넥터 위임
// ---------------------------------------------------------------------------

function buildAutoAlertText(candidate: AutoRespondCandidate, cfg: AutoRespondConfig, executedAt: string): string {
  const lines: string[] = [
    '[ThreatGraph SecOps] 자율 응답 경보 (P2)',
    `트리거: 복합(규칙 적중 ≥1 + combinedScore ≥${cfg.scoreThreshold})`,
    `액션: ${AUTO_RESPOND_DEFAULT_ACTION}`,
    `타깃: ${candidate.sourceIp}`,
  ];
  if (candidate.attackId) lines.push(`공격: ${candidate.attackId}`);
  if (candidate.id) lines.push(`탐지 ID: ${candidate.id}`);
  lines.push(`위협 등급: ${candidate.threatLevel} (${candidate.combinedScore.toFixed(2)})`);
  if (candidate.matchedRuleIds.length > 0) {
    lines.push(`적중 룰: ${candidate.matchedRuleIds.slice(0, 10).join(', ')}`);
  }
  lines.push(`실행 주체: ${AUTO_RESPOND_ACTOR}`);
  lines.push(`실행 시각: ${executedAt}`);
  return lines.join('\n');
}

/** 자동 응답 기록 → SOAR 웹훅 페이로드 호환 레코드(운영자 통지 재사용). */
function toSoarExecutionRecord(record: AutoRespondRecord): SoarExecutionRecord {
  return {
    executionId: record.executionId,
    action: record.action,
    target: record.target,
    detectionId: record.detectionId,
    note: record.note,
    status: record.status === 'failed' ? 'failed' : 'executed',
    connectorStatus: record.connectorStatus,
    approvedBy: AUTO_RESPOND_ACTOR,
    executedAt: record.executedAt,
  };
}

async function executeAutoResponse(
  tenantId: string,
  candidate: AutoRespondCandidate,
  cfg: AutoRespondConfig
): Promise<void> {
  const action = cfg.action;
  const executedAt = new Date().toISOString();
  let status: AutoRespondStatus = 'dry_run';
  let connectorStatus: SoarConnectorStatus = 'pending';
  let error: string | undefined;

  const record: AutoRespondRecord = {
    executionId: `auto-${randomUUID()}`,
    action,
    target: candidate.sourceIp,
    detectionId: candidate.id,
    attackId: candidate.attackId,
    threatLevel: candidate.threatLevel,
    trigger: {
      mode: 'composite',
      scoreThreshold: cfg.scoreThreshold,
      combinedScore: candidate.combinedScore,
      matchedRuleIds: candidate.matchedRuleIds,
    },
    dryRun: cfg.dryRun,
    status,
    connectorStatus,
    note: `복합 트리거 적중(규칙 ${candidate.matchedRuleIds.length}건, combinedScore ${candidate.combinedScore.toFixed(2)})`,
    executedAt,
  };

  if (!cfg.dryRun) {
    if (action === 'create_ticket') {
      // [P3] 티켓 커넥터 — 실제 반영은 운영자 커넥터 엔드포인트(SOAR_CONNECTOR_URL)에
      // 위임한다(soar/execute와 동일 어댑터·동일 정직성 규칙):
      // 미설정 → pending(미배선 정직 표기) / 2xx → sent / 실패 → failed + error.
      // 페이로드에는 approvedBy=자동 실행 주체(AUTO_RESPOND_ACTOR)가 실려 사람
      // 승인(soar_executed)과 구분된다. record.status는 커넥터 요청이 참조하지 않는다.
      const result = await executeSoarConnector(toSoarExecutionRecord(record), tenantId);
      if (result.attempted && result.ok) {
        status = 'sent';
        connectorStatus = 'sent';
      } else if (result.attempted) {
        status = 'failed';
        connectorStatus = 'failed';
        error = result.error ?? 'SOAR 커넥터 실행에 실패했습니다.';
      } else {
        // 커넥터 미설정 — 반영은 아직 이루어지지 않았다(pending 정직 표기).
        status = 'pending';
        connectorStatus = 'pending';
      }
    } else {
      // notify_telegram: 실발송. 실패 시에도 'failed' 기록을 감사 로그에 남긴다(시도 흔적 보존).
      const botToken = (process.env.TELEGRAM_BOT_TOKEN ?? '').trim();
      const chatId = (process.env.TELEGRAM_CHAT_ID ?? '').trim();
      if (!botToken || !chatId) {
        // 정직 기록: 라이브 모드인데 전송 수단이 없으면 'failed'로 남긴다(숨기지 않는다).
        status = 'failed';
        connectorStatus = 'failed';
        error = 'TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID 환경변수가 설정되지 않았습니다.';
      } else {
        const result = await sendTelegramMessage(
          { botToken, chatId },
          buildAutoAlertText(candidate, cfg, executedAt)
        );
        if (result.ok) {
          status = 'sent';
          connectorStatus = 'sent';
        } else {
          status = 'failed';
          connectorStatus = 'failed';
          error = result.error ?? 'Telegram 전송에 실패했습니다.';
        }
      }
    }
    record.status = status;
    record.connectorStatus = connectorStatus;
    if (error) record.error = error;
  }

  try {
    await getPersistStore().writeAudit(tenantId, {
      actorEmail: AUTO_RESPOND_ACTOR,
      action: AUTO_RESPOND_AUDIT_ACTION,
      target: candidate.sourceIp,
      detail: { ...record },
    });
  } catch (err) {
    console.error('[auto-respond] 감사 로그 기록 실패:', err);
    return; // 전송은 이미 완료 — 감사 실패가 재전송을 유발하지 않게 중단한다.
  }

  // 라이브 전송 결과만 운영자 웹훅으로 통지한다(fire-and-forget — 드라이런 제외).
  if (!cfg.dryRun) {
    void notifySoarExecution(buildSoarWebhookPayload(toSoarExecutionRecord(record), tenantId));
  }
}

/**
 * 배치 단위 자동 응답 — 인제스트 파이프라인이 영속화 후 비차단으로 호출한다.
 * 반환값은 예산/쿨다운을 통과해 실행(또는 기록)한 후보 수 — 테스트 관측용.
 * 후보 단위 실패는 다음 후보를 막지 않는다(try/catch).
 */
export async function runAutoRespondForBatch(
  tenantId: string,
  candidates: AutoRespondCandidate[]
): Promise<number> {
  const cfg = readAutoRespondConfig();
  if (!cfg.enabled) return 0;

  // [P3] 상태 수화 — 테넌트별 첫 사용 시 persistStore에서 예산/쿨다운을 복구한다.
  // 실패 시 fail-closed: 상태를 모르는 배치에서는 자동 응답을 실행하지 않는다
  // (재시작/스토어 장애 후 중복 전송 방지).
  try {
    await autoRespondState.ensureHydrated(tenantId);
  } catch (err) {
    console.error(
      `[auto-respond] 상태 수화 실패(tenant=${tenantId}) — 이번 배치는 스킵:`,
      err instanceof Error ? err.message : err
    );
    return 0;
  }

  let executed = 0;
  for (const candidate of candidates) {
    try {
      const decision = evaluateAutoTrigger(
        {
          combinedScore: candidate.combinedScore,
          matchedRuleCount: candidate.matchedRuleIds.length,
          sourceIp: candidate.sourceIp,
        },
        cfg
      );
      if (!decision.autoRespond) {
        // 트리거 미스(정상 다수)는 로그하지 않는다 — target_invalid만 관측 가능하게 남긴다.
        if (decision.reason === 'target_invalid') {
          console.log(`[auto-respond] skip(target_invalid tenant=${tenantId} id=${candidate.id})`);
        }
        continue;
      }
      const acquire = autoRespondState.tryAcquire(tenantId, candidate.sourceIp, Date.now(), cfg);
      if (!acquire.ok) {
        console.log(
          `[auto-respond] skip(${acquire.reason} tenant=${tenantId} src=${candidate.sourceIp})`
        );
        continue;
      }
      // [P3] 예산/쿨다운 스냅샷 영속화 — fire-and-forget(저장 실패가 실행을 막지 않는다).
      void autoRespondState.schedulePersist(tenantId, cfg);
      executed += 1;
      await executeAutoResponse(tenantId, candidate, cfg);
    } catch (err) {
      console.error(
        `[auto-respond] 후보 처리 실패(tenant=${tenantId} id=${candidate.id}):`,
        err instanceof Error ? err.message : err
      );
    }
  }
  return executed;
}

// ---------------------------------------------------------------------------
// 사후 리뷰 큐 파싱 — GET /api/v1/agent/auto-responses의 방어적 파싱
// ---------------------------------------------------------------------------

const AUTO_RESPOND_STATUS_SET = new Set<string>(['sent', 'failed', 'pending', 'dry_run']);
const CONNECTOR_STATUS_SET = new Set<string>(['sent', 'pending', 'failed']);

/**
 * 감사 로그 행 → AutoRespondRecord 방어적 파싱(parseSoarExecutionRow와 동일 규율).
 * action 허용목록 밖·핵심 필드 결손·트리거 스키마 불일치는 null(노출하지 않는다).
 */
export function parseAutoResponseRow(row: AuditEntryRow): AutoRespondRecord | null {
  const detail = (row.detail ?? {}) as Record<string, unknown>;
  const str = (key: string): string => (typeof detail[key] === 'string' ? (detail[key] as string) : '');

  const executionId = str('executionId');
  const action = str('action');
  const target = str('target');
  const detectionId = str('detectionId');
  const executedAt = str('executedAt');
  const status = str('status');
  const connectorStatus = str('connectorStatus');

  if (!executionId || !target || !executedAt) return null;
  if (!AUTO_RESPOND_ALLOWED_ACTIONS.includes(action as SoarAction)) return null;
  if (!AUTO_RESPOND_STATUS_SET.has(status)) return null;
  if (!CONNECTOR_STATUS_SET.has(connectorStatus)) return null;

  const trigger = (detail.trigger ?? null) as Record<string, unknown> | null;
  if (!trigger || typeof trigger !== 'object' || trigger.mode !== 'composite') return null;
  const scoreThreshold = typeof trigger.scoreThreshold === 'number' ? trigger.scoreThreshold : NaN;
  const combinedScore = typeof trigger.combinedScore === 'number' ? trigger.combinedScore : NaN;
  if (!Number.isFinite(scoreThreshold) || !Number.isFinite(combinedScore)) return null;
  const matchedRuleIds: string[] = [];
  if (Array.isArray(trigger.matchedRuleIds)) {
    for (const ruleId of trigger.matchedRuleIds) {
      if (typeof ruleId === 'string' && matchedRuleIds.length < 20) matchedRuleIds.push(ruleId);
    }
  }

  const error = str('error');
  return {
    executionId,
    action: action as SoarAction,
    target,
    detectionId,
    attackId: str('attackId'),
    threatLevel: str('threatLevel'),
    trigger: { mode: 'composite', scoreThreshold, combinedScore, matchedRuleIds },
    dryRun: detail.dryRun === true,
    status: status as AutoRespondStatus,
    connectorStatus: connectorStatus as SoarConnectorStatus,
    note: str('note'),
    executedAt,
    ...(error ? { error } : {}),
  };
}