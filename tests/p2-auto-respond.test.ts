/**
 * [P2 자율 응답 엔진] 회귀 테스트 — 킬스위치/드라이런/복합 트리거/예산/쿨다운/리뷰 큐.
 *
 * 검증 항목:
 * 1. 단위 — 설정 fail-closed('true'만 활성화, 드라이런 기본 on), 복합 트리거 판정
 *    (규칙 적중 ≥1 + combinedScore ≥ 임계), 타깃 IP 검증, 예산/쿨다운 상태기,
 *    비파괴 허용목록(파괴적 액션 영구 배제), 리뷰 행 방어적 파싱, 후보 추출.
 * 2. 통합 — 웹훅 인제스트 → 파이프라인 훅 → 리뷰 큐 왕복:
 *    - 킬스위치 off(기본): 공격 이벤트가 영속화되어도 자동 응답 기록 0건.
 *    - 킬스위치 on + 드라이런(기본): dry_run 기록(트리거 정보·타깃·실행 주체 검증),
 *      원시 로그가 기록에 유출되지 않음(프롬프트 인젝션 표면 차단 증명).
 *    - 예산 한도(테넌트당 상한) 초과분 스킵.
 *    - 쿨다운((테넌트, 발신 IP)) 내 중복 스킵.
 *    - 테넌트 격리 — 다른 테넌트 리뷰 큐는 비어 있다.
 *    - 라이브 모드 + Telegram 미설정 → 'failed' 정직 기록(숨기지 않음).
 *    - 미인증 리뷰 큐 조회 → 401.
 *
 * 모든 요청은 로컬 임시 포트(127.0.0.1)의 프로세스 내 Express 앱으로만 보낸다.
 * 운영 서버(soc.certlab.work, localhost:13100)에 대한 테스트가 아니다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import {
  stopIngestionConsumer,
  resetIngestionQueueForTests,
} from '../server/ingestion/queueAdapter.ts';
import { resetIngestRouterForTests } from '../server/ingestion/ingestRouter.ts';
import { resetIngestionStatsForTests } from '../server/ingestion/pipeline.ts';
import {
  AUTO_RESPOND_ACTOR,
  AUTO_RESPOND_ALLOWED_ACTIONS,
  AUTO_RESPOND_AUDIT_ACTION,
  AutoRespondState,
  evaluateAutoTrigger,
  parseAutoResponseRow,
  readAutoRespondConfig,
  resetAutoRespondStateForTests,
  toAutoRespondCandidate,
  type AutoRespondConfig,
  type AutoRespondRecord,
} from '../server/services/autoRespond.ts';
import type { AuditEntryRow } from '../server/db/persistStore.ts';
import type { SoarAction } from '../src/types/security.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

// --- 환경 고정 (local-dev 모드 + 결정론적 탐지 + 킬스위치 기본 off) ---
delete process.env.DATABASE_URL; // local-dev HMAC 세션 모드 강제
delete process.env.GEMINI_API_KEY;
delete process.env.REDIS_URL; // 인메모리 큐 강제
delete process.env.TELEGRAM_BOT_TOKEN; // 라이브 전송 불가 상태 고정(failed 정직 기록 검증용)
delete process.env.TELEGRAM_CHAT_ID;
delete process.env.SOAR_WEBHOOK_URL; // 외부 웹훅 통지 비활성
process.env.LLM_ANOMALY_ENABLED = 'false'; // LLM 리뷰 게이트 비활성 — 결정론적 탐지만 검증
process.env.API_RATE_LIMIT_MAX = '100000'; // 비동기 폴링이 IP rate limiter에 저촉되지 않게 상한 확보
process.env.INGEST_BATCH_MAX = '50';
delete process.env.INGEST_RATE_LIMIT_PER_MIN; // 기본값(600/min) 사용
for (const key of [
  'AGENT_AUTO_RESPOND_ENABLED',
  'AGENT_AUTO_DRY_RUN',
  'AGENT_AUTO_SCORE_THRESHOLD',
  'AGENT_AUTO_BUDGET_MAX',
  'AGENT_AUTO_BUDGET_WINDOW_MIN',
  'AGENT_AUTO_COOLDOWN_MIN',
]) {
  delete process.env[key]; // 킬스위치 기본 off 상태에서 시작
}
useTempDataDir(); // DEV_DATA_DIR 임시 격리 + persistStore 리셋

const API_KEY = 'p2-autorespond-key';
const API_KEY_2 = 'p2-autorespond-key-2';
const TENANT = 'autoresptest';
const TENANT_2 = 'autoresptest2';
const WEBHOOK = '/api/v1/ingest/webhook';

process.env.INGEST_API_KEYS = JSON.stringify({
  [createHash('sha256').update(API_KEY, 'utf8').digest('hex')]: TENANT,
  [createHash('sha256').update(API_KEY_2, 'utf8').digest('hex')]: TENANT_2,
});

/** SQLi 공격 샘플 — TG-SQLI-001 적중 + combinedScore 0.54(복합 트리거 기본 임계 0.5 적중, 실측). */
function attackLog(srcIp: string, user = 'jdoe'): string {
  return JSON.stringify({
    timestamp: '2026-12-30T09:00:13Z',
    src_ip: srcIp,
    dst_ip: '10.11.0.11',
    user,
    action: 'deny',
    message: "blocked request: id=1' UNION SELECT password FROM users--",
  });
}

interface PersistedEventRow {
  id: string;
  payload: Record<string, unknown>;
}

async function waitFor<T>(
  fn: () => Promise<T>,
  predicate: (value: T) => boolean,
  timeoutMs = 20_000
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: T | undefined;
  while (Date.now() < deadline) {
    last = await fn();
    if (predicate(last)) return last;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(`waitFor timeout — last=${JSON.stringify(last)}`);
}

// ---------------------------------------------------------------------------
// 1) 단위 테스트 — 순수 로직
// ---------------------------------------------------------------------------

const BASE_CFG: AutoRespondConfig = {
  enabled: true,
  dryRun: true,
  scoreThreshold: 0.5,
  budgetMax: 10,
  budgetWindowMs: 60_000,
  cooldownMs: 60_000,
};

test('readAutoRespondConfig — 기본값과 fail-closed 시맨틱', () => {
  const dflt = readAutoRespondConfig({});
  assert.equal(dflt.enabled, false, 'enabled 미설정 → off(킬스위치 fail-closed)');
  assert.equal(dflt.dryRun, true, 'dryRun 미설정 → on(기본은 의도 기록만)');
  assert.equal(dflt.scoreThreshold, 0.5);
  assert.equal(dflt.budgetMax, 5);
  assert.equal(dflt.budgetWindowMs, 600_000, '기본 예산 윈도우 10분');
  assert.equal(dflt.cooldownMs, 300_000, '기본 쿨다운 5분');

  const live = readAutoRespondConfig({
    AGENT_AUTO_RESPOND_ENABLED: 'true',
    AGENT_AUTO_DRY_RUN: 'false',
    AGENT_AUTO_SCORE_THRESHOLD: '0.7',
    AGENT_AUTO_BUDGET_MAX: '9',
    AGENT_AUTO_BUDGET_WINDOW_MIN: '30',
    AGENT_AUTO_COOLDOWN_MIN: '15',
  });
  assert.equal(live.enabled, true);
  assert.equal(live.dryRun, false);
  assert.equal(live.scoreThreshold, 0.7);
  assert.equal(live.budgetMax, 9);
  assert.equal(live.budgetWindowMs, 1_800_000);
  assert.equal(live.cooldownMs, 900_000);

  // 킬스위치: 'true' 외 모든 값은 off
  for (const value of ['1', 'TRUE', 'on', 'yes', 'True', '']) {
    assert.equal(
      readAutoRespondConfig({ AGENT_AUTO_RESPOND_ENABLED: value }).enabled,
      false,
      `AGENT_AUTO_RESPOND_ENABLED='${value}' → off`
    );
  }
  // 드라이런: 'false' 외 모든 값은 on
  for (const value of ['0', 'true', 'TRUE', 'off', '']) {
    assert.equal(
      readAutoRespondConfig({ AGENT_AUTO_DRY_RUN: value }).dryRun,
      true,
      `AGENT_AUTO_DRY_RUN='${value}' → on`
    );
  }
  // 숫자 오입력/범위 밖 → 기본값 폴백
  assert.equal(readAutoRespondConfig({ AGENT_AUTO_SCORE_THRESHOLD: 'abc' }).scoreThreshold, 0.5);
  assert.equal(readAutoRespondConfig({ AGENT_AUTO_SCORE_THRESHOLD: '5' }).scoreThreshold, 0.5);
  assert.equal(readAutoRespondConfig({ AGENT_AUTO_BUDGET_MAX: '-3' }).budgetMax, 5);
  assert.equal(readAutoRespondConfig({ AGENT_AUTO_COOLDOWN_MIN: '99999' }).cooldownMs, 300_000);
});

test('evaluateAutoTrigger — 복합 트리거(규칙 적중 ≥1 + combinedScore ≥ 임계)와 타깃 검증', () => {
  // 정상 적중: 규칙 1건 + 점수 0.54(백테스트 게이트 ① 근거와 동일 스펙)
  assert.deepEqual(
    evaluateAutoTrigger({ combinedScore: 0.54, matchedRuleCount: 1, sourceIp: '198.51.100.73' }, BASE_CFG),
    { autoRespond: true, reason: 'ok' }
  );
  // 점수만 높고 규칙 미적중 → miss(순수 combinedScore 트리거 배제)
  assert.equal(
    evaluateAutoTrigger({ combinedScore: 0.95, matchedRuleCount: 0, sourceIp: '198.51.100.73' }, BASE_CFG).autoRespond,
    false,
    '규칙 미적중이면 점수가 높아도 자동 실행하지 않는다'
  );
  // 규칙만 적중하고 점수 미달 → miss
  assert.equal(
    evaluateAutoTrigger({ combinedScore: 0.4, matchedRuleCount: 1, sourceIp: '198.51.100.73' }, BASE_CFG).autoRespond,
    false
  );
  // 경계값: 정확히 임계 → 적중(>=)
  assert.equal(
    evaluateAutoTrigger({ combinedScore: 0.5, matchedRuleCount: 1, sourceIp: '198.51.100.73' }, BASE_CFG).autoRespond,
    true
  );
  // 임계 상향 시 미달
  assert.equal(
    evaluateAutoTrigger({ combinedScore: 0.6, matchedRuleCount: 1, sourceIp: '198.51.100.73' }, { ...BASE_CFG, scoreThreshold: 0.7 }).autoRespond,
    false
  );
  // 타깃 검증: 비IP/'Unknown'은 target_invalid(노이즈 스킵)
  assert.equal(
    evaluateAutoTrigger({ combinedScore: 0.9, matchedRuleCount: 1, sourceIp: 'Unknown' }, BASE_CFG).reason,
    'target_invalid'
  );
  assert.equal(
    evaluateAutoTrigger({ combinedScore: 0.9, matchedRuleCount: 1, sourceIp: 'not-an-ip' }, BASE_CFG).reason,
    'target_invalid'
  );
  // IPv6 유효 타깃
  assert.equal(
    evaluateAutoTrigger({ combinedScore: 0.9, matchedRuleCount: 1, sourceIp: '2001:db8::1' }, BASE_CFG).autoRespond,
    true
  );
});

test('AutoRespondState — 테넌트 예산 한도·윈도우 만료·쿨다운·테넌트 격리', () => {
  // 시나리오별 독립 상태 + 단조 증가 시각(시간 역행은 스탬프 잔존으로 오검증한다).

  // 쿨다운: 같은 (테넌트, IP)는 윈도우 내 재실행 불가
  const cd = new AutoRespondState();
  assert.deepEqual(cd.tryAcquire('t1', '9.9.9.9', 0, BASE_CFG), { ok: true });
  assert.deepEqual(cd.tryAcquire('t1', '9.9.9.9', 30_000, BASE_CFG), { ok: false, reason: 'cooldown' });
  assert.deepEqual(cd.tryAcquire('t1', '9.9.9.9', 60_000, BASE_CFG), { ok: true }, '쿨다운 경계(정확히 경과)는 통과');

  // 예산: 윈도우 내 상한 소진 → budget_exhausted
  const bd = new AutoRespondState();
  const cap2 = { ...BASE_CFG, budgetMax: 2, cooldownMs: 0 };
  assert.deepEqual(bd.tryAcquire('t1', '1.1.1.1', 0, cap2), { ok: true });
  assert.deepEqual(bd.tryAcquire('t1', '2.2.2.2', 1_000, cap2), { ok: true });
  assert.deepEqual(bd.tryAcquire('t1', '3.3.3.3', 2_000, cap2), { ok: false, reason: 'budget_exhausted' });

  // 테넌트 격리: t2는 영향 없음
  assert.deepEqual(bd.tryAcquire('t2', '3.3.3.3', 2_000, cap2), { ok: true });

  // 윈도우 만료 → 예산 회복(61_000ms 시점에 t1 스탬프 0/1_000 모두 만료)
  assert.deepEqual(bd.tryAcquire('t1', '4.4.4.4', 61_000, cap2), { ok: true });

  // reset → 완전 초기화
  bd.reset();
  assert.deepEqual(bd.tryAcquire('t1', '5.5.5.5', 0, cap2), { ok: true });
});

test('AUTO_RESPOND_ALLOWED_ACTIONS — 비파괴 액션 한정, 파괴적 액션 영구 배제', () => {
  assert.ok(AUTO_RESPOND_ALLOWED_ACTIONS.includes('notify_telegram'));
  assert.ok(AUTO_RESPOND_ALLOWED_ACTIONS.includes('create_ticket'));
  for (const destructive of ['block_ip', 'isolate_subnet', 'revoke_credentials'] as SoarAction[]) {
    assert.ok(
      !AUTO_RESPOND_ALLOWED_ACTIONS.includes(destructive),
      `파괴적 액션 ${destructive}는 허용목록에 있으면 안 된다`
    );
  }
});

test('toAutoRespondCandidate — 방어적 추출(결측 기본값, 원시 로그 미추출)', () => {
  const candidate = toAutoRespondCandidate({
    id: 'NEVT-1',
    sourceIp: '198.51.100.73',
    timestamp: '2026-12-30T09:00:13Z',
    attackId: 'T1190',
    threatLevel: 'CAUTION',
    combinedScore: 0.54,
    matchedRules: [{ ruleId: 'TG-SQLI-001' }, { ruleId: 'TG-OTHER' }, null, {}],
    rawLog: 'SHOULD-NOT-BE-EXTRACTED',
  });
  assert.equal(candidate.id, 'NEVT-1');
  assert.equal(candidate.sourceIp, '198.51.100.73');
  assert.equal(candidate.combinedScore, 0.54);
  assert.deepEqual(candidate.matchedRuleIds, ['TG-SQLI-001', 'TG-OTHER'], '잘못된 룰 항목은 건너뛴다');
  assert.equal('rawLog' in candidate, false, '원시 로그는 후보에 실리지 않는다');

  const empty = toAutoRespondCandidate(null);
  assert.equal(empty.id, '');
  assert.equal(empty.combinedScore, 0);
  assert.deepEqual(empty.matchedRuleIds, []);
});

test('parseAutoResponseRow — 방어적 파싱(allowlist 밖·스키마 결손 → null)', () => {
  const validDetail = {
    executionId: 'auto-test-1',
    action: 'notify_telegram',
    target: '198.51.100.73',
    detectionId: 'NEVT-ABC',
    attackId: 'T1190',
    threatLevel: 'CAUTION',
    trigger: { mode: 'composite', scoreThreshold: 0.5, combinedScore: 0.54, matchedRuleIds: ['TG-SQLI-001'] },
    dryRun: true,
    status: 'dry_run',
    connectorStatus: 'pending',
    note: '복합 트리거 적중',
    executedAt: '2026-12-30T09:00:00.000Z',
  };
  const validRow: AuditEntryRow = {
    id: '1',
    actorEmail: AUTO_RESPOND_ACTOR,
    action: AUTO_RESPOND_AUDIT_ACTION,
    target: '198.51.100.73',
    detail: validDetail,
    createdAt: '2026-12-30T09:00:00.000Z',
  };

  const parsed = parseAutoResponseRow(validRow);
  assert.ok(parsed, '유효 행은 파싱되어야 함');
  assert.equal(parsed?.status, 'dry_run');
  assert.equal(parsed?.trigger.mode, 'composite');
  assert.equal(parsed?.trigger.combinedScore, 0.54);
  assert.deepEqual(parsed?.trigger.matchedRuleIds, ['TG-SQLI-001']);
  assert.equal(parsed?.dryRun, true);

  const expectNull = (detail: Record<string, unknown>, label: string): void => {
    assert.equal(parseAutoResponseRow({ ...validRow, detail }), null, label);
  };
  expectNull({ ...validDetail, action: 'block_ip' }, '파괴적 액션 기록은 미노출');
  expectNull({ ...validDetail, status: 'sent?' }, '알 수 없는 status');
  expectNull({ ...validDetail, connectorStatus: 'unknown' }, '알 수 없는 connectorStatus');
  expectNull({ ...validDetail, trigger: undefined }, 'trigger 결손');
  expectNull({ ...validDetail, trigger: { mode: 'score', scoreThreshold: 0.5, combinedScore: 0.54 } }, '비복합 트리거 mode');
  expectNull({ ...validDetail, trigger: { mode: 'composite', scoreThreshold: 'x', combinedScore: 0.54 } }, 'scoreThreshold 비숫자');
  expectNull({ ...validDetail, executionId: '' }, 'executionId 결손');
  expectNull({ ...validDetail, executedAt: '' }, 'executedAt 결손');
});

// ---------------------------------------------------------------------------
// 2) 통합 테스트 — 웹훅 인제스트 → 파이프라인 훅 → 리뷰 큐 왕복
// ---------------------------------------------------------------------------

test('통합 — 킬스위치/드라이런/예산/쿨다운/테넌트 격리/라이브 정직 기록', async () => {
  const app: Express = createApiApp();
  const server: Server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const origin = `http://127.0.0.1:${(address as AddressInfo).port}`;

  const cookie = await signInDev(origin, `admin@${TENANT}.local`);
  const cookie2 = await signInDev(origin, `admin@${TENANT_2}.local`);

  /** 요청별 15초 상한 — 서버 무응답 시 300초 undici 기본값 대신 원인을 즉시 지목한다. */
  async function fetchLabeled(url: string, label: string, init: RequestInit = {}): Promise<Response> {
    try {
      return await fetch(url, { ...init, signal: AbortSignal.timeout(15_000) });
    } catch (err) {
      throw new Error(
        `fetch 실패(${label} ${url}): ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  const loadEvents = async (): Promise<PersistedEventRow[]> => {
    const res = await fetchLabeled(`${origin}/api/persist/events`, 'persist/events', {
      headers: authHeaders(cookie),
    });
    if (res.status === 429) return [];
    assert.equal(res.status, 200);
    const body = (await res.json()) as { events?: PersistedEventRow[] };
    return body.events ?? [];
  };
  const loadAuto = async (): Promise<AutoRespondRecord[]> => {
    const res = await fetchLabeled(`${origin}/api/v1/agent/auto-responses`, 'auto-responses', {
      headers: authHeaders(cookie),
    });
    if (res.status === 429) return [];
    assert.equal(res.status, 200);
    const body = (await res.json()) as { autoResponses?: AutoRespondRecord[] };
    return body.autoResponses ?? [];
  };
  const sendBatch = async (raws: string[], key = API_KEY): Promise<void> => {
    const res = await fetchLabeled(`${origin}${WEBHOOK}`, 'ingest/webhook', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': key },
      body: JSON.stringify({ logs: raws.map((raw) => ({ raw })) }),
    });
    assert.equal(res.status, 202, `웹훅 수락: ${raws.length}건`);
  };

  try {
    // =========================================================================
    // 블록 1 — 킬스위치 off(기본): 공격이 영속화되어도 자동 응답 기록은 0건
    // =========================================================================
    {
      await sendBatch([attackLog('198.51.100.73')]);
      await waitFor(loadEvents, (list) => list.length >= 1, 20_000);
      // 훅 실행 순서(영속화 → 자동 응답) 확인 여유: 킬스위치 off면 영구히 0건이다.
      await new Promise((resolve) => setTimeout(resolve, 500));
      const autos = await loadAuto();
      assert.equal(autos.length, 0, '킬스위치 off — 자동 응답 기록 0건');

      // 미인증 리뷰 큐 → 401
      const anon = await fetch(`${origin}/api/v1/agent/auto-responses`);
      assert.equal(anon.status, 401, '리뷰 큐는 세션 인증 필요');
    }

    // =========================================================================
    // 블록 2 — 킬스위치 on + 드라이런(기본 on): dry_run 기록 + 원시 로그 미유출
    // =========================================================================
    {
      process.env.AGENT_AUTO_RESPOND_ENABLED = 'true';
      delete process.env.AGENT_AUTO_DRY_RUN; // 기본 on
      resetAutoRespondStateForTests();

      await sendBatch([attackLog('198.51.100.74'), attackLog('198.51.100.75')]);
      const wanted = new Set(['198.51.100.74', '198.51.100.75']);
      const findFresh = (list: AutoRespondRecord[]): AutoRespondRecord[] | null => {
        const matched = list.filter((r) => wanted.has(r.target));
        return matched.length === 2 ? matched : null;
      };
      const fresh = (await waitFor(loadAuto, (list) => findFresh(list) !== null, 20_000))
        .filter((r) => wanted.has(r.target))
        .sort((a, b) => a.target.localeCompare(b.target));
      assert.equal(fresh.length, 2);
      for (const [index, record] of fresh.entries()) {
        assert.equal(record.status, 'dry_run', '드라이런 기본 on — 의도만 기록');
        assert.equal(record.dryRun, true);
        assert.equal(record.connectorStatus, 'pending');
        assert.equal(record.action, 'notify_telegram');
        assert.equal(record.trigger.mode, 'composite', '복합 트리거로 고정');
        assert.equal(record.trigger.scoreThreshold, 0.5, '재보정 확정 임계');
        assert.ok(record.trigger.combinedScore >= 0.5);
        assert.ok(record.trigger.matchedRuleIds.includes('TG-SQLI-001'));
        assert.equal(record.attackId, 'T1190');
        assert.match(record.executionId, /^auto-/);
        assert.ok(record.detectionId.length > 0);
        assert.equal(record.target, index === 0 ? '198.51.100.74' : '198.51.100.75');
        // 원시 로그 미유출 — 기록 전체 직렬화에 SQLi 원문이 없어야 한다(인젝션 표면 차단).
        assert.ok(
          !JSON.stringify(record).includes('UNION SELECT'),
          '자동 응답 기록에 원시 로그가 유출되면 안 된다'
        );
      }
    }

    // =========================================================================
    // 블록 3 — 예산 한도: 테넌트당 상한(1) 초과분은 스킵
    // =========================================================================
    {
      process.env.AGENT_AUTO_BUDGET_MAX = '1';
      resetAutoRespondStateForTests();
      const before = (await loadAuto()).length;

      await sendBatch([attackLog('198.51.100.80'), attackLog('198.51.100.81')]);
      await waitFor(
        loadAuto,
        (list) => list.some((r) => r.target === '198.51.100.80'),
        20_000
      );
      // 두 번째 이벤트 영속화+훅 완료 후에도 '198.51.100.81' 기록이 없어야 한다.
      await waitFor(loadEvents, (list) => list.length >= 5, 20_000);
      await new Promise((resolve) => setTimeout(resolve, 1_000));
      const autos = await loadAuto();
      assert.equal(
        autos.filter((r) => r.target === '198.51.100.81').length,
        0,
        '예산 소진 — 두 번째 후보 스킵'
      );
      assert.equal(autos.length, before + 1, '신규 기록은 첫 후보 1건뿐');
    }

    // =========================================================================
    // 블록 4 — 쿨다운: 같은 (테넌트, 발신 IP) 중복은 60분 내 스킵
    // =========================================================================
    {
      process.env.AGENT_AUTO_BUDGET_MAX = '10';
      process.env.AGENT_AUTO_COOLDOWN_MIN = '60';
      resetAutoRespondStateForTests();

      await sendBatch([
        attackLog('198.51.100.90', 'user-a'),
        attackLog('198.51.100.90', 'user-b'), // 같은 소스 IP, 서로 다른 이벤트
      ]);
      await waitFor(
        loadAuto,
        (list) => list.some((r) => r.target === '198.51.100.90'),
        20_000
      );
      await waitFor(loadEvents, (list) => list.length >= 7, 20_000);
      await new Promise((resolve) => setTimeout(resolve, 1_000));
      assert.equal(
        (await loadAuto()).filter((r) => r.target === '198.51.100.90').length,
        1,
        '쿨다운 내 동일 소스 — 두 번째는 스킵'
      );
    }

    // =========================================================================
    // 블록 5 — 테넌트 격리: 다른 테넌트의 리뷰 큐는 비어 있다
    // =========================================================================
    {
      const res = await fetch(`${origin}/api/v1/agent/auto-responses`, { headers: authHeaders(cookie2) });
      assert.equal(res.status, 200);
      const body = (await res.json()) as { autoResponses?: AutoRespondRecord[] };
      assert.equal((body.autoResponses ?? []).length, 0, '교차 테넌트 기록 미노출');
    }

    // =========================================================================
    // 블록 6 — 라이브 모드 + Telegram 미설정 → 'failed' 정직 기록
    // =========================================================================
    {
      process.env.AGENT_AUTO_DRY_RUN = 'false';
      process.env.AGENT_AUTO_BUDGET_MAX = '5';
      delete process.env.AGENT_AUTO_COOLDOWN_MIN; // 기본 5분
      resetAutoRespondStateForTests();

      await sendBatch([attackLog('198.51.100.99')]);
      const autos = await waitFor(
        loadAuto,
        (list) => list.some((r) => r.target === '198.51.100.99'),
        20_000
      );
      const record = autos.find((r) => r.target === '198.51.100.99');
      assert.ok(record, '대상 IP 기록 존재');
      assert.equal(record.status, 'failed', '전송 수단 없음 — 실패를 숨기지 않는다');
      assert.equal(record.connectorStatus, 'failed');
      assert.equal(record.dryRun, false);
      assert.ok(record.error?.includes('TELEGRAM'), '실패 사유에 Telegram 설정 누락 명시');
      assert.equal(record.trigger.mode, 'composite');

      // 정리 — 테스트 프로세스 환경 원복
      delete process.env.AGENT_AUTO_DRY_RUN;
      delete process.env.AGENT_AUTO_BUDGET_MAX;
      delete process.env.AGENT_AUTO_RESPOND_ENABLED;
    }
  } finally {
    await stopIngestionConsumer();
    await resetIngestionQueueForTests();
    resetIngestRouterForTests();
    resetIngestionStatsForTests();
    resetAutoRespondStateForTests();
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve()))
    );
  }
});