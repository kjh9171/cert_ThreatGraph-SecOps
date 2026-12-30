/**
 * [P0 트리아지 에이전트] 읽기 전용 자동 트리아지 회귀 테스트.
 *
 * 검증 항목:
 * 1. runTriageForBatch — CRITICAL/WARNING 플래그 이벤트 → 결정론적 요약 + 추천 조치
 *    파생 + audit_logs(action='agent_triage') 기록. SAFE뿐인 배치는 스킵(노이즈 방지).
 * 2. 킬 스위치 — TRIAGE_AGENT_ENABLED=false 면 어떤 기록도 남기지 않는다.
 * 3. 파이프라인 배선 — handleIngestBatch 후처리가 실제로 에이전트를 태운다
 *    (블랙리스트 IP → ruleScore 1.0 → WARNING 확정 → agent_triage 자동 기록, 폴링 대기).
 * 4. GET /api/v1/triage/alerts — 미인증 401 / 인증 200 shape(방어적 파싱 포함).
 *
 * 읽기 전용 보장: 이 에이전트는 어떤 SOAR 액션도 실행하지 않는다(실행은 승인 모달
 * 경유 수동 게이트). 모든 요청은 로컬 임시 포트(127.0.0.1) 프로세스 내 앱으로만
 * 전송된다. 절대 운영 서버에 대한 테스트가 아니다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import { getPersistStore } from '../server/db/persistStore.ts';
import { handleIngestBatch } from '../server/ingestion/pipeline.ts';
import {
  resetTriageAgentForTests,
  runTriageForBatch,
  toTriageSourceEvent,
  TRIAGE_AGENT_AUDIT_ACTION,
  type TriageSourceEvent,
} from '../server/services/triageAgent.ts';
import { setTenantBlacklist, resetBlacklistForTests } from '../server/detection/deterministicEngine.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

// local-dev 모드 고정(운영 DB 환경변수 오염 방지) + 외부 전송 시크릿 제거.
delete process.env.DATABASE_URL;
delete process.env.GEMINI_API_KEY;
delete process.env.TELEGRAM_BOT_TOKEN;
delete process.env.TELEGRAM_CHAT_ID;
// LLM을 확실히 거부되는 포트로 라우팅 — 트리아지는 결정론적 폴백만 검증한다.
process.env.COPILOT_LLM_ENDPOINT = 'http://127.0.0.1:9/v1/chat/completions';

async function startApp(app: Express): Promise<{ origin: string; close: () => Promise<void> }> {
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('임시 포트 할당 실패');
  const { port } = address as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

function mkEvent(overrides: Partial<TriageSourceEvent> = {}): TriageSourceEvent {
  return {
    id: 'E-1',
    sourceIp: '203.0.113.66',
    threatLevel: 'CRITICAL',
    attackId: 'T1190',
    assetName: 'web-gw-01',
    riskScore: 80,
    timestamp: new Date().toISOString(),
    ...overrides,
  };
}

test('runTriageForBatch — CRITICAL/WARNING 플래그 → 요약+추천 조치+감사 기록', async () => {
  useTempDataDir();
  resetTriageAgentForTests();
  const store = getPersistStore();
  const events = [
    mkEvent(),
    mkEvent({ id: 'E-2', sourceIp: '198.51.100.77', threatLevel: 'WARNING', attackId: 'T1059', riskScore: 60 }),
    // 내부 대역 SAFE 이벤트 — 플래그 집계/추천에 포함되면 안 된다.
    mkEvent({ id: 'E-3', sourceIp: '10.0.0.5', threatLevel: 'SAFE', attackId: 'UNKNOWN', riskScore: 5 }),
  ];

  const result = await runTriageForBatch('acme', events);

  assert.ok(result, '플래그 이벤트가 있으면 트리아지 결과가 반환된다');
  assert.equal(result.source, 'deterministic', 'LLM 엔드포인트 거부 → 결정론적 폴백');
  assert.equal(result.criticalCount, 1);
  assert.equal(result.warningCount, 1);
  assert.deepEqual(result.eventIds, ['E-1', 'E-2'], 'SAFE 이벤트(E-3)는 트리아지 대상에서 제외');
  assert.ok(result.summary.length > 0);
  const blockIp = result.recommendedActions.find((a) => a.action === 'block_ip');
  assert.ok(blockIp, '외부 IP에 대한 block_ip 제안이 파생된다');
  assert.equal(blockIp.target, '203.0.113.66');
  assert.ok(
    result.recommendedActions.some((a) => a.action === 'notify_telegram'),
    'CRITICAL 존재 시 notify_telegram 제안이 파생된다'
  );

  // 감사 로그 기록 확인 — action='agent_triage', detail 계약 일치.
  const rows = await store.loadAudit('acme', { actionPrefix: TRIAGE_AGENT_AUDIT_ACTION });
  assert.equal(rows.length, 1);
  assert.equal(rows[0].actorEmail, 'triage-agent@system.local');
  assert.equal(rows[0].detail.source, 'deterministic');
  assert.equal(rows[0].detail.criticalCount, 1);
  assert.ok(typeof rows[0].detail.summary === 'string');
});

test('runTriageForBatch — SAFE뿐인 배치는 스킵(감사 기록 없음)', async () => {
  useTempDataDir();
  resetTriageAgentForTests();
  const result = await runTriageForBatch('acme', [
    mkEvent({ threatLevel: 'SAFE', attackId: 'UNKNOWN' }),
    mkEvent({ id: 'E-2', threatLevel: 'CAUTION', sourceIp: '192.0.2.10' }),
  ]);
  assert.equal(result, null, 'CRITICAL/WARNING 없으면 트리아지를 태우지 않는다');
  const rows = await getPersistStore().loadAudit('acme', { actionPrefix: TRIAGE_AGENT_AUDIT_ACTION });
  assert.equal(rows.length, 0);
});

test('runTriageForBatch — 킬 스위치(TRIAGE_AGENT_ENABLED=false)면 완전 스킵', async () => {
  useTempDataDir();
  resetTriageAgentForTests();
  process.env.TRIAGE_AGENT_ENABLED = 'false';
  try {
    const result = await runTriageForBatch('acme', [mkEvent()]);
    assert.equal(result, null);
    const rows = await getPersistStore().loadAudit('acme', { actionPrefix: TRIAGE_AGENT_AUDIT_ACTION });
    assert.equal(rows.length, 0, '킬 스위치 상태에서는 감사 기록도 남기지 않는다');
  } finally {
    delete process.env.TRIAGE_AGENT_ENABLED;
  }
});

test('파이프라인 배선 — 블랙리스트 IP 이벤트 영속화 시 agent_triage 자동 기록', async () => {
  useTempDataDir();
  resetTriageAgentForTests();
  resetBlacklistForTests();
  // 블랙리스트 IP → TG-BLACKLIST-IP(score 1.0) → combined 0.60 → WARNING 확정.
  setTenantBlacklist('acme', ['203.0.113.199'], []);
  try {
    await handleIngestBatch(
      'acme',
      [
        {
          raw: JSON.stringify({
            timestamp: new Date().toISOString(),
            src_ip: '203.0.113.199',
            dst_ip: '10.9.0.9',
            message: 'routine request from blacklisted source',
          }),
        },
      ],
      new Date().toISOString()
    );

    // 트리아지는 비차단(void+catch) 후처리다 — 짧은 폴링으로 기록 대기를 허용한다.
    const store = getPersistStore();
    let rows = await store.loadAudit('acme', { actionPrefix: TRIAGE_AGENT_AUDIT_ACTION });
    const deadline = Date.now() + 3_000;
    while (rows.length === 0 && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      rows = await store.loadAudit('acme', { actionPrefix: TRIAGE_AGENT_AUDIT_ACTION });
    }
    assert.equal(rows.length, 1, 'handleIngestBatch 후처리가 트리아지 에이전트를 실행해야 한다');
    assert.ok(typeof rows[0].detail.summary === 'string');
    assert.ok(Array.isArray(rows[0].detail.recommendedActions));

    // 테넌트 격리 — 다른 테넌트 감사 로그에는 흔적이 없어야 한다.
    const otherRows = await store.loadAudit('other', { actionPrefix: TRIAGE_AGENT_AUDIT_ACTION });
    assert.equal(otherRows.length, 0);
  } finally {
    resetBlacklistForTests();
  }
});

test('GET /api/v1/triage/alerts — 미인증 401 / 인증 200 shape', async () => {
  useTempDataDir();
  resetTriageAgentForTests();
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  try {
    // 1) 미인증 게이트
    const unauth = await fetch(`${origin}/api/v1/triage/alerts`);
    assert.equal(unauth.status, 401);

    // 2) 에이전트 감사 기록 시드 → 인증 조회
    await getPersistStore().writeAudit('acme', {
      actorEmail: 'triage-agent@system.local',
      action: TRIAGE_AGENT_AUDIT_ACTION,
      target: 'NEVT-1',
      detail: {
        eventIds: ['NEVT-1'],
        criticalCount: 1,
        warningCount: 0,
        topAttackType: 'T1190',
        summary: '고위험 이벤트 1건 감지(CRITICAL 1 / WARNING 0).',
        source: 'deterministic',
        model: null,
        recommendedActions: [
          { action: 'block_ip', target: '203.0.113.66', rationale: '최근 1건 중 1회 출현한 외부 소스 IP' },
        ],
      },
    });

    const cookie = await signInDev(origin, 'admin@acme.local');
    const resp = await fetch(`${origin}/api/v1/triage/alerts?limit=5`, { headers: authHeaders(cookie) });
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as { alerts: Array<Record<string, unknown>> };
    assert.ok(Array.isArray(body.alerts));
    assert.equal(body.alerts.length, 1);
    const alert = body.alerts[0];
    assert.equal(alert.source, 'deterministic');
    assert.equal(alert.criticalCount, 1);
    assert.equal(alert.warningCount, 0);
    assert.deepEqual(alert.eventIds, ['NEVT-1']);
    assert.deepEqual(alert.recommendedActions, [
      { action: 'block_ip', target: '203.0.113.66', rationale: '최근 1건 중 1회 출현한 외부 소스 IP' },
    ]);
    assert.ok(typeof alert.summary === 'string' && alert.summary.length > 0);
    assert.ok(typeof alert.createdAt === 'string');

    // 3) 접두사는 일치하지만 detail이 계약(summary 없음)인 행은 방어적으로 폐기된다.
    await getPersistStore().writeAudit('acme', {
      actorEmail: 'x@system.local',
      action: TRIAGE_AGENT_AUDIT_ACTION,
      detail: { notSummary: 'should not appear' },
    });
    const resp2 = await fetch(`${origin}/api/v1/triage/alerts`, { headers: authHeaders(cookie) });
    assert.equal(resp2.status, 200);
    const body2 = (await resp2.json()) as { alerts: Array<Record<string, unknown>> };
    assert.equal(body2.alerts.length, 1, 'detail 계약 불일치 행은 노출되지 않는다');
  } finally {
    await close();
  }
});

test('toTriageSourceEvent — 누락/오염 필드 정규화(방어적 추출)', () => {
  const ev = toTriageSourceEvent('E-9', {
    sourceIp: 123, // 타입 불일치 → 빈 문자열
    threatLevel: null,
    combinedScore: 'high', // NaN 방지 → 0
    targetAssetName: '',
    assetId: 'asset-42',
  });
  assert.equal(ev.id, 'E-9');
  assert.equal(ev.sourceIp, '');
  assert.equal(ev.threatLevel, '');
  assert.equal(ev.riskScore, 0);
  assert.equal(ev.assetName, 'asset-42', 'targetAssetName이 빈 문자열이면 assetId로 폴백');

  const empty = toTriageSourceEvent('E-10', undefined);
  assert.equal(empty.sourceIp, '');
  assert.equal(empty.assetName, 'Unknown');
});
