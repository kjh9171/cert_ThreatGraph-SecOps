/**
 * [Master] 대시보드 요약 + Copilot 분석 API + SOAR responder 게이트 회귀 테스트.
 *
 * 검증 항목:
 * 1. GET /api/v1/dashboard/summary — 미인증 401 / 집계 shape(위험도·등급 분포·
 *    7일 시계열·상위 소스 IP·인제스트 큐/포맷) / BENIGN(오탐) 라벨 제외.
 * 2. POST /api/v1/copilot/analyze — 미인증 401 / 결정론적 폴백 shape /
 *    추천 조치 파생(외부 IP block_ip + CRITICAL 통보) / 테넌트 스코프.
 * 3. POST /api/v1/soar/execute — responder 롤 허용(200), viewer는 403.
 *
 * 모든 요청은 로컬 임시 포트(127.0.0.1)의 프로세스 내 Express 앱으로만
 * 전송된다. 절대 운영 서버에 대한 테스트가 아니다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import { getPersistStore } from '../server/db/persistStore.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

// local-dev 모드 고정(운영 DB 환경변수 오염 방지) + 외부 전송 시크릿 제거.
delete process.env.DATABASE_URL;
delete process.env.GEMINI_API_KEY;
delete process.env.TELEGRAM_BOT_TOKEN;
delete process.env.TELEGRAM_CHAT_ID;
// LLM을 확실히 거부되는 포트로 라우팅 — copilot/analyze는 결정론적 폴백만 검증한다.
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

function mkEventPayload(
  id: string,
  overrides: Record<string, unknown> = {}
): Record<string, unknown> {
  return {
    id,
    timestamp: new Date().toISOString(),
    sourceIp: '203.0.113.66',
    threatLevel: 'CRITICAL',
    assetRiskScore: 80,
    combinedScore: 0.8,
    attackId: 'T1190',
    ...overrides,
  };
}

test('dashboard/summary — 미인증 401', async () => {
  useTempDataDir();
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  try {
    const resp = await fetch(`${origin}/api/v1/dashboard/summary`);
    assert.equal(resp.status, 401);
  } finally {
    await close();
  }
});

test('copilot/analyze — 미인증 401', async () => {
  useTempDataDir();
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  try {
    const resp = await fetch(`${origin}/api/v1/copilot/analyze`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(resp.status, 401);
  } finally {
    await close();
  }
});

test('summary/analyze 집계 + SOAR responder 게이트', async () => {
  useTempDataDir();
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  try {
    const adminCookie = await signInDev(origin, 'admin@acme.local');

    // acme 테넌트에 이벤트 2건 시드 — E1은 BENIGN(오탐) 라벨로 summary 집계에서 제외된다.
    const store = getPersistStore();
    await store.saveEvents('acme', [
      { id: 'E1', payload: mkEventPayload('E1') },
      {
        id: 'E2',
        payload: mkEventPayload('E2', {
          sourceIp: '198.51.100.66',
          threatLevel: 'SAFE',
          assetRiskScore: 10,
          combinedScore: 0.1,
          attackId: 'UNKNOWN',
        }),
      },
    ]);
    await store.saveLabels('acme', { E1: 'BENIGN' });

    // ── 1) dashboard/summary ──────────────────────────────────────────────
    const summaryResp = await fetch(`${origin}/api/v1/dashboard/summary`, {
      headers: authHeaders(adminCookie),
    });
    assert.equal(summaryResp.status, 200);
    const summary = (await summaryResp.json()) as Record<string, any>;
    assert.equal(summary.totals.stored, 2);
    assert.equal(summary.totals.active, 1, 'BENIGN 라벨 이벤트는 active 집계에서 제외');
    assert.equal(summary.totals.excludedFalsePositive, 1);
    assert.equal(summary.riskScore.samples, 1);
    assert.equal(summary.riskScore.average, 10);
    assert.equal(summary.threatLevels.CRITICAL, 0, 'E1(CRITICAL)은 BENIGN이라 분포에서 제외');
    assert.equal(summary.threatLevels.SAFE, 1);
    assert.equal(summary.timeSeries.length, 7);
    assert.ok(Array.isArray(summary.topSourceIps));
    assert.deepEqual(summary.topSourceIps[0], { ip: '198.51.100.66', count: 1 });
    assert.equal(summary.ingest.queue.backend, 'memory', 'REDIS_URL 미설정 시 인메모리 폴백');
    assert.ok(Array.isArray(summary.ingest.formats));

    // ── 2) copilot/analyze — 결정론적 폴백 + 추천 조치 ────────────────────
    const analyzeResp = await fetch(`${origin}/api/v1/copilot/analyze`, {
      method: 'POST',
      headers: authHeaders(adminCookie, { 'content-type': 'application/json' }),
      body: JSON.stringify({}),
    });
    assert.equal(analyzeResp.status, 200);
    const analyze = (await analyzeResp.json()) as Record<string, any>;
    assert.equal(analyze.ok, true);
    assert.equal(analyze.source, 'deterministic', 'LLM 엔드포인트 거부 → 결정론적 폴백');
    assert.equal(analyze.analyzedCount, 2);
    assert.ok(typeof analyze.summary === 'string' && analyze.summary.length > 0);
    const blockIp = analyze.recommendedActions.find(
      (a: { action: string }) => a.action === 'block_ip'
    );
    assert.ok(blockIp, '외부 IP에 대한 block_ip 추천이 파생되어야 한다');
    assert.equal(blockIp.target, '203.0.113.66');
    assert.ok(
      analyze.recommendedActions.some(
        (a: { action: string }) => a.action === 'notify_telegram'
      ),
      'CRITICAL 이벤트 존재 시 통보 추천이 파생되어야 한다'
    );

    // ── 3) SOAR execute — responder 허용 / viewer 거부 ────────────────────
    const responderCookie = await signInDev(origin, 'responder@acme.local');
    const responderResp = await fetch(`${origin}/api/v1/soar/execute`, {
      method: 'POST',
      headers: authHeaders(responderCookie, { 'content-type': 'application/json' }),
      body: JSON.stringify({ action: 'block_ip', target: '203.0.113.66', approved: true }),
    });
    assert.equal(responderResp.status, 200, 'responder는 SOAR 실행 게이트를 통과해야 한다');

    const viewerCookie = await signInDev(origin, 'viewer@acme.local');
    const viewerResp = await fetch(`${origin}/api/v1/soar/execute`, {
      method: 'POST',
      headers: authHeaders(viewerCookie, { 'content-type': 'application/json' }),
      body: JSON.stringify({ action: 'block_ip', target: '203.0.113.66', approved: true }),
    });
    assert.equal(viewerResp.status, 403, 'viewer는 SOAR 실행이 거부되어야 한다');
  } finally {
    await close();
  }
});
