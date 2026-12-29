/**
 * [Phase 2] SOAR 실커넥터 어댑터 회귀 테스트 (잔여 ②).
 *
 * 검증 항목:
 * 1. 단위 — 미설정 시 attempted=false(pending 유지), 루프백 커넥터 2xx → ok,
 *    Bearer 토큰 전달, 페이로드 필드, 500/연결 거부 → ok=false(예외 없음).
 * 2. 통합 — 커넥터 설정 시 block_ip 실행이 connectorStatus='sent'로 기록되고,
 *    커넥터 500이면 502 + status='failed'로 정직하게 보고된다.
 *    커넥터 미설정이면 기존 pending 동작이 유지된다(회귀).
 *
 * 모든 네트워크 요청은 로컬 임시 포트(127.0.0.1)로만 전송된다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import {
  buildSoarConnectorRequest,
  executeSoarConnector,
  soarConnectorConfigured,
} from '../server/services/soarConnector.ts';
import type { SoarExecutionRecord } from '../src/types/security.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

delete process.env.GEMINI_API_KEY;
delete process.env.TELEGRAM_BOT_TOKEN;
delete process.env.TELEGRAM_CHAT_ID;

const CONNECTOR_ENV_KEYS = [
  'SOAR_CONNECTOR_URL',
  'SOAR_CONNECTOR_TOKEN',
  'SOAR_CONNECTOR_TIMEOUT_MS',
  'SOAR_WEBHOOK_URL',
] as const;

function preserveConnectorEnv(): () => void {
  const prev = new Map(CONNECTOR_ENV_KEYS.map((key) => [key, process.env[key]]));
  return () => {
    for (const key of CONNECTOR_ENV_KEYS) {
      const value = prev.get(key);
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  };
}

function makeRecord(overrides: Partial<SoarExecutionRecord> = {}): SoarExecutionRecord {
  return {
    executionId: 'soar-conn-1',
    action: 'block_ip',
    target: '203.0.113.66',
    detectionId: 'evt-1',
    note: 'test note',
    status: 'executed',
    connectorStatus: 'pending',
    approvedBy: 'admin@acme.local',
    executedAt: new Date().toISOString(),
    ...overrides,
  };
}

interface CapturedRequest {
  method: string | undefined;
  path: string | undefined;
  authorization: string | undefined;
  body: Record<string, unknown>;
}

interface ConnectorReceiver {
  origin: string;
  captured: CapturedRequest[];
  close: () => Promise<void>;
}

async function startConnectorReceiver(statusCode = 200): Promise<ConnectorReceiver> {
  const captured: CapturedRequest[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      let body: Record<string, unknown> = {};
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>;
      } catch {
        body = { parseError: true };
      }
      captured.push({
        method: req.method,
        path: req.url,
        authorization: req.headers.authorization,
        body,
      });
      res.statusCode = statusCode;
      res.end('{}');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('임시 포트 할당 실패');
  const { port } = address as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    captured,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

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

async function executeSoar(origin: string, cookie: string): Promise<Response> {
  return fetch(`${origin}/api/v1/soar/execute`, {
    method: 'POST',
    headers: authHeaders(cookie, { 'content-type': 'application/json' }),
    body: JSON.stringify({ action: 'block_ip', target: '203.0.113.66', approved: true }),
  });
}

test('[Phase 2] 커넥터 단위 — 미설정/페이로드/토큰/2xx', async (t) => {
  const restore = preserveConnectorEnv();
  t.after(restore);
  const receiver = await startConnectorReceiver();
  t.after(() => receiver.close());

  delete process.env.SOAR_CONNECTOR_URL;
  assert.equal(soarConnectorConfigured(), false);
  assert.deepEqual(await executeSoarConnector(makeRecord(), 'acme'), {
    attempted: false,
    ok: false,
  });
  assert.equal(receiver.captured.length, 0);

  process.env.SOAR_CONNECTOR_URL = `${receiver.origin}/soar/execute`;
  process.env.SOAR_CONNECTOR_TOKEN = 'test-token-123';
  assert.equal(soarConnectorConfigured(), true);

  const request = buildSoarConnectorRequest(makeRecord(), 'acme');
  assert.equal(request.event, 'soar.action.request');
  assert.equal(request.tenantId, 'acme');

  assert.deepEqual(await executeSoarConnector(makeRecord(), 'acme'), {
    attempted: true,
    ok: true,
  });
  assert.equal(receiver.captured.length, 1);
  assert.equal(receiver.captured[0]?.method, 'POST');
  assert.equal(receiver.captured[0]?.path, '/soar/execute');
  assert.equal(receiver.captured[0]?.authorization, 'Bearer test-token-123');
  assert.equal(receiver.captured[0]?.body.action, 'block_ip');
  assert.equal(receiver.captured[0]?.body.target, '203.0.113.66');
  assert.equal(receiver.captured[0]?.body.executionId, 'soar-conn-1');
});

test('[Phase 2] 커넥터 단위 — 500/연결 거부 모두 ok=false로 수렴', async (t) => {
  const restore = preserveConnectorEnv();
  t.after(restore);
  const receiver = await startConnectorReceiver(500);
  t.after(() => receiver.close());
  delete process.env.SOAR_CONNECTOR_TOKEN;

  process.env.SOAR_CONNECTOR_URL = `${receiver.origin}/soar/execute`;
  const failed = await executeSoarConnector(makeRecord(), 'acme');
  assert.equal(failed.attempted, true);
  assert.equal(failed.ok, false);
  assert.match(failed.error ?? '', /HTTP 500/);

  process.env.SOAR_CONNECTOR_URL = 'http://127.0.0.1:59998/soar/execute';
  process.env.SOAR_CONNECTOR_TIMEOUT_MS = '1000';
  const down = await executeSoarConnector(makeRecord(), 'acme');
  assert.equal(down.attempted, true);
  assert.equal(down.ok, false);
});

test('[Phase 2] SOAR 실행 통합 — 커넥터 성공 시 sent 기록', async (t) => {
  const restore = preserveConnectorEnv();
  t.after(restore);
  const receiver = await startConnectorReceiver();
  t.after(() => receiver.close());
  useTempDataDir();
  process.env.SOAR_CONNECTOR_URL = `${receiver.origin}/soar/execute`;
  delete process.env.SOAR_CONNECTOR_TOKEN;
  delete process.env.SOAR_WEBHOOK_URL;

  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(() => close());
  const cookie = await signInDev(origin, 'admin@acme.local');

  const resp = await executeSoar(origin, cookie);
  assert.equal(resp.status, 200);
  const body = (await resp.json()) as {
    ok: boolean;
    execution: { connectorStatus: string; status: string };
  };
  assert.equal(body.ok, true);
  assert.equal(body.execution.connectorStatus, 'sent');
  assert.equal(body.execution.status, 'executed');
  assert.equal(receiver.captured.length, 1);
  assert.equal(receiver.captured[0]?.authorization, undefined, '토큰 미설정이면 헤더 없음');
});

test('[Phase 2] SOAR 실행 통합 — 커넥터 500이면 502 failed 기록', async (t) => {
  const restore = preserveConnectorEnv();
  t.after(restore);
  const receiver = await startConnectorReceiver(500);
  t.after(() => receiver.close());
  useTempDataDir();
  process.env.SOAR_CONNECTOR_URL = `${receiver.origin}/soar/execute`;
  delete process.env.SOAR_WEBHOOK_URL;

  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(() => close());
  const cookie = await signInDev(origin, 'admin@acme.local');

  const resp = await executeSoar(origin, cookie);
  assert.equal(resp.status, 502);
  const body = (await resp.json()) as {
    ok: boolean;
    execution: { connectorStatus: string; status: string };
  };
  assert.equal(body.ok, false);
  assert.equal(body.execution.status, 'failed');
  assert.equal(body.execution.connectorStatus, 'failed');
});

test('[Phase 2] SOAR 실행 통합 — 커넥터 미설정이면 기존 pending 유지(회귀)', async (t) => {
  const restore = preserveConnectorEnv();
  t.after(restore);
  useTempDataDir();
  delete process.env.SOAR_CONNECTOR_URL;
  delete process.env.SOAR_WEBHOOK_URL;

  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(() => close());
  const cookie = await signInDev(origin, 'admin@acme.local');

  const resp = await executeSoar(origin, cookie);
  assert.equal(resp.status, 200);
  const body = (await resp.json()) as {
    ok: boolean;
    execution: { connectorStatus: string; status: string };
  };
  assert.equal(body.execution.connectorStatus, 'pending');
  assert.equal(body.execution.status, 'executed');
});
