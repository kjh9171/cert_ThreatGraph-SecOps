/**
 * [Phase 2] SOAR 실행 웹훅 회귀 테스트.
 *
 * 검증 항목:
 * 1. URL 검증 — https 허용 / 공용 IP http 거부 / 루프백 http 허용 /
 *    사설·링크 로컬 IP 리터럴 거부 / 자격증명 포함 URL 거부 / 쓰레기 값 거부.
 * 2. 발송 단위 — 루프백 수신처에 JSON POST 전달, 수신처 500 → delivered=false,
 *    미설정 → attempted=false, 모두 예외 없이 수렴.
 * 3. 통합 — admin SOAR 실행(200)이 웹훅 페이로드를 발생시키고,
 *    웹훅 수신처가 죽어 있어도 실행 응답은 200을 유지한다(fire-and-forget).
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
  buildSoarWebhookPayload,
  notifySoarExecution,
  validateSoarWebhookUrl,
  type SoarWebhookPayload,
} from '../server/services/soarWebhook.ts';
import type { SoarExecutionRecord } from '../src/types/security.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

delete process.env.GEMINI_API_KEY;
delete process.env.TELEGRAM_BOT_TOKEN;
delete process.env.TELEGRAM_CHAT_ID;

function makeRecord(overrides: Partial<SoarExecutionRecord> = {}): SoarExecutionRecord {
  return {
    executionId: 'soar-test-1',
    action: 'block_ip',
    target: '203.0.113.66',
    detectionId: 'evt-1',
    note: '',
    status: 'executed',
    connectorStatus: 'pending',
    approvedBy: 'admin@acme.local',
    executedAt: new Date().toISOString(),
    ...overrides,
  };
}

interface CapturedWebhook {
  method: string | undefined;
  path: string | undefined;
  body: Record<string, unknown>;
}

interface WebhookReceiver {
  origin: string;
  captured: CapturedWebhook[];
  close: () => Promise<void>;
}

async function startWebhookReceiver(statusCode = 200): Promise<WebhookReceiver> {
  const captured: CapturedWebhook[] = [];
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
      captured.push({ method: req.method, path: req.url, body });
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

const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(predicate: () => boolean, timeoutMs = 2_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await sleep(50);
  }
  return predicate();
}

function restoreEnv(key: string, prev: string | undefined): void {
  if (prev === undefined) delete process.env[key];
  else process.env[key] = prev;
}

test('[Phase 2] 웹훅 URL 검증 — 허용/거부 경계', () => {
  assert.ok(validateSoarWebhookUrl('https://hooks.example.com/threatgraph') !== null);
  assert.ok(validateSoarWebhookUrl('https://203.0.113.10/hook') !== null, '공용 IP https 허용');
  assert.ok(validateSoarWebhookUrl('http://127.0.0.1:9999/hook') !== null, '루프백 http 허용');
  assert.ok(validateSoarWebhookUrl('http://localhost:9999/hook') !== null, 'localhost http 허용');

  assert.equal(validateSoarWebhookUrl('http://hooks.example.com/hook'), null, '공용 http 거부');
  assert.equal(validateSoarWebhookUrl('http://203.0.113.10/hook'), null, '공용 IP http 거부');
  assert.equal(validateSoarWebhookUrl('https://10.0.0.5/hook'), null, '사설 IP 거부');
  assert.equal(validateSoarWebhookUrl('https://192.168.1.10/hook'), null, '사설 IP 거부');
  assert.equal(validateSoarWebhookUrl('https://172.16.0.10/hook'), null, '사설 IP 거부');
  assert.equal(validateSoarWebhookUrl('https://169.254.169.254/latest'), null, '링크 로컬/메타데이터 거부');
  assert.equal(validateSoarWebhookUrl('https://user:pass@hooks.example.com/hook'), null, '자격증명 포함 거부');
  assert.equal(validateSoarWebhookUrl('ftp://127.0.0.1/hook'), null, '루프백도 ftp 거부');
  assert.equal(validateSoarWebhookUrl('not-a-url'), null);
  assert.equal(validateSoarWebhookUrl(''), null);
  assert.equal(validateSoarWebhookUrl(undefined), null);
});

test('[Phase 2] 웹훅 페이로드 빌더 — executed/failed 이벤트 구분', () => {
  const executed = buildSoarWebhookPayload(makeRecord(), 'acme');
  assert.equal(executed.event, 'soar.executed');
  assert.equal(executed.action, 'block_ip');
  assert.equal(executed.tenantId, 'acme');

  const failed = buildSoarWebhookPayload(makeRecord({ status: 'failed' }), 'acme');
  assert.equal(failed.event, 'soar.failed');
});

test('[Phase 2] 웹훅 발송 단위 — 전달/실패/미설정 수렴', async (t) => {
  const receiver = await startWebhookReceiver();
  t.after(() => receiver.close());
  const prevUrl = process.env.SOAR_WEBHOOK_URL;
  t.after(() => restoreEnv('SOAR_WEBHOOK_URL', prevUrl));

  const payload: SoarWebhookPayload = buildSoarWebhookPayload(makeRecord(), 'acme');

  // 미설정 → 시도 없음
  delete process.env.SOAR_WEBHOOK_URL;
  assert.deepEqual(await notifySoarExecution(payload), { attempted: false, delivered: false });
  assert.equal(receiver.captured.length, 0);

  // 정상 전달
  process.env.SOAR_WEBHOOK_URL = `${receiver.origin}/hook`;
  assert.deepEqual(await notifySoarExecution(payload), { attempted: true, delivered: true });
  assert.equal(receiver.captured.length, 1);
  assert.equal(receiver.captured[0]?.method, 'POST');
  assert.equal(receiver.captured[0]?.path, '/hook');
  assert.equal(receiver.captured[0]?.body.action, 'block_ip');
  assert.equal(receiver.captured[0]?.body.target, '203.0.113.66');
  assert.equal(receiver.captured[0]?.body.event, 'soar.executed');

  // 거부 대상 URL(공용 http) → 시도 없음
  process.env.SOAR_WEBHOOK_URL = 'http://hooks.example.com/hook';
  assert.deepEqual(await notifySoarExecution(payload), { attempted: false, delivered: false });
});

test('[Phase 2] 웹훅 수신처 500 — delivered=false로 수렴', async (t) => {
  const receiver = await startWebhookReceiver(500);
  t.after(() => receiver.close());
  const prevUrl = process.env.SOAR_WEBHOOK_URL;
  t.after(() => restoreEnv('SOAR_WEBHOOK_URL', prevUrl));
  process.env.SOAR_WEBHOOK_TIMEOUT_MS = '2000';

  process.env.SOAR_WEBHOOK_URL = `${receiver.origin}/hook`;
  const payload = buildSoarWebhookPayload(makeRecord(), 'acme');
  assert.deepEqual(await notifySoarExecution(payload), { attempted: true, delivered: false });
});

test('[Phase 2] SOAR 실행 통합 — 웹훅 통지 + 장애 격리', async (t) => {
  const receiver = await startWebhookReceiver();
  t.after(() => receiver.close());
  const prevUrl = process.env.SOAR_WEBHOOK_URL;
  t.after(() => restoreEnv('SOAR_WEBHOOK_URL', prevUrl));
  useTempDataDir();
  process.env.SOAR_WEBHOOK_URL = `${receiver.origin}/soar-hook`;

  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(() => close());
  const cookie = await signInDev(origin, 'admin@acme.local');

  const exec = await fetch(`${origin}/api/v1/soar/execute`, {
    method: 'POST',
    headers: authHeaders(cookie, { 'content-type': 'application/json' }),
    body: JSON.stringify({ action: 'block_ip', target: '203.0.113.66', approved: true }),
  });
  assert.equal(exec.status, 200);
  const execBody = (await exec.json()) as { ok: boolean; execution: { executionId: string } };
  assert.equal(execBody.ok, true);

  const arrived = await waitFor(() => receiver.captured.length > 0);
  assert.ok(arrived, '웹훅 페이로드가 도착해야 한다');
  assert.equal(receiver.captured[0]?.path, '/soar-hook');
  assert.equal(receiver.captured[0]?.body.executionId, execBody.execution.executionId);
  assert.equal(receiver.captured[0]?.body.action, 'block_ip');
  assert.equal(receiver.captured[0]?.body.status, 'executed');
});

test('[Phase 2] SOAR 실행 — 웹훅 수신처 다운에도 응답 200 유지', async (t) => {
  const prevUrl = process.env.SOAR_WEBHOOK_URL;
  t.after(() => restoreEnv('SOAR_WEBHOOK_URL', prevUrl));
  useTempDataDir();
  // 아무도 듣지 않는 루프백 포트(연결 거부) — fire-and-forget 격리 확인.
  process.env.SOAR_WEBHOOK_URL = 'http://127.0.0.1:59999/hook';
  process.env.SOAR_WEBHOOK_TIMEOUT_MS = '1000';

  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(() => close());
  const cookie = await signInDev(origin, 'admin@acme.local');

  const exec = await fetch(`${origin}/api/v1/soar/execute`, {
    method: 'POST',
    headers: authHeaders(cookie, { 'content-type': 'application/json' }),
    body: JSON.stringify({ action: 'block_ip', target: '203.0.113.67', approved: true }),
  });
  assert.equal(exec.status, 200);
  const execBody = (await exec.json()) as { ok: boolean };
  assert.equal(execBody.ok, true);
});
