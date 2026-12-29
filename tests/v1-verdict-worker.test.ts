/**
 * [P3] LLM 판정 근거 워커 회귀 테스트.
 *
 * 검증 항목:
 * 1. 성공 경로 — 루프백 가상 OpenAI 호환 서버가 판정을 반환하면 캐시 적재 후
 *    다음 계약 조회부터 xai.llm_verdict/labeling.verdict가 LLM 산출물로 대체된다.
 * 2. 실패 수렴 — 엔드포인트 다운 시 휴리스틱 유지(응답 실패 없음) + 서킷
 *    브레이커 오픈(연속 실패 후 네트워크 시도 중단).
 * 3. 쿼터/스위치 — 테넌트 LLM 비활성 또는 워커 스위치 off면 네트워크 시도 0회.
 *
 * 모든 요청은 로컬 임시 포트(127.0.0.1)로만 전송된다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import { setLlmConfig } from '../server/utils/llmQuota.ts';
import {
  resetVerdictWorkerForTests,
  workerDiagnostics,
} from '../server/services/verdictWorker.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

delete process.env.GEMINI_API_KEY;

const WORKER_VERDICT = 'Worker verdict: 메타데이터 서비스 SSRF 시도 — 즉시 IP 차단을 권장합니다.';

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

interface FakeLlmServer {
  origin: string;
  requests: number;
  close: () => Promise<void>;
}

/** OpenAI 호환 chat/completions 스텁 — 성공/실패 모드를 선택적으로 반환한다. */
async function startFakeLlm(mode: 'ok' | 'fail'): Promise<FakeLlmServer> {
  const requests = { count: 0 };
  const server = createServer((req, res) => {
    requests.count += 1;
    if (mode === 'fail') {
      res.statusCode = 500;
      res.end(JSON.stringify({ error: 'fake failure' }));
      return;
    }
    res.setHeader('content-type', 'application/json');
    res.end(
      JSON.stringify({
        choices: [{ message: { content: '```\n' + WORKER_VERDICT + '\n```' } }],
      })
    );
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('임시 포트 할당 실패');
  const { port } = address as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    get requests() {
      return requests.count;
    },
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

/** 계약 검증용 AnalyzedEvent payload — SSRF(T1552/CAPEC-76/CWE-918) 시나리오. */
function makeEventPayload(id: string) {
  const timestamp = new Date(Date.now() - 10 * 60_000).toISOString();
  return {
    id,
    timestamp,
    sourceType: 'WAF',
    deviceCategory: '단일 보안장비',
    assetId: 'asset-web-01',
    targetAssetName: '주문 API 게이트웨이',
    dstIp: '10.0.0.5',
    dstPort: 443,
    sourceIp: '203.0.113.20',
    rawLog: `203.0.113.20 - - [${timestamp}] "GET /proxy?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1" 200 128 "-" "curl/8.4"`,
    attackId: 'T1552',
    tacticId: 'TA0009',
    capecId: 'CAPEC-76',
    cweId: 'CWE-918',
    matchedBy: 'Sigma + LLM',
    confidence: 93,
    baseSeverityScore: 8.0,
    assetRiskScore: 11.7,
    suppressedAsNoise: false,
    reasoningKo: 'IMDS 메타데이터 경로 접근 시도가 탐지되었습니다.',
  };
}

async function seedEvent(origin: string, cookie: string, payload: unknown): Promise<void> {
  const resp = await fetch(`${origin}/api/persist/events`, {
    method: 'POST',
    headers: authHeaders(cookie, { 'content-type': 'application/json' }),
    body: JSON.stringify({ events: [{ id: (payload as { id: string }).id, payload }] }),
  });
  assert.equal(resp.status, 200, `이벤트 시드 실패: HTTP ${resp.status}`);
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** 워커 캐시 적재 대기 — source가 'worker'가 될 때까지 폴링. */
async function pollWorkerVerdict(
  origin: string,
  cookie: string,
  detectionId: string,
  timeoutMs = 6000
): Promise<{ source: string; verdict: string } | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const resp = await fetch(`${origin}/api/v1/detections/${detectionId}/verdict`, {
      headers: authHeaders(cookie),
    });
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as { source: string; verdict: string };
    if (body.source === 'worker') return body;
    await sleep(200);
  }
  return null;
}

test('[P3] LLM 판정 워커 — 성공 경로·캐시 대체', async (t) => {
  resetVerdictWorkerForTests();
  useTempDataDir();
  const fake = await startFakeLlm('ok');
  const prevEndpoint = process.env.LLM_VERDICT_ENDPOINT;
  process.env.LLM_VERDICT_ENDPOINT = `${fake.origin}/v1/chat/completions`;
  process.env.LLM_VERDICT_WORKER_ENABLED = 'true';
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(async () => {
    await close();
    await fake.close();
    if (prevEndpoint === undefined) delete process.env.LLM_VERDICT_ENDPOINT;
    else process.env.LLM_VERDICT_ENDPOINT = prevEndpoint;
    resetVerdictWorkerForTests();
  });

  const cookie = await signInDev(origin, 'admin@acme.local');
  await seedEvent(origin, cookie, makeEventPayload('ev-p3-a'));

  // 첫 조회: 캐시 미스 → 휴리스틱 즉시 반환 + 백그라운드 트리거
  const first = await fetch(`${origin}/api/v1/detections/ev-p3-a/verdict`, {
    headers: authHeaders(cookie),
  });
  assert.equal(first.status, 200);
  const firstBody = (await first.json()) as { source: string; verdict: string };
  assert.equal(firstBody.source, 'heuristic');
  assert.ok(firstBody.verdict.includes('자동 판정'));

  // 워커 완료 대기 → source 'worker', 정제된 텍스트(코드 펜스 제거)
  const workerBody = await pollWorkerVerdict(origin, cookie, 'ev-p3-a');
  assert.ok(workerBody, '워커 판정이 캐시되지 않음');
  assert.ok(workerBody.verdict.includes('SSRF'));
  assert.ok(!workerBody.verdict.includes('`'), '코드 펜스가 정제되지 않음');

  // 두 번째 계약 조회부터 LLM 산출물이 대체된다
  const contract = await fetch(`${origin}/api/v1/detections/ev-p3-a`, {
    headers: authHeaders(cookie),
  });
  assert.equal(contract.status, 200);
  const body = (await contract.json()) as {
    xai: { llm_verdict: string };
    labeling: { verdict: string };
  };
  assert.equal(body.xai.llm_verdict, workerBody.verdict);
  assert.equal(body.labeling.verdict, workerBody.verdict);

  const diag = workerDiagnostics();
  assert.ok(diag.requestsSucceeded >= 1);
  assert.ok(fake.requests >= 1);
});

test('[P3] LLM 판정 워커 — 실패 수렴·서킷 브레이커', async (t) => {
  resetVerdictWorkerForTests();
  useTempDataDir();
  // 포트 9(discard) — 연결 거부로 즉시 실패하는 루프백 엔드포인트
  const prevEndpoint = process.env.LLM_VERDICT_ENDPOINT;
  process.env.LLM_VERDICT_ENDPOINT = 'http://127.0.0.1:9/v1/chat/completions';
  process.env.LLM_VERDICT_WORKER_ENABLED = 'true';
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(async () => {
    await close();
    if (prevEndpoint === undefined) delete process.env.LLM_VERDICT_ENDPOINT;
    else process.env.LLM_VERDICT_ENDPOINT = prevEndpoint;
    resetVerdictWorkerForTests();
  });

  const cookie = await signInDev(origin, 'admin@acme.local');
  await seedEvent(origin, cookie, makeEventPayload('ev-p3-b'));

  // 엔드포인트가 죽어도 응답은 항상 200 + 휴리스틱(침묵 실패 금지의 서버 측 대응)
  for (let i = 0; i < 4; i += 1) {
    const resp = await fetch(`${origin}/api/v1/detections/ev-p3-b/verdict`, {
      headers: authHeaders(cookie),
    });
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as { source: string };
    assert.equal(body.source, 'heuristic');
    await sleep(150);
  }
  await sleep(500);
  const diag = workerDiagnostics();
  assert.equal(diag.requestsSucceeded, 0);
  assert.ok(diag.requestsAttempted >= 1, '시도 카운터가 동작하지 않음');
  // 연속 실패 후 서킷 오픈을 대기(최대 3초)
  let diag2 = workerDiagnostics();
  for (let i = 0; i < 15 && !diag2.breakerOpen; i += 1) {
    await sleep(200);
    diag2 = workerDiagnostics();
  }
  assert.ok(diag2.breakerOpen, '서킷 브레이커가 열리지 않음');
  // 서킷 오픈 후 요청은 네트워크를 타지 않는다
  const before = diag2.requestsAttempted;
  const resp = await fetch(`${origin}/api/v1/detections/ev-p3-b/verdict`, {
    headers: authHeaders(cookie),
  });
  assert.equal(resp.status, 200);
  await sleep(400);
  const after = workerDiagnostics();
  assert.equal(after.requestsAttempted, before, '서킷 오픈 후에도 네트워크 시도함');
});

test('[P3] LLM 판정 워커 — 쿼터 비활성/스위치 off면 시도 0회', async (t) => {
  resetVerdictWorkerForTests();
  useTempDataDir();
  const fake = await startFakeLlm('ok');
  const prevEndpoint = process.env.LLM_VERDICT_ENDPOINT;
  process.env.LLM_VERDICT_ENDPOINT = `${fake.origin}/v1/chat/completions`;
  process.env.LLM_VERDICT_WORKER_ENABLED = 'true';
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(async () => {
    await close();
    await fake.close();
    if (prevEndpoint === undefined) delete process.env.LLM_VERDICT_ENDPOINT;
    else process.env.LLM_VERDICT_ENDPOINT = prevEndpoint;
    resetVerdictWorkerForTests();
  });

  const cookie = await signInDev(origin, 'admin@acme.local');
  await seedEvent(origin, cookie, makeEventPayload('ev-p3-c'));

  // (1) 테넌트 LLM 비활성(F09 쿼터) → 워커 스킵
  setLlmConfig('acme', { enabled: false });
  let resp = await fetch(`${origin}/api/v1/detections/ev-p3-c/verdict`, {
    headers: authHeaders(cookie),
  });
  assert.equal(resp.status, 200);
  assert.equal(((await resp.json()) as { source: string }).source, 'heuristic');
  await sleep(400);
  assert.equal(workerDiagnostics().requestsAttempted, 0, '쿼터 비활성인데 네트워크 시도함');

  // (2) 워커 스위치 off → 시도 0회
  setLlmConfig('acme', { enabled: true });
  process.env.LLM_VERDICT_WORKER_ENABLED = 'false';
  resetVerdictWorkerForTests();
  resp = await fetch(`${origin}/api/v1/detections/ev-p3-c/verdict`, {
    headers: authHeaders(cookie),
  });
  assert.equal(resp.status, 200);
  assert.equal(((await resp.json()) as { source: string }).source, 'heuristic');
  await sleep(400);
  assert.equal(workerDiagnostics().requestsAttempted, 0, '스위치 off인데 네트워크 시도함');
  process.env.LLM_VERDICT_WORKER_ENABLED = 'true';
});