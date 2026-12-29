/**
 * [Phase 2] Copilot LLM 대화형 회귀 테스트.
 *
 * 검증 항목:
 * 1. 인증 — 미인증 401.
 * 2. 정상 경로 — 루프백 가상 LLM이 제공 ID를 인용하면 200 + source='llm' + citations.
 * 3. 인용 가드 — 지어낸 ID 인용 / 인용 누락 시 503 COPILOT_LLM_UNAVAILABLE(폴백 신호).
 * 4. 실패 수렴 — LLM 500 → 503(500 아님). 비루프백 엔드포인트는 호출 자체를 거부.
 * 5. 입력 검증 — 빈 질문/과대 근거 배열 400, 서비스 단위 스키마 검증.
 * 6. 클라이언트 라이브러리 — buildCopilotLlmContext(활성 필터·정렬·캡)·
 *    askCopilotRemote(성공/503/네트워크 오류/형식 불일치 → 폴백 null).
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
  extractCitations,
  isLoopbackLlmEndpoint,
  resetCopilotLlmForTests,
  validateCopilotAskBody,
  type CopilotEvidenceItem,
} from '../server/services/copilotLlm.ts';
import {
  askCopilotRemote,
  buildCopilotLlmContext,
} from '../src/lib/copilot.ts';
import type { EnrichedSecurityEvent } from '../src/types/security.ts';
import type { OrgRiskScoreResult } from '../src/lib/riskScore.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

delete process.env.GEMINI_API_KEY;

const VALID_TIMESTAMP = new Date().toISOString();

function makeEvidenceItem(overrides: Partial<CopilotEvidenceItem> = {}): CopilotEvidenceItem {
  return {
    id: 'evt-1',
    attackId: 'T1190',
    attackType: 'SQL Injection',
    srcIp: '203.0.113.9',
    dstAssetName: '주문 API 게이트웨이',
    riskScore: 42.5,
    timestamp: VALID_TIMESTAMP,
    ...overrides,
  };
}

function makeAskBody(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    question: '가장 위험한 이벤트는 무엇인가?',
    context: {
      org: { score: 72, level: 'WARNING', eventCount: 3, topAttackType: 'SQL Injection' },
      totalActive: 1,
      evidence: [makeEvidenceItem()],
    },
    ...overrides,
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

type FakeMode = 'cited' | 'invented' | 'none' | 'fail';

interface FakeLlmServer {
  origin: string;
  requests: number;
  setMode: (mode: FakeMode) => void;
  close: () => Promise<void>;
}

async function startFakeLlm(): Promise<FakeLlmServer> {
  const state = { count: 0, mode: 'cited' as FakeMode };
  const contents: Record<Exclude<FakeMode, 'fail'>, string> = {
    cited: '근거 [evt-1] 이벤트의 위험도가 높습니다. 출처 IP 차단을 권장합니다.',
    invented: '근거 [evt-999] 이벤트가 가장 위험합니다.',
    none: '현재 위험도가 높습니다. 차단을 권장합니다.',
  };
  const server = createServer((req, res) => {
    state.count += 1;
    if (state.mode === 'fail') {
      res.statusCode = 500;
      res.end(JSON.stringify({ error: 'fake failure' }));
      return;
    }
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ choices: [{ message: { content: contents[state.mode] } }] }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('임시 포트 할당 실패');
  const { port } = address as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    get requests() {
      return state.count;
    },
    setMode: (mode: FakeMode) => {
      state.mode = mode;
    },
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

/** 앱 + 가상 LLM 기동 헬퍼 — 각 테스트가 env를 복원할 수 있게 이전 값을 돌려준다. */
async function setupEnv(
  t: { after: (fn: () => Promise<void>) => void },
  fake: FakeLlmServer
): Promise<string> {
  resetCopilotLlmForTests();
  useTempDataDir();
  const prevEndpoint = process.env.COPILOT_LLM_ENDPOINT;
  process.env.COPILOT_LLM_ENDPOINT = `${fake.origin}/v1/chat/completions`;
  process.env.COPILOT_LLM_MODEL = 'fake-copilot';
  delete process.env.COPILOT_LLM_DISABLE_THINKING;
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(async () => {
    await close();
    if (prevEndpoint === undefined) delete process.env.COPILOT_LLM_ENDPOINT;
    else process.env.COPILOT_LLM_ENDPOINT = prevEndpoint;
    resetCopilotLlmForTests();
  });
  return origin;
}

async function postAsk(
  origin: string,
  cookie: string | null,
  body: unknown
): Promise<Response> {
  return fetch(`${origin}/api/v1/copilot/ask`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(cookie !== null ? authHeaders(cookie) : {}),
    },
    body: JSON.stringify(body),
  });
}

test('[Phase 2] Copilot LLM — 미인증 401', async (t) => {
  const fake = await startFakeLlm();
  t.after(() => fake.close());
  const origin = await setupEnv(t, fake);
  const resp = await postAsk(origin, null, makeAskBody());
  assert.equal(resp.status, 401);
  assert.equal(fake.requests, 0, '미인증 요청은 LLM에 도달하면 안 된다');
});

test('[Phase 2] Copilot LLM — 유효 인용 시 200 source=llm', async (t) => {
  const fake = await startFakeLlm();
  t.after(() => fake.close());
  const origin = await setupEnv(t, fake);
  const cookie = await signInDev(origin, 'admin@acme.local');
  const resp = await postAsk(origin, cookie, makeAskBody());
  assert.equal(resp.status, 200);
  const body = (await resp.json()) as {
    source: string;
    answer: string;
    citations: string[];
    model: string;
  };
  assert.equal(body.source, 'llm');
  assert.deepEqual(body.citations, ['evt-1']);
  assert.ok(body.answer.includes('evt-1'));
  assert.equal(body.model, 'fake-copilot');
});

test('[Phase 2] Copilot LLM — 지어낸 ID 인용 시 503 폴백 신호', async (t) => {
  const fake = await startFakeLlm();
  t.after(() => fake.close());
  fake.setMode('invented');
  const origin = await setupEnv(t, fake);
  const cookie = await signInDev(origin, 'admin@acme.local');
  const resp = await postAsk(origin, cookie, makeAskBody());
  assert.equal(resp.status, 503);
  const body = (await resp.json()) as { code: string };
  assert.equal(body.code, 'COPILOT_LLM_UNAVAILABLE');
});

test('[Phase 2] Copilot LLM — 인용 누락 시 503 폴백 신호', async (t) => {
  const fake = await startFakeLlm();
  t.after(() => fake.close());
  fake.setMode('none');
  const origin = await setupEnv(t, fake);
  const cookie = await signInDev(origin, 'admin@acme.local');
  const resp = await postAsk(origin, cookie, makeAskBody());
  assert.equal(resp.status, 503);
});

test('[Phase 2] Copilot LLM — LLM 500이면 503으로 수렴(500 아님)', async (t) => {
  const fake = await startFakeLlm();
  t.after(() => fake.close());
  fake.setMode('fail');
  const origin = await setupEnv(t, fake);
  const cookie = await signInDev(origin, 'admin@acme.local');
  const resp = await postAsk(origin, cookie, makeAskBody());
  assert.equal(resp.status, 503);
  const body = (await resp.json()) as { code: string };
  assert.equal(body.code, 'COPILOT_LLM_UNAVAILABLE');
});

test('[Phase 2] Copilot LLM — 비루프백 엔드포인트는 호출하지 않는다', async (t) => {
  const fake = await startFakeLlm();
  t.after(() => fake.close());
  const origin = await setupEnv(t, fake);
  process.env.COPILOT_LLM_ENDPOINT = 'https://example.com/v1/chat/completions';
  const cookie = await signInDev(origin, 'admin@acme.local');
  const resp = await postAsk(origin, cookie, makeAskBody());
  assert.equal(resp.status, 503);
  assert.equal(fake.requests, 0);
  assert.equal(isLoopbackLlmEndpoint('http://127.0.0.1:1235/v1'), true);
  assert.equal(isLoopbackLlmEndpoint('http://localhost:8080/v1'), true);
  assert.equal(isLoopbackLlmEndpoint('https://example.com/v1'), false);
  assert.equal(isLoopbackLlmEndpoint('not-a-url'), false);
});

test('[Phase 2] Copilot LLM — 입력 검증 400', async (t) => {
  const fake = await startFakeLlm();
  t.after(() => fake.close());
  const origin = await setupEnv(t, fake);
  const cookie = await signInDev(origin, 'admin@acme.local');

  const emptyQuestion = await postAsk(origin, cookie, makeAskBody({ question: '   ' }));
  assert.equal(emptyQuestion.status, 400);

  const tooManyEvidence = await postAsk(
    origin,
    cookie,
    makeAskBody({
      context: {
        org: { score: 1, level: 'LOW', eventCount: 0, topAttackType: null },
        totalActive: 21,
        evidence: Array.from({ length: 21 }, (_, i) => makeEvidenceItem({ id: `evt-${i}` })),
      },
    })
  );
  assert.equal(tooManyEvidence.status, 400);
  assert.equal(fake.requests, 0, '검증 실패 요청은 LLM에 도달하면 안 된다');
});

test('[Phase 2] validateCopilotAskBody — 스키마 경계', () => {
  const ok = validateCopilotAskBody(makeAskBody());
  assert.ok(!('error' in ok), `정상 본문이 거부됨: ${'error' in ok ? ok.error : ''}`);

  const longQuestion = validateCopilotAskBody(makeAskBody({ question: '가'.repeat(501) }));
  assert.ok('error' in longQuestion);

  const badId = validateCopilotAskBody({
    question: '질문',
    context: {
      org: { score: 1, level: 'LOW', eventCount: 0, topAttackType: null },
      totalActive: 1,
      evidence: [makeEvidenceItem({ id: 'evt 1' })],
    },
  });
  assert.ok('error' in badId);

  const badTimestamp = validateCopilotAskBody({
    question: '질문',
    context: {
      org: { score: 1, level: 'LOW', eventCount: 0, topAttackType: null },
      totalActive: 1,
      evidence: [makeEvidenceItem({ timestamp: 'not-a-date' })],
    },
  });
  assert.ok('error' in badTimestamp);

  const badScore = validateCopilotAskBody({
    question: '질문',
    context: {
      org: { score: 'high', level: 'LOW', eventCount: 0, topAttackType: null },
      totalActive: 0,
      evidence: [],
    },
  });
  assert.ok('error' in badScore);
});

test('[Phase 2] extractCitations — 인용 판정 규칙', () => {
  const evidence = [makeEvidenceItem({ id: 'evt-1' }), makeEvidenceItem({ id: 'evt-2' })];

  const both = extractCitations('근거 [evt-2]와 evt-1 이벤트입니다.', evidence);
  assert.deepEqual(both.citations, ['evt-1', 'evt-2'], '근거 순서 유지');
  assert.equal(both.invalidCount, 0);

  const invented = extractCitations('근거 [evt-999] 이벤트입니다.', evidence);
  assert.deepEqual(invented.citations, []);
  assert.equal(invented.invalidCount, 1);

  const none = extractCitations('인용이 없는 답변입니다.', evidence);
  assert.deepEqual(none.citations, []);
  assert.equal(none.invalidCount, 0);
});

// ---------------------------------------------------------------------------
// 클라이언트 라이브러리 단위 검증
// ---------------------------------------------------------------------------

function makeEvent(
  overrides: Partial<EnrichedSecurityEvent> & { id: string }
): EnrichedSecurityEvent {
  return {
    timestamp: VALID_TIMESTAMP,
    sourceType: 'WAF',
    srcIp: '203.0.113.10',
    dstAsset: {
      assetId: 'asset-web-01',
      name: '주문 API 게이트웨이',
      tier: 'Internal Service',
      criticalityWeight: 1,
      ports: [443],
      techStack: [],
      ownerTeam: '테스트',
    },
    dstPort: 443,
    attackType: 'SQL Injection',
    attackId: 'T1190',
    tacticId: 'TA0001',
    capecId: 'CAPEC-66',
    cweId: 'CWE-89',
    labelStatus: 'GOLD',
    confidence: 90,
    baseSeverity: 8,
    assetWeight: 1,
    riskScore: 40,
    rawLogMasked: 'masked log line',
    reasoningKo: '테스트 근거',
    ...overrides,
  };
}

function makeOrg(overrides: Partial<OrgRiskScoreResult> = {}): OrgRiskScoreResult {
  return {
    score: 70,
    level: 'WARNING',
    rawScore: 100,
    adjustedRawScore: 120,
    eventCount: 4,
    totalEventCount: 4,
    windowHours: null,
    topAttackType: 'SQL Injection',
    topAttackScore: 75,
    burstMultiplier: 1,
    burstReasons: [],
    saturationK: 1,
    oldestEventHours: 1,
    calculatedAt: VALID_TIMESTAMP,
    ...overrides,
  };
}

test('[Phase 2] buildCopilotLlmContext — 활성 필터·정렬·20건 캡', () => {
  const events: EnrichedSecurityEvent[] = [
    makeEvent({ id: 'evt-low', riskScore: 5 }),
    makeEvent({ id: 'evt-benign', labelStatus: 'BENIGN', riskScore: 999 }),
    makeEvent({ id: 'evt-high', riskScore: 90 }),
    ...Array.from({ length: 25 }, (_, i) =>
      makeEvent({ id: `evt-fill-${i}`, riskScore: 10 + i })
    ),
  ];
  const context = buildCopilotLlmContext({
    events,
    org: makeOrg(),
    recentExecutions: [],
  });
  assert.equal(context.totalActive, 27, 'BENIGN 이벤트 제외');
  assert.equal(context.evidence.length, 20, '최대 20건 캡');
  assert.equal(context.evidence[0]?.id, 'evt-high', '위험도 내림차순');
  assert.ok(context.evidence.every((item) => item.id !== 'evt-benign'));
  assert.equal(context.org.score, 70);
  assert.equal(context.org.topAttackType, 'SQL Injection');
});

test('[Phase 2] askCopilotRemote — 성공/폴백 분기', async () => {
  const input = { events: [makeEvent({ id: 'evt-1' })], org: makeOrg(), recentExecutions: [] };

  const okFetch = (async () =>
    new Response(
      JSON.stringify({ source: 'llm', answer: '답변 [evt-1]', citations: ['evt-1'] }),
      { status: 200, headers: { 'content-type': 'application/json' } }
    )) as unknown as typeof fetch;
  const ok = await askCopilotRemote('질문', input, okFetch);
  assert.deepEqual(ok, { answer: '답변 [evt-1]', source: 'llm', citations: ['evt-1'] });

  const unavailableFetch = (async () => new Response('err', { status: 503 })) as unknown as typeof fetch;
  assert.equal(await askCopilotRemote('질문', input, unavailableFetch), null);

  const badShapeFetch = (async () =>
    new Response(JSON.stringify({ source: 'deterministic', answer: 'x' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    })) as unknown as typeof fetch;
  assert.equal(await askCopilotRemote('질문', input, badShapeFetch), null);

  const throwingFetch = (async () => {
    throw new Error('network down');
  }) as unknown as typeof fetch;
  assert.equal(await askCopilotRemote('질문', input, throwingFetch), null);

  assert.equal(await askCopilotRemote('   ', input, okFetch), null);
});
