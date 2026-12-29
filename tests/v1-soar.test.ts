/**
 * [Phase 1] SOAR 승인 실행 + 6단계 파이프라인 상태 API 회귀 테스트.
 *
 * 검증 항목:
 * 1. 인가 — 미인증 401 / non-admin 403 / approved 게이트(approved !== true) 400.
 * 2. 입력 검증 — action 허용목록, block_ip IP/CIDR, isolate_subnet CIDR 전용.
 * 3. 실행 기록 — audit_logs 재사용(action='soar_executed'), 이력 조회, 테넌트 격리(IDOR).
 * 4. notify_telegram — env 미설정 503 + 기록 미남김(시도 자체가 일어나지 않음).
 * 5. GET /api/v1/pipeline/status — 6스테이지 shape + 24h 집계.
 *
 * 모든 요청은 로컬 임시 포트(127.0.0.1)의 프로세스 내 Express 앱으로만
 * 전송된다. 절대 운영 서버에 대한 테스트가 아니다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

// LLM/Telegram 비활성 보장: 호스트 셸/CI에 키가 있더라도 이 테스트는 로컬 전용이다.
delete process.env.GEMINI_API_KEY;
delete process.env.TELEGRAM_BOT_TOKEN;
delete process.env.TELEGRAM_CHAT_ID;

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

interface ExecutionBody {
  ok?: boolean;
  error?: string;
  execution?: {
    executionId?: string;
    action?: string;
    target?: string;
    detectionId?: string;
    note?: string;
    status?: string;
    connectorStatus?: string;
    approvedBy?: string;
    executedAt?: string;
  };
}

async function postExecute(
  origin: string,
  cookie: string,
  body: Record<string, unknown>
): Promise<{ status: number; data: ExecutionBody }> {
  const resp = await fetch(`${origin}/api/v1/soar/execute`, {
    method: 'POST',
    headers: authHeaders(cookie, { 'content-type': 'application/json' }),
    body: JSON.stringify(body),
  });
  const data = (await resp.json()) as ExecutionBody;
  return { status: resp.status, data };
}

/** GET /api/v1/soar/executions 의 레코드 — SoarExecutionRecord의 최상위 필드. */
interface SoarRecord {
  executionId?: string;
  action?: string;
  target?: string;
  detectionId?: string;
  note?: string;
  status?: string;
  connectorStatus?: string;
  approvedBy?: string;
  executedAt?: string;
}

async function getExecutions(origin: string, cookie: string, query = ''): Promise<SoarRecord[]> {
  const resp = await fetch(`${origin}/api/v1/soar/executions${query}`, {
    headers: authHeaders(cookie),
  });
  assert.equal(resp.status, 200);
  const body = (await resp.json()) as { executions?: SoarRecord[] };
  return body.executions ?? [];
}

/** 파이프라인 상태 집계 테스트용 AnalyzedEvent payload(최소 계약 필드). */
function makePayload(id: string, minutesAgo: number, attackId: string) {
  const timestamp = new Date(Date.now() - minutesAgo * 60_000).toISOString();
  return {
    id,
    timestamp,
    sourceIp: '203.0.113.10',
    rawLog: `test log line for ${id}`,
    attackId,
  };
}

async function seedEvents(origin: string, cookie: string, payloads: unknown[]): Promise<void> {
  const resp = await fetch(`${origin}/api/persist/events`, {
    method: 'POST',
    headers: authHeaders(cookie, { 'content-type': 'application/json' }),
    body: JSON.stringify({ events: payloads.map((payload) => ({ id: (payload as { id: string }).id, payload })) }),
  });
  assert.equal(resp.status, 200, `이벤트 시드 실패: HTTP ${resp.status}`);
}

test('POST /api/v1/soar/execute — 인가 게이트(401/403/approved 400)', async (t) => {
  useTempDataDir();
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(async () => {
    await close();
  });

  // 1) 미인증 → 401 (requireAuth 게이트가 /api/v1을 커버)
  {
    const resp = await fetch(`${origin}/api/v1/soar/execute`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'block_ip', target: '203.0.113.66', approved: true }),
    });
    assert.equal(resp.status, 401);
  }

  const adminCookie = await signInDev(origin, 'admin@acme.local');
  const analystCookie = await signInDev(origin, 'analyst@acme.local');

  // 2) non-admin → 403 (requireRole('admin'))
  {
    const { status } = await postExecute(origin, analystCookie, {
      action: 'block_ip',
      target: '203.0.113.66',
      approved: true,
    });
    assert.equal(status, 403);
  }

  // 3) approved 게이트 — 누락/false 모두 400
  {
    const missing = await postExecute(origin, adminCookie, { action: 'block_ip', target: '203.0.113.66' });
    assert.equal(missing.status, 400);
    const falsy = await postExecute(origin, adminCookie, {
      action: 'block_ip',
      target: '203.0.113.66',
      approved: false,
    });
    assert.equal(falsy.status, 400);
    const stringApproved = await postExecute(origin, adminCookie, {
      action: 'block_ip',
      target: '203.0.113.66',
      approved: 'true',
    });
    assert.equal(stringApproved.status, 400, 'approved는 boolean true만 수용(문자열 "true" 거부)');
  }
});

test('POST /api/v1/soar/execute — action 허용목록 + 타깃 검증', async (t) => {
  useTempDataDir();
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(async () => {
    await close();
  });
  const cookie = await signInDev(origin, 'admin@acme.local');

  // 1) 허용목록 외 action → 400
  {
    const { status, data } = await postExecute(origin, cookie, {
      action: 'drop_database',
      target: 'x',
      approved: true,
    });
    assert.equal(status, 400);
    assert.ok(data.error);
  }

  // 2) block_ip — 커맨드 인젝션 시도/잘못된 IP → 400
  {
    const injected = await postExecute(origin, cookie, {
      action: 'block_ip',
      target: '203.0.113.66; rm -rf /',
      approved: true,
    });
    assert.equal(injected.status, 400);
    const badIp = await postExecute(origin, cookie, {
      action: 'block_ip',
      target: 'not-an-ip',
      approved: true,
    });
    assert.equal(badIp.status, 400);
    const badPrefix = await postExecute(origin, cookie, {
      action: 'block_ip',
      target: '203.0.113.0/999',
      approved: true,
    });
    assert.equal(badPrefix.status, 400);
  }

  // 3) isolate_subnet — CIDR 전용(일반 IP 거부)
  {
    const plainIp = await postExecute(origin, cookie, {
      action: 'isolate_subnet',
      target: '10.0.0.5',
      approved: true,
    });
    assert.equal(plainIp.status, 400);
  }

  // 4) 유효 요청 — block_ip(IP) 성공 + 정직 기록(executed/pending)
  {
    const { status, data } = await postExecute(origin, cookie, {
      action: 'block_ip',
      target: '203.0.113.66',
      detectionId: 'EVT-1',
      note: '테스트 실행',
      approved: true,
    });
    assert.equal(status, 200);
    assert.equal(data.ok, true);
    const record = data.execution;
    assert.ok(record);
    assert.ok(record?.executionId?.startsWith('soar-'));
    assert.equal(record?.action, 'block_ip');
    assert.equal(record?.target, '203.0.113.66');
    assert.equal(record?.detectionId, 'EVT-1');
    assert.equal(record?.note, '테스트 실행');
    assert.equal(record?.status, 'executed');
    assert.equal(record?.connectorStatus, 'pending', '커넥터 미배선 액션은 pending 정직 표기');
    assert.equal(record?.approvedBy, 'admin@acme.local');
    assert.ok(Number.isFinite(Date.parse(record?.executedAt ?? '')));
  }

  // 5) 유효 요청 — isolate_subnet(CIDR) 성공
  {
    const { status, data } = await postExecute(origin, cookie, {
      action: 'isolate_subnet',
      target: '10.0.0.0/24',
      approved: true,
    });
    assert.equal(status, 200);
    assert.equal(data.execution?.action, 'isolate_subnet');
  }
});
test('POST /api/v1/soar/execute — 감사 로그 재사용(쓰기→읽기 검증) + 테넌트 격리(IDOR)', async (t) => {
  useTempDataDir();
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(async () => {
    await close();
  });
  const adminCookie = await signInDev(origin, 'admin@acme.local');

  // 실행 — block_ip 성공. 실행 기록은 audit_logs에 쓰인다(action='soar_executed').
  const executed = await postExecute(origin, adminCookie, {
    action: 'block_ip',
    target: '198.51.100.77',
    detectionId: 'EVT-AUDIT-1',
    note: '감사 기록 검증',
    approved: true,
  });
  assert.equal(executed.status, 200);

  // 감사 로그 재사용 검증 — 이력 조회 엔드포인트가 audit_logs를 읽으므로,
  // 실행 직후 조회에 레코드가 나타나면 writeAudit이 성공한 것이다(성공 응답 전 쓰기 보장).
  {
    const records = await getExecutions(origin, adminCookie);
    assert.equal(records.length, 1);
    const record = records[0];
    assert.ok(record?.executionId?.startsWith('soar-'));
    assert.equal(record?.action, 'block_ip');
    assert.equal(record?.target, '198.51.100.77');
    assert.equal(record?.detectionId, 'EVT-AUDIT-1');
    assert.equal(record?.note, '감사 기록 검증');
    assert.equal(record?.status, 'executed');
    assert.equal(record?.connectorStatus, 'pending');
    assert.equal(record?.approvedBy, 'admin@acme.local');
    assert.ok(Number.isFinite(Date.parse(record?.executedAt ?? '')));
  }

  // limit 경계 — 1~100 클램핑(0→1), 비숫자는 기본값(20) 폴백. 모두 200이지 400이 아니다.
  {
    const clamped = await getExecutions(origin, adminCookie, '?limit=0');
    assert.equal(clamped.length, 1, 'limit=0 → 1로 클램핑');
    const fallback = await getExecutions(origin, adminCookie, '?limit=abc');
    assert.equal(fallback.length, 1, 'limit=abc → 기본값 20(전체 1건)');
  }

  // 테넌트 격리 — 다른 테넌트 관리자는 acme의 실행 이력을 볼 수 없다(IDOR 방지).
  const otherAdminCookie = await signInDev(origin, 'admin@globex.local');
  const otherRecords = await getExecutions(origin, otherAdminCookie);
  assert.equal(otherRecords.length, 0);
});

test('POST /api/v1/soar/execute — notify_telegram: env 미설정 503 + 기록 미남김', async (t) => {
  useTempDataDir();
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(async () => {
    await close();
  });
  const cookie = await signInDev(origin, 'admin@acme.local');

  // TELEGRAM_BOT_TOKEN/TELEGRAM_CHAT_ID 미설정(파일 상단에서 삭제) → 503.
  const { status } = await postExecute(origin, cookie, {
    action: 'notify_telegram',
    target: 'alert',
    approved: true,
  });
  assert.equal(status, 503);

  // 503 = 발송 시도 자체가 일어나지 않음 → audit 기록도 남지 않아야 한다.
  const records = await getExecutions(origin, cookie);
  assert.equal(records.length, 0, 'telegram 발송 불가 시 기록 없음');
});

/** GET /api/v1/pipeline/status 응답 최소 계약(테스트 전용). */
interface PipelineStatusBody {
  generatedAt?: string;
  stages?: Array<{ id?: string; health?: string; detail?: string; metric?: number }>;
  events?: { total?: number; last24h?: number };
  soar?: { total?: number; last24h?: number };
  analysis?: {
    llmEnabled?: boolean;
    dailyLimit?: number;
    usedToday?: number;
    cacheSize?: number;
    inflight?: number;
    breakerOpen?: boolean;
    requestsAttempted?: number;
    requestsSucceeded?: number;
  };
  storageKind?: string;
}

test('GET /api/v1/pipeline/status — 6 스테이지 shape + 24h 집계', async (t) => {
  useTempDataDir();
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(async () => {
    await close();
  });
  const cookie = await signInDev(origin, 'admin@acme.local');

  // 이벤트 시드 — 24h 내 1건(T1078) + 24h 밖 1건(30일 전).
  await seedEvents(origin, cookie, [
    makePayload('EVT-PIPE-1', 30, 'T1078'),
    makePayload('EVT-PIPE-2', 30 * 24 * 60, 'T1110'),
  ]);

  const resp = await fetch(`${origin}/api/v1/pipeline/status`, {
    headers: authHeaders(cookie),
  });
  assert.equal(resp.status, 200);
  const body = (await resp.json()) as PipelineStatusBody;

  // 스테이지 계약 — 6개 ID, 순서, health 값역, 상세 문자열.
  assert.ok(Array.isArray(body.stages));
  assert.equal(body.stages.length, 6);
  assert.deepEqual(
    body.stages.map((stage) => stage.id),
    ['ingest', 'api', 'storage', 'visualize', 'insight', 'response']
  );
  for (const stage of body.stages) {
    assert.ok(['ok', 'idle', 'degraded'].includes(stage.health ?? ''), `health 값역 위반: ${stage.id}`);
    assert.ok(typeof stage.detail === 'string' && stage.detail.length > 0, `detail 누락: ${stage.id}`);
  }

  // 집계 계약 — 24h 내 이벤트 1건만 반영, SOAR 실행 0건.
  assert.equal(body.events?.total, 2);
  assert.equal(body.events?.last24h, 1);
  assert.equal(body.soar?.total, 0);
  assert.equal(body.soar?.last24h, 0);

  // ingest 스테이지 — 24h 내 이벤트 존재 → ok.
  const ingestStage = body.stages.find((stage) => stage.id === 'ingest');
  assert.equal(ingestStage?.health, 'ok');

  // 분석 진단 — LLM 설정/워커 진단 필드 shape.
  assert.equal(typeof body.analysis?.llmEnabled, 'boolean');
  assert.ok(Number.isFinite(body.analysis?.dailyLimit ?? NaN));
  assert.equal(typeof body.analysis?.breakerOpen, 'boolean');

  // 저장소 — 임시 디렉토리 파일 스토어.
  assert.equal(body.storageKind, 'file');
  assert.ok(body.generatedAt && Number.isFinite(Date.parse(body.generatedAt)));
});

