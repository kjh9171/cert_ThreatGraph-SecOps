/**
 * P3(F07~F09) 인증/RBAC/테넌트 격리/지속성 회귀 테스트.
 *
 * 실행: `npm test` (node --import tsx --test tests/*.test.ts)
 *
 * 원칙:
 * - 모든 요청은 로컬 임시 포트(127.0.0.1)의 프로세스 내 Express 앱으로만 보낸다.
 * - DATABASE_URL을 제거하여 local-dev 모드(HMAC 세션 쿠키)로 검증한다.
 *   (better-auth 모드는 Neon 운영 DB가 필요하므로 여기서는 검증하지 않는다.)
 * - 파일 지속성 스토어는 테스트마다 격리된 임시 디렉토리를 사용한다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import { resetPersistStore } from '../server/db/persistStore.ts';
import {
  signInDev,
  authHeaders,
  useTempDataDir,
  TEST_DEV_PASSWORD,
  SESSION_COOKIE_NAME,
} from './testAuth.ts';

// LLM 비활성 보장 + local-dev 모드 강제(DATABASE_URL이 있으면 better-auth 모드로 전환됨).
delete process.env.GEMINI_API_KEY;
delete process.env.DATABASE_URL;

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

// ---------------------------------------------------------------------------
// F07 — 인증 게이트(401) 및 공개 경로
// ---------------------------------------------------------------------------

test('F07: 미인증 요청은 보호된 API에서 401을 반환한다', async () => {
  const { origin, close } = await startApp(createApiApp());
  try {
    const targets: Array<{ method: string; path: string }> = [
      { method: 'POST', path: '/api/analyze-logs' },
      { method: 'GET', path: '/api/persist/events' },
      { method: 'GET', path: '/api/persist/labels' },
      { method: 'GET', path: '/api/admin/llm-config' },
      { method: 'GET', path: '/api/admin/retention' },
      { method: 'POST', path: '/api/notify/telegram' },
    ];
    for (const target of targets) {
      const resp = await fetch(`${origin}${target.path}`, {
        method: target.method,
        headers: { 'content-type': 'application/json' },
        body: target.method === 'POST' ? '{}' : undefined,
      });
      assert.equal(resp.status, 401, `${target.method} ${target.path}는 401이어야 하나 실제: ${resp.status}`);
    }
  } finally {
    await close();
  }
});

test('F07: 공개 경로(/api/health, /api/auth/get-session)는 미인증에서도 동작한다', async () => {
  const { origin, close } = await startApp(createApiApp());
  try {
    const health = await fetch(`${origin}/api/health`);
    assert.equal(health.status, 200);

    const session = await fetch(`${origin}/api/auth/get-session`);
    assert.equal(session.status, 200);
    const body = (await session.json()) as unknown;
    assert.equal(body, null, '미로그인 세션 조회는 null이어야 한다');
  } finally {
    await close();
  }
});

test('F07: local-dev 로그인 — 잘못된 비밀번호/이메일 형식은 401, 유효 계정은 세션 쿠키 발급', async () => {
  const { origin, close } = await startApp(createApiApp());
  try {
    // 잘못된 비밀번호
    const wrongPw = await fetch(`${origin}/api/auth/sign-in/email`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'admin@acme.local', password: 'WrongPassword!1' }),
    });
    assert.equal(wrongPw.status, 401);

    // 데모 계정 규약 위반 이메일(.local 도메인 아님)
    const badEmail = await fetch(`${origin}/api/auth/sign-in/email`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'admin@evil.example.com', password: TEST_DEV_PASSWORD }),
    });
    assert.equal(badEmail.status, 401);

    // 역할 오타(admin이 아닌 알 수 없는 역할)
    const badRole = await fetch(`${origin}/api/auth/sign-in/email`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'superuser@acme.local', password: TEST_DEV_PASSWORD }),
    });
    assert.equal(badRole.status, 401);

    // 유효 계정 → 세션 쿠키 + 사용자 정보
    const ok = await fetch(`${origin}/api/auth/sign-in/email`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'admin@acme.local', password: TEST_DEV_PASSWORD }),
    });
    assert.equal(ok.status, 200);
    const setCookies =
      typeof ok.headers.getSetCookie === 'function' ? ok.headers.getSetCookie() : [];
    assert.ok(
      setCookies.some((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`)),
      '세션 쿠키가 발급되어야 한다'
    );
    const data = (await ok.json()) as { user?: { email?: string; role?: string; tenantId?: string } };
    assert.equal(data.user?.email, 'admin@acme.local');
    assert.equal(data.user?.role, 'admin');
    assert.equal(data.user?.tenantId, 'acme');
  } finally {
    await close();
  }
});

// ---------------------------------------------------------------------------
// F07 — RBAC(역할 기반 인가)
// ---------------------------------------------------------------------------

test('F07: 관리자 API는 viewer/analyst에게 403, admin에게만 허용된다', async () => {
  const { origin, close } = await startApp(createApiApp());
  try {
    const viewer = await signInDev(origin, 'viewer@acme.local');
    const analyst = await signInDev(origin, 'analyst@acme.local');
    const admin = await signInDev(origin, 'admin@acme.local');

    const viewerResp = await fetch(`${origin}/api/admin/llm-config`, {
      headers: authHeaders(viewer),
    });
    assert.equal(viewerResp.status, 403, 'viewer는 LLM 설정 조회 불가');

    const analystResp = await fetch(`${origin}/api/admin/retention`, {
      method: 'PUT',
      headers: authHeaders(analyst, { 'content-type': 'application/json' }),
      body: JSON.stringify({ rawLogRetentionDays: 30 }),
    });
    assert.equal(analystResp.status, 403, 'analyst는 보존 정책 수정 불가');

    const adminResp = await fetch(`${origin}/api/admin/llm-config`, {
      headers: authHeaders(admin),
    });
    assert.equal(adminResp.status, 200, 'admin은 LLM 설정 조회 가능');
  } finally {
    await close();
  }
});

// ---------------------------------------------------------------------------
// F08 — 테넌트 격리 + 지속성(새로고침/재시작 후 유지)
// ---------------------------------------------------------------------------

test('F08: 이벤트는 세션 테넌트에만 저장되고 교차 테넌트 조회는 빈 결과다', async () => {
  useTempDataDir();
  const { origin, close } = await startApp(createApiApp());
  try {
    const acme = await signInDev(origin, 'admin@acme.local');
    const globex = await signInDev(origin, 'admin@globex.local');

    const saveResp = await fetch(`${origin}/api/persist/events`, {
      method: 'POST',
      headers: authHeaders(acme, { 'content-type': 'application/json' }),
      body: JSON.stringify({ events: [{ id: 'evt-acme-1', payload: { note: 'acme 이벤트' } }] }),
    });
    assert.equal(saveResp.status, 200);

    const globexResp = await fetch(`${origin}/api/persist/events`, {
      headers: authHeaders(globex),
    });
    assert.equal(globexResp.status, 200);
    const globexData = (await globexResp.json()) as { events: unknown[] };
    assert.deepEqual(globexData.events, [], 'globex는 acme의 이벤트를 보면 안 된다');

    const acmeResp = await fetch(`${origin}/api/persist/events`, {
      headers: authHeaders(acme),
    });
    const acmeData = (await acmeResp.json()) as { events: Array<{ id: string }> };
    assert.equal(acmeData.events.length, 1);
    assert.equal(acmeData.events[0].id, 'evt-acme-1');
  } finally {
    await close();
  }
});

test('F08: 테넌트 ID는 세션에서만 도출된다 — x-tenant-id 헤더 스푸핑 무효', async () => {
  useTempDataDir();
  const { origin, close } = await startApp(createApiApp());
  try {
    const acme = await signInDev(origin, 'admin@acme.local');
    const globex = await signInDev(origin, 'admin@globex.local');

    // acme 세션으로 저장하더라도 헤더로 globex를 선언해도 저장 위치는 acme여야 한다.
    const saveResp = await fetch(`${origin}/api/persist/events`, {
      method: 'POST',
      headers: authHeaders(acme, {
        'content-type': 'application/json',
        'x-tenant-id': 'globex',
      }),
      body: JSON.stringify({ events: [{ id: 'evt-spoof-1', payload: { note: '스푸핑 시도' } }] }),
    });
    assert.equal(saveResp.status, 200);

    const globexResp = await fetch(`${origin}/api/persist/events`, {
      headers: authHeaders(globex),
    });
    const globexData = (await globexResp.json()) as { events: unknown[] };
    assert.deepEqual(globexData.events, [], '헤더 스푸핑으로 타 테넌트에 쓸 수 없어야 한다');

    const acmeResp = await fetch(`${origin}/api/persist/events`, {
      headers: authHeaders(acme),
    });
    const acmeData = (await acmeResp.json()) as { events: Array<{ id: string }> };
    assert.equal(acmeData.events.length, 1, '저장은 항상 세션 테넌트(acme)에 일어나야 한다');
  } finally {
    await close();
  }
});

test('F08: 라벨은 허용된 LabelStatus만 저장되고 교차 테넌트 유출이 없어야 한다', async () => {
  useTempDataDir();
  const { origin, close } = await startApp(createApiApp());
  try {
    const acme = await signInDev(origin, 'admin@acme.local');
    const globex = await signInDev(origin, 'admin@globex.local');

    // 잘못된 상태 값 → 400
    const badResp = await fetch(`${origin}/api/persist/labels`, {
      method: 'POST',
      headers: authHeaders(acme, { 'content-type': 'application/json' }),
      body: JSON.stringify({ labels: { 'evt-1': 'HACKED_STATUS' } }),
    });
    assert.equal(badResp.status, 400, '허용되지 않는 라벨 상태는 400이어야 한다');

    // 유효한 상태 저장
    const okResp = await fetch(`${origin}/api/persist/labels`, {
      method: 'POST',
      headers: authHeaders(acme, { 'content-type': 'application/json' }),
      body: JSON.stringify({ labels: { 'evt-1': 'GOLD' } }),
    });
    assert.equal(okResp.status, 200);

    // globex 격리 확인
    const globexResp = await fetch(`${origin}/api/persist/labels`, {
      headers: authHeaders(globex),
    });
    const globexData = (await globexResp.json()) as { labels: Record<string, string> };
    assert.deepEqual(globexData.labels, {}, 'globex는 acme의 라벨을 보면 안 된다');

    // acme 본인 확인
    const acmeResp = await fetch(`${origin}/api/persist/labels`, {
      headers: authHeaders(acme),
    });
    const acmeData = (await acmeResp.json()) as { labels: Record<string, string> };
    assert.equal(acmeData.labels['evt-1'], 'GOLD');
  } finally {
    await close();
  }
});

test('F08: 이벤트/라벨은 서버 재시작(스토어 재생성) 후에도 유지된다', async () => {
  const dataDir = useTempDataDir();
  const { origin, close } = await startApp(createApiApp());
  try {
    const acme = await signInDev(origin, 'admin@acme.local');
    await fetch(`${origin}/api/persist/events`, {
      method: 'POST',
      headers: authHeaders(acme, { 'content-type': 'application/json' }),
      body: JSON.stringify({ events: [{ id: 'evt-restart-1', payload: { note: '재시작 내성' } }] }),
    });
    await fetch(`${origin}/api/persist/labels`, {
      method: 'POST',
      headers: authHeaders(acme, { 'content-type': 'application/json' }),
      body: JSON.stringify({ labels: { 'evt-restart-1': 'AI_PRELABELED' } }),
    });

    // 서버 재시작 시뮬레이션: 스토어 싱글톤을 폐기하고 파일에서 다시 로드하게 한다.
    resetPersistStore();
    assert.ok(dataDir.length > 0);

    const eventsResp = await fetch(`${origin}/api/persist/events`, {
      headers: authHeaders(acme),
    });
    const eventsData = (await eventsResp.json()) as { events: Array<{ id: string }> };
    assert.equal(eventsData.events.length, 1, '재시작 후에도 이벤트가 유지되어야 한다');

    const labelsResp = await fetch(`${origin}/api/persist/labels`, {
      headers: authHeaders(acme),
    });
    const labelsData = (await labelsResp.json()) as { labels: Record<string, string> };
    assert.equal(labelsData.labels['evt-restart-1'], 'AI_PRELABELED', '재시작 후에도 라벨이 유지되어야 한다');
  } finally {
    await close();
  }
});

test('F08: 이벤트 입력 스키마 검증 — 빈 배열/긴 ID/비객체 payload는 400', async () => {
  useTempDataDir();
  const { origin, close } = await startApp(createApiApp());
  try {
    const acme = await signInDev(origin, 'admin@acme.local');
    const post = (body: unknown) =>
      fetch(`${origin}/api/persist/events`, {
        method: 'POST',
        headers: authHeaders(acme, { 'content-type': 'application/json' }),
        body: JSON.stringify(body),
      });

    assert.equal((await post({ events: [] })).status, 400, '빈 배열 거부');
    assert.equal(
      (await post({ events: [{ id: 'x'.repeat(200), payload: {} }] })).status,
      400,
      '128자 초과 ID 거부'
    );
    assert.equal(
      (await post({ events: [{ id: 'ok-1', payload: 'not-an-object' }] })).status,
      400,
      '비객체 payload 거부'
    );
    assert.equal((await post({ events: 'not-array' })).status, 400, '비배열 거부');
  } finally {
    await close();
  }
});

// ---------------------------------------------------------------------------
// F09 — 관리자 LLM 설정 API 검증
// ---------------------------------------------------------------------------

test('F09: LLM 설정 PUT은 입력 검증을 통과한 경우에만 적용된다', async () => {
  const { origin, close } = await startApp(createApiApp());
  try {
    const admin = await signInDev(origin, 'admin@acme.local');
    const put = (body: unknown) =>
      fetch(`${origin}/api/admin/llm-config`, {
        method: 'PUT',
        headers: authHeaders(admin, { 'content-type': 'application/json' }),
        body: JSON.stringify(body),
      });

    assert.equal((await put({ enabled: 'yes' })).status, 400, 'boolean 아닌 enabled 거부');
    assert.equal((await put({ dailyLimit: -1 })).status, 400, '음수 한도 거부');
    assert.equal((await put({ dailyLimit: 1.5 })).status, 400, '비정수 한도 거부');

    const okResp = await put({ enabled: false, dailyLimit: 50 });
    assert.equal(okResp.status, 200);

    const getResp = await fetch(`${origin}/api/admin/llm-config`, {
      headers: authHeaders(admin),
    });
    const data = (await getResp.json()) as { config: { enabled: boolean; dailyLimit: number } };
    assert.equal(data.config.enabled, false);
    assert.equal(data.config.dailyLimit, 50);
  } finally {
    await close();
  }
});

test('F08: 보존 정책은 admin만 수정 가능하고 감사로그 연한은 1/2년만 허용', async () => {
  useTempDataDir();
  const { origin, close } = await startApp(createApiApp());
  try {
    const admin = await signInDev(origin, 'admin@acme.local');
    const put = (body: unknown) =>
      fetch(`${origin}/api/admin/retention`, {
        method: 'PUT',
        headers: authHeaders(admin, { 'content-type': 'application/json' }),
        body: JSON.stringify(body),
      });

    assert.equal((await put({ auditRetentionYears: 3 })).status, 400, '3년 옵션 거부(1/2년만 허용)');
    assert.equal((await put({ rawLogRetentionDays: -5 })).status, 400, '음수 보존일 거부');

    const okResp = await put({ rawLogRetentionDays: 30, auditRetentionYears: 2 });
    assert.equal(okResp.status, 200);
    const data = (await okResp.json()) as {
      retention: { rawLogRetentionDays: number; auditRetentionYears: number };
    };
    assert.equal(data.retention.rawLogRetentionDays, 30);
    assert.equal(data.retention.auditRetentionYears, 2);

    const purgeResp = await fetch(`${origin}/api/admin/retention/purge`, {
      method: 'POST',
      headers: authHeaders(admin),
    });
    assert.equal(purgeResp.status, 200);
    const purgeData = (await purgeResp.json()) as { purgedEvents: number; purgedAudit: number };
    assert.equal(typeof purgeData.purgedEvents, 'number');
    assert.equal(typeof purgeData.purgedAudit, 'number');
  } finally {
    await close();
  }
});