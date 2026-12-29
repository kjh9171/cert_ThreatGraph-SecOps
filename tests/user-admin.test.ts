/**
 * [사용자 관리] /api/v1/users 엔드포인트 게이트 테스트.
 *
 * 실행: `npm test` (node --import tsx --test tests/*.test.ts)
 *
 * 원칙:
 * - 모든 요청은 로컬 임시 포트(127.0.0.1)의 프로세스 내 Express 앱으로만 보낸다.
 *   절대 운영 서버에 대한 테스트가 아니다.
 * - DATABASE_URL을 제거하여 local-dev 모드(HMAC 세션 쿠키)로 검증한다.
 *   이 모드에서는 better-auth 관리자 API가 없으므로 사용자 관리 엔드포인트는
 *   503으로 응답해야 한다(DB가 있는 배포 모드에서만 동작).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import { signInDev, authHeaders } from './testAuth.ts';

// local-dev 모드 강제(DATABASE_URL이 있으면 better-auth 모드로 전환됨).
delete process.env.DATABASE_URL;

async function startApp(app: Express): Promise<{ origin: string; close: () => Promise<void> }> {
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') {
    throw new Error('임시 포트를 할당하지 못했습니다.');
  }
  const { port } = address as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

test('사용자 관리 API: 미인증 요청은 401', async (t) => {
  const { origin, close } = await startApp(createApiApp());
  t.after(close);
  const resp = await fetch(`${origin}/api/v1/users`);
  assert.equal(resp.status, 401);
});

test('사용자 관리 API: analyst는 403(RBAC)', async (t) => {
  const { origin, close } = await startApp(createApiApp());
  t.after(close);
  const cookie = await signInDev(origin, 'analyst@acme.local');
  const resp = await fetch(`${origin}/api/v1/users`, { headers: authHeaders(cookie) });
  assert.equal(resp.status, 403);
});

test('사용자 관리 API: viewer는 403(RBAC)', async (t) => {
  const { origin, close } = await startApp(createApiApp());
  t.after(close);
  const cookie = await signInDev(origin, 'viewer@acme.local');
  const resp = await fetch(`${origin}/api/v1/users`, { headers: authHeaders(cookie) });
  assert.equal(resp.status, 403);
});

test('사용자 관리 API: admin도 local-dev 모드에서는 503( better-auth 모드 전용)', async (t) => {
  const { origin, close } = await startApp(createApiApp());
  t.after(close);
  const cookie = await signInDev(origin, 'admin@acme.local');
  const cases: Array<[string, string, unknown]> = [
    ['GET', '/api/v1/users', undefined],
    ['POST', '/api/v1/users', { name: '테스트', email: 'new@acme.local', role: 'ANALYST', password: 'ThreatGraphTest!Dev1' }],
    ['PATCH', '/api/v1/users/u-1/role', { role: 'VIEWER' }],
    ['POST', '/api/v1/users/u-1/password', {}],
    ['DELETE', '/api/v1/users/u-1', undefined],
  ];
  for (const [method, path, body] of cases) {
    const resp = await fetch(`${origin}${path}`, {
      method,
      headers: authHeaders(cookie, { 'content-type': 'application/json' }),
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    assert.equal(resp.status, 503, `${method} ${path} → 기대 503, 실제 ${resp.status}`);
    const data = (await resp.json()) as { error?: string };
    assert.ok(typeof data.error === 'string' && data.error.length > 0, `${method} ${path} 오류 메시지 부재`);
  }
});
