/**
 * P6 프로덕션 인증 잠금(fail-closed) 회귀 테스트.
 *
 * 배경(P5 감사 차단 항목):
 *   Vercel 운영 환경에 DATABASE_URL이 없는 상태로 배포하면 local-dev 인증
 *   모드(기본 비밀번호 'ThreatGraph!Dev' + 기본 HMAC 시크릿)가 활성화되어
 *   "누구나 admin으로 로그인" 가능한 백도어가 열린다. P6은 이 경로를
 *   코드 수준에서 차단한다:
 *   - NODE_ENV=production && !DATABASE_URL → isProductionAuthLocked() = true
 *   - 잠금 시 /api/auth/* 전체 503 (sign-in 라우트 미마운트)
 *   - 잠금 시 verifyDevSession이 모든 dev 토큰 거부 → 보호 API 401
 *
 * 모든 요청은 로컬 임시 포트(127.0.0.1)의 프로세스 내 Express 앱으로만
 * 전송된다. 절대 운영 서버에 대한 테스트가 아니다.
 * 환경변수(NODE_ENV/DATABASE_URL)는 각 테스트에서 설정 후 finally로 복원한다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import {
  isProductionAuthLocked,
  signDevSession,
  SESSION_COOKIE_NAME,
} from '../server/auth.ts';
import { TEST_DEV_PASSWORD, signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

// LLM 비활성 보장: 호스트 셸/CI에 키가 있더라도 인증 경로는 항상 로컬 전용이다.
delete process.env.GEMINI_API_KEY;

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

/** NODE_ENV/DATABASE_URL을 저장→복원하는 테스트 래퍼 (테스트 간 환경 오염 방지). */
async function withEnv<T>(
  env: { NODE_ENV?: string; DATABASE_URL?: string },
  fn: () => Promise<T> | T
): Promise<T> {
  const savedNodeEnv = process.env.NODE_ENV;
  const savedDatabaseUrl = process.env.DATABASE_URL;
  try {
    if (env.NODE_ENV === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = env.NODE_ENV;
    if (env.DATABASE_URL === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = env.DATABASE_URL;
    return await fn();
  } finally {
    if (savedNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = savedNodeEnv;
    if (savedDatabaseUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = savedDatabaseUrl;
  }
}

test('P6: isProductionAuthLocked — 프로덕션+DATABASE_URL 없으면 잠금, 그 외 해제', async () => {
  await withEnv({ NODE_ENV: 'production' }, () => {
    // DATABASE_URL 미설정 → 잠금
    assert.equal(isProductionAuthLocked(), true);
  });
  await withEnv({ NODE_ENV: 'production', DATABASE_URL: 'postgres://u:p@h/db' }, () => {
    // DATABASE_URL 설정(better-auth 모드) → 잠금 해제
    assert.equal(isProductionAuthLocked(), false);
  });
  await withEnv({ NODE_ENV: undefined }, () => {
    // 로컬(NODE_ENV 비설정) → 잠금 해제 (개발 흐름 유지)
    assert.equal(isProductionAuthLocked(), false);
  });
  await withEnv({ NODE_ENV: 'development' }, () => {
    assert.equal(isProductionAuthLocked(), false);
  });
});

test('P6: 잠금 시 sign-in은 유효한 데모 자격증명으로도 503 (백도어 차단)', async () => {
  await withEnv({ NODE_ENV: 'production' }, async () => {
    useTempDataDir();
    // 잠금 경고가 console.error로 출력되는지 검증 (운영 가시성 확보)
    const originalError = console.error;
    const errorCalls: string[] = [];
    console.error = (...args: unknown[]) => {
      errorCalls.push(args.map(String).join(' '));
    };
    const { origin, close } = await startApp(createApiApp());
    try {
      const resp = await fetch(`${origin}/api/auth/sign-in/email`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'admin@acme.local', password: TEST_DEV_PASSWORD }),
      });
      // 잠금: 503 fail-closed (200이 반환되면 안 된다 — 백도어)
      assert.equal(resp.status, 503);
      const body = (await resp.json()) as { error?: string };
      assert.match(body.error ?? '', /인증 설정/);
      // get-session도 503 (공개 경로이지만 잠금 시 인증 기능 전체 차단)
      const sessionResp = await fetch(`${origin}/api/auth/get-session`);
      assert.equal(sessionResp.status, 503);
      // 잠금 경고 로그가 남았는지
      assert.ok(
        errorCalls.some((msg) => msg.includes('local-dev 인증 잠금')),
        '잠금 경고(console.error)가 출력되지 않음'
      );
    } finally {
      console.error = originalError;
      await close();
    }
  });
});

test('P6: 잠금 시 구조적으로 유효한 dev 세션 토큰도 보호 API에서 401 (심층 방어)', async () => {
  // 잠금 해제 상태에서 서명된 "정상 형식" 토큰을 만든 뒤, 잠금 앱에 던진다.
  // verifyDevSession의 프로덕션 잠금 가드가 토큰을 무조건 거부해야 한다.
  const token = signDevSession({
    userId: 'dev-user-admin@acme.local',
    email: 'admin@acme.local',
    tenantId: 'acme',
    role: 'admin',
  });

  await withEnv({ NODE_ENV: 'production' }, async () => {
    const { origin, close } = await startApp(createApiApp());
    try {
      const resp = await fetch(`${origin}/api/persist/events`, {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${token}` },
      });
      // 세션 해석 실패 → requireAuth의 401 (데이터 노출 없음)
      assert.equal(resp.status, 401);
    } finally {
      await close();
    }
  });
});

test('P6: 제어군 — 로컬(비프로덕션)에서는 sign-in과 보호 API가 기존대로 동작', async () => {
  await withEnv({ NODE_ENV: undefined }, async () => {
    useTempDataDir();
    const { origin, close } = await startApp(createApiApp());
    try {
      // 로컬 데모 로그인 성공 (잠금이 로컬 흐름을 깨뜨리지 않아야 함)
      const cookie = await signInDev(origin, 'admin@acme.local');
      assert.ok(cookie.length > 0);
      // 보호 API 접근 성공 (빈 스토어도 200 — 인증 통과 확인)
      const events = await fetch(`${origin}/api/persist/events`, {
        headers: authHeaders(cookie),
      });
      assert.equal(events.status, 200);
      // 세션 조회 성공
      const session = await fetch(`${origin}/api/auth/get-session`, {
        headers: authHeaders(cookie),
      });
      assert.equal(session.status, 200);
    } finally {
      await close();
    }
  });
});

test('P6: 제어군 — 프로덕션+DATABASE_URL 설정 시 잠금 미적용 (better-auth 모드 경로 유지)', async () => {
  await withEnv({ NODE_ENV: 'production', DATABASE_URL: 'postgres://u:p@h/db' }, () => {
    // 잠금 해제 — 단, 실제 better-auth 초기화는 이 테스트에서 수행하지 않는다
    // (가짜 연결 문자열로 Pool을 만들지 않도록 isProductionAuthLocked predicate만 검증).
    assert.equal(isProductionAuthLocked(), false);
  });
});
