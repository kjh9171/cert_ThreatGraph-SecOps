/**
 * P3 인증 테스트 공용 헬퍼 (node:test glob `tests/*.test.ts`에 매칭되지 않는다).
 *
 * local-dev 모드 인증 규약({role}@{tenant}.local + LOCAL_DEV_PASSWORD)을 사용해
 * 테스트용 세션 쿠키를 발급한다. 모든 요청은 로컬 임시 포트(127.0.0.1)로만
 * 전송되며 운영 서버에 대한 테스트가 아니다.
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { resetPersistStore } from '../server/db/persistStore.ts';

/** 테스트 전용 데모 비밀번호 — 호스트 환경변수와 무관하게 고정한다. */
export const TEST_DEV_PASSWORD = 'ThreatGraphTest!Dev1';
process.env.LOCAL_DEV_PASSWORD = TEST_DEV_PASSWORD;
process.env.AUTH_SECRET ??= 'p3-test-auth-secret';

export const SESSION_COOKIE_NAME = 'tg_session';

/**
 * local-dev 세션을 로그인하고 tg_session 쿠키 값을 반환한다.
 * 실패 시 Error를 던진다(테스트 실패로 이어지도록).
 */
export async function signInDev(origin: string, email: string): Promise<string> {
  const resp = await fetch(`${origin}/api/auth/sign-in/email`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password: TEST_DEV_PASSWORD }),
  });
  if (resp.status !== 200) {
    throw new Error(`데모 로그인 실패(${email}): HTTP ${resp.status}`);
  }
  const setCookies =
    typeof resp.headers.getSetCookie === 'function' ? resp.headers.getSetCookie() : [];
  const sessionCookie = setCookies.find((c) => c.startsWith(`${SESSION_COOKIE_NAME}=`));
  if (!sessionCookie) {
    throw new Error(`세션 쿠키가 설정되지 않음(${email})`);
  }
  return sessionCookie.slice(SESSION_COOKIE_NAME.length + 1).split(';')[0];
}

/** fetch 헤더에 세션 쿠키를 실어 보낸다. */
export function authHeaders(cookie: string, extra: Record<string, string> = {}): Record<string, string> {
  return { ...extra, cookie: `${SESSION_COOKIE_NAME}=${cookie}` };
}

/**
 * 파일 지속성 스토어를 격리된 임시 디렉토리로 전환한다.
 * 테스트 간 .data/dev-store.json 공유로 인한 오염을 막는다.
 */
export function useTempDataDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'tg-p3-test-'));
  process.env.DEV_DATA_DIR = dir;
  resetPersistStore();
  return dir;
}