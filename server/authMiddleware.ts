/**
 * [F07] 서버측 인증/인가 미들웨어.
 *
 * - 모든 /api 경로(공개 제외 목록 제외)에 대한 세션 검증 게이트.
 * - 역할 기반 접근 제어(RBAC): admin / analyst / viewer.
 * - 테넌트 ID는 반드시 req.auth(검증된 세션)에서만 읽는다.
 *   x-tenant-id 헤더는 더 이상 테넌트 판정에 사용하지 않는다(수평적 권한 상승 차단).
 */
import type { Request, Response, NextFunction } from 'express';
import {
  getBetterAuth,
  resolveBetterAuthSession,
  verifyDevSession,
  parseCookieHeader,
  SESSION_COOKIE_NAME,
  type AuthSession,
} from './auth.ts';

// Express Request에 인증 세션을 주입하기 위한 타입 확장.
declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      auth?: AuthSession;
    }
  }
}

/** 공개 경로(인증 불필요): 헬스체크, 인증 엔트리, 공개 문의 접수, 공개 정보. */
const PUBLIC_PATH_PREFIXES: readonly string[] = [
  '/api/health',
  '/api/auth/',
  '/api/contact',
  '/api/public/',
  // [Step 1] 에이전트리스 로그 인제스트 웹훅 — 세션 인증 대신 X-API-Key(SHA-256 해시
  // 맵 역조회) + 키별 rate limit(ingestRouter)으로 보호된다.
  '/api/v1/ingest/webhook',
];

export function isPublicApiPath(path: string): boolean {
  return PUBLIC_PATH_PREFIXES.some((prefix) => path === prefix || path.startsWith(prefix));
}

/**
 * 공개 경로 판정에 쓸 "전체 요청 경로"를 반환한다.
 * app.use('/api', ...) 안에 마운트된 미들웨어에서는 req.path가 마운트 지점
 * 기준상 잘린 경로(예: '/health')가 되므로, originalUrl(쿼리 제거)을 사용한다.
 */
export function requestFullPath(req: Request): string {
  const url = req.originalUrl ?? req.url;
  const queryIndex = url.indexOf('?');
  return queryIndex >= 0 ? url.slice(0, queryIndex) : url;
}

/**
 * 요청에서 인증 세션을 해석한다.
 * 1) DATABASE_URL 설정(better-auth 모드): 서버측 세션 검증.
 * 2) local-dev 모드: HMAC 서명 쿠키 검증.
 */
export async function resolveRequestSession(req: Request): Promise<AuthSession | null> {
  if (getBetterAuth()) {
    return resolveBetterAuthSession(req.headers);
  }
  const token = parseCookieHeader(req.headers.cookie, SESSION_COOKIE_NAME);
  if (!token) return null;
  const payload = verifyDevSession(token);
  if (!payload) return null;
  return {
    userId: payload.userId,
    email: payload.email,
    tenantId: payload.tenantId,
    role: payload.role,
  };
}

/** 인증 실패 시 401. 성공 시 req.auth 주입 후 다음으로. */
export function requireAuth(): (req: Request, res: Response, next: NextFunction) => Promise<void> {
  return async (req, res, next) => {
    if (isPublicApiPath(requestFullPath(req))) {
      next();
      return;
    }
    const session = await resolveRequestSession(req);
    if (!session) {
      res.status(401).json({ error: '인증이 필요합니다. 로그인 후 다시 시도하세요.' });
      return;
    }
    req.auth = session;
    next();
  };
}

/**
 * 역할 기반 접근 제어. 허용 역할이 아니면 403.
 * requireAuth() 이후에 사용해야 한다(req.auth 보장).
 */
export function requireRole(...allowedRoles: readonly string[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const session = req.auth;
    if (!session) {
      res.status(401).json({ error: '인증이 필요합니다. 로그인 후 다시 시도하세요.' });
      return;
    }
    if (!allowedRoles.includes(session.role)) {
      res.status(403).json({ error: '이 작업에 필요한 권한이 없습니다.' });
      return;
    }
    next();
  };
}

/** 현재 요청의 테넌트 ID — 인증 세션에서만 도출된다(F07). */
export function tenantIdOf(req: Request): string {
  if (!req.auth) {
    throw new Error('tenantIdOf는 requireAuth 이후에만 호출할 수 있습니다.');
  }
  return req.auth.tenantId;
}
