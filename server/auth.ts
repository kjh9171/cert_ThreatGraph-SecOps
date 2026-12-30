/**
 * [F07] 인증 서비스 — Better Auth(Neon Postgres) + 로컬 개발 모드 이원화.
 *
 * 두 가지 모드를 지원한다:
 * 1. 'better-auth' 모드: DATABASE_URL(=Neon Seoul Postgres 연결 문자열)이 설정되면
 *    Better Auth + pg Pool로 동작한다. 이메일/비밀번호 로그인, 세션 쿠키, 스키마
 *    마이그레이션을 Better Auth에 위임한다.
 * 2. 'local-dev' 모드: DATABASE_URL이 없으면(로컬 테스트·개발) HMAC 서명 쿠키 기반
 *    간소화 세션을 사용한다. 데모 계정 규약:
 *      - 이메일: {role}@{tenantLabel}.local  (role ∈ admin|analyst|viewer)
 *      - 비밀번호: LOCAL_DEV_PASSWORD 환경변수(기본 'ThreatGraph!Dev')
 *    예) admin@acme.local → 테넌트 'acme', 역할 'admin'
 *    이 모드는 로컬 검증(테스트 포함) 전용이며, 운영에서는 DATABASE_URL로
 *    better-auth 모드를 사용해야 한다.
 *
 * 테넌트 ID는 항상 "검증된 인증 정보(세션/유레코드)"에서만 도출한다.
 * x-tenant-id 헤더는 어떤 경우에도 테넌트 판정의 근거로 사용하지 않는다(F07).
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import { betterAuth, type BetterAuthOptions } from 'better-auth';
import { admin as adminPlugin } from 'better-auth/plugins';

/** betterAuth() 팩토리가 반환하는 인스턴스 타입(제네릭 시그니처 의존을 피한다). */
type BetterAuthInstance = ReturnType<typeof betterAuth>;
import { Pool } from 'pg';

export type UserRole = 'admin' | 'analyst' | 'viewer' | 'responder';
export const AUTH_ROLES: readonly UserRole[] = [
  'admin',
  'analyst',
  'viewer',
  'responder',
] as const;

export interface AuthSession {
  userId: string;
  email: string;
  tenantId: string;
  role: UserRole;
}

export const SESSION_COOKIE_NAME = 'tg_session';
const SESSION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000; // 7일

export function isKnownRole(value: unknown): value is UserRole {
  return value === 'admin' || value === 'analyst' || value === 'viewer' || value === 'responder';
}

/** Better Auth rate limit 규칙 형태(window: 초, max: 요청 수)와 호환된다. */
type AuthRateLimitRule = { window: number; max: number };

/** 로컬 직접 접근(공유 버킷)용 완화 한도 — 브루트포스 방어는 어느 수준은 유지한다. */
const LOCAL_AUTH_RELAXED_LIMIT: AuthRateLimitRule = { window: 60, max: 10 };

/**
 * [인증 안정성 수정] X-Forwarded-For 부재 시에만 인증 rate limit을 완화한다.
 *
 * Better Auth 내장 rate limit은 클라이언트 IP를 해석하지 못하면(sign-in 기본
 * 3req/10s) "경로당 단일 공유 버킷"으로 폴백한다. 로컬 직접 접근(localhost:
 * 13100)에는 XFF가 없어 항상 공유 버킷이 되므로, 로컬 클라이언트(브라우저·
 * 스크립트)가 동시에 로그인할 때 충돌 429가 발생한다.
 * - 터널 경유(soc.certlab.work) 트래픽: XFF 존재 → IP별 엄격 기본값(3req/10s) 유지.
 * - 로컬 직접 접근: XFF 부재 → 10req/60s로 완화(공유 버킷 충돌 해소).
 */
function relaxAuthLimitWhenNoForwardedIp(
  request: Request,
  currentRule: AuthRateLimitRule
): AuthRateLimitRule {
  const forwarded = request.headers.get('x-forwarded-for');
  if (forwarded !== null && forwarded.trim().length > 0) {
    return currentRule; // 프록시/터널 트래픽 — IP별 엄격 기본값 유지
  }
  return LOCAL_AUTH_RELAXED_LIMIT; // 로컬 직접 접근 — 공유 버킷 완화
}

/**
 * better-auth 모드 인스턴스. DATABASE_URL이 없으면 null(local-dev 모드).
 * pg Pool은 Neon의 pooling 연결 문자열(-pooler)과 표준 와이어 프로토콜로 통신한다.
 */
let authInstance: BetterAuthInstance | null = null;
let authInstanceInitFailed = false;
/** better-auth가 사용하는 pg Pool — 사용자 관리(역할/패스워드 변경 플래그 등) raw 쿼리에서 재사용한다. */
let authMetaPool: Pool | null = null;

export function getAuthMetaPool(): Pool | null {
  return authMetaPool;
}

export function getBetterAuth(): BetterAuthInstance | null {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl || authInstanceInitFailed) return null;
  if (!authInstance) {
    try {
      // BetterAuthOptions로 명시 타이핑한다 — betterAuth()의 제네릭 인스턴스 타입과
      // 정확히 일치시켜 할당 시 불필요한 캐스트를 피한다.
      const pool = new Pool({ connectionString: databaseUrl });
      pool.on('error', (err) => {
        console.error('[auth] 유휴 DB 연결 오류(무시하고 자동 복구):', err.message);
      });
      authMetaPool = pool;
      const options: BetterAuthOptions = {
        database: pool,
        baseURL: process.env.BETTER_AUTH_URL || 'http://localhost:3000',
        trustedOrigins: (process.env.BETTER_AUTH_TRUSTED_ORIGINS ?? '')
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        emailAndPassword: {
          enabled: true,
          minPasswordLength: 10,
          maxPasswordLength: 128,
        },
        // [사용자 관리] admin 플러그인 — 서버측(auth.api.*)로 createUser/setUserPassword/
        // removeUser/revokeUserSessions를 호출한다. role 값은 user 테이블의 'admin'(소문자)이므로
        // adminRoles를 'admin'으로 고정한다(플러그인 HTTP 라우트도 동일 게이트를 통과한다).
        plugins: [adminPlugin({ defaultRole: 'viewer', adminRoles: ['admin'] })],
        user: {
          // [F07] 역할·테넌트는 서버 소유 필드다. 입력(input: false)으로 두어
          // 클라이언트가 역할/테넌트를 임의 지정하는 권한 상승을 차단한다.
          // passwordChangeRequired: 관리자 초대/비밀번호 초기화 이후 "본인 비밀번호로
          // 변경해야 함" 플래그 — change-password 성공 시 훅이 자동으로 내린다.
          additionalFields: {
            role: { type: 'string', required: false, defaultValue: 'viewer', input: false },
            tenantId: { type: 'string', required: false, defaultValue: 'default', input: false },
            passwordChangeRequired: { type: 'boolean', required: false, defaultValue: false, input: false },
          },
        },
        databaseHooks: {
          account: {
            update: {
              // 계정 레코드(비밀번호 해시 포함)가 갱신되면 = 비밀번호 변경이 커밋된 것.
              // "본인 비밀번호 변경 완료"로 간주하고 플래그를 내린다.
              // 관리자용 비밀번호 초기화(setUserPassword)는 이 훅 이후 라우트가
              // 플래그를 다시 true로 세우므로 순상에 안전하다.
              after: async (account) => {
                if (!authMetaPool) return;
                try {
                  await authMetaPool.query(
                    'UPDATE "user" SET "passwordChangeRequired" = false, "updatedAt" = now() WHERE id = $1',
                    [account.userId]
                  );
                } catch (err) {
                  console.error('[auth] passwordChangeRequired 해제 실패:', err);
                }
              },
            },
          },
        },
        // [인증 안정성] 로컬 직접 접근(XFF 부재) 시에만 sign-in/sign-up等的
        // 공유 버킷(기본 3req/10s)을 10req/60s로 완화 — 터널 경유 트래픽은
        // XFF가 있어 IP별 엄격 기본값이 그대로 유지된다(relaxAuthLimitWhenNoForwardedIp).
        rateLimit: {
          customRules: {
            '/sign-in/*': relaxAuthLimitWhenNoForwardedIp,
            '/sign-up/*': relaxAuthLimitWhenNoForwardedIp,
            '/change-password': relaxAuthLimitWhenNoForwardedIp,
            '/change-email': relaxAuthLimitWhenNoForwardedIp,
          },
        },
      };
      authInstance = betterAuth(options);
    } catch (err) {
      authInstanceInitFailed = true;
      console.error('[auth] Better Auth 초기화 실패 — local-dev 모드로 전환:', err);
      return null;
    }
  }
  return authInstance;
}

export function isLocalDevMode(): boolean {
  return getBetterAuth() === null;
}

// ---------------------------------------------------------------------------
// local-dev 모드: HMAC 서명 세션 토큰
// ---------------------------------------------------------------------------

const LOCAL_DEV_DEFAULT_PASSWORD = 'ThreatGraph!Dev';

function devSecret(): string {
  // 운영(DATABASE_URL=better-auth 모드)에서는 이 경로를 타지 않는다.
  // local-dev 모드는 로컬 검증 전용이므로 기본 시크릿도 허용하되 경고를 남긴다.
  const secret = process.env.AUTH_SECRET;
  if (!secret) {
    console.warn(
      '[auth] AUTH_SECRET 미설정 — local-dev 세션은 기본 시크릿으로 서명됩니다. 운영에서는 반드시 설정하세요.'
    );
  }
  return secret || 'threatgraph-local-dev-secret-do-not-use-in-prod';
}

export function localDevPassword(): string {
  return process.env.LOCAL_DEV_PASSWORD || LOCAL_DEV_DEFAULT_PASSWORD;
}

/**
 * [P6] 프로덕션 인증 잠금(fail-closed) — 운영 환경(NODE_ENV=production)에서
 * DATABASE_URL(=Neon Postgres)이 미설정이면 local-dev HMAC 세션 경로
 * (기본 비밀번호 'ThreatGraph!Dev' + 기본 HMAC 시크릿)가 절대 사용되면 안 된다.
 *
 * 이 가드 없이는 DATABASE_URL 누락 상태로 운영 배포한 순간 "누구나 기본
 * 비밀번호로 admin 로그인" 가능한 백도어가 열린다(P5 감사에서 확인된 차단 항목).
 * 잠금 시 동작:
 *  - /api/auth/* 라우트는 503 반환 (sign-in 라우트 자체를 마운트하지 않음, app.ts)
 *  - verifyDevSession은 모든 dev 세션 토큰을 무조건 거부 (심층 방어)
 *  - 보호 API는 세션 해석 실패 → 401 (기존 requireAuth 경로)
 */
export function isProductionAuthLocked(): boolean {
  return process.env.NODE_ENV === 'production' && !process.env.DATABASE_URL;
}

interface DevTokenPayload {
  userId: string;
  email: string;
  tenantId: string;
  role: UserRole;
  exp: number; // epoch ms
}

function base64url(input: string): string {
  return Buffer.from(input, 'utf-8').toString('base64url');
}

function hmacSign(data: string): string {
  return createHmac('sha256', devSecret()).update(data).digest('base64url');
}

export function signDevSession(payload: Omit<DevTokenPayload, 'exp'>, maxAgeMs = SESSION_MAX_AGE_MS): string {
  const body = base64url(JSON.stringify({ ...payload, exp: Date.now() + maxAgeMs }));
  return `${body}.${hmacSign(body)}`;
}

export function verifyDevSession(token: string): DevTokenPayload | null {
  // [P6] 프로덕션 인증 잠금 — 운영에서 DATABASE_URL 없으면 dev 세션 토큰을
  // 아무리 구조가 올바라도(un서명 가능해도) 무조건 거부한다(심층 방어).
  if (isProductionAuthLocked()) return null;
  const dot = token.lastIndexOf('.');
  if (dot <= 0) return null;
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const expected = hmacSign(body);
  // 타이밍 공격 완화를 위한 상수 시간 비교
  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expected);
  if (sigBuf.length !== expectedBuf.length || !timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf-8')) as DevTokenPayload;
    if (typeof payload.exp !== 'number' || payload.exp < Date.now()) return null;
    if (!isKnownRole(payload.role) || typeof payload.tenantId !== 'string' || payload.tenantId.length === 0) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

/**
 * local-dev 데모 계정 규약 파싱: {role}@{tenantLabel}.local
 * 유효하지 않으면 null. 역할은 이메일 로컬파트, 테넌트는 도메인 첫 라벨에서 도출.
 */
export function parseDevAccountIdentity(
  email: string
): { role: UserRole; tenantId: string } | null {
  const match = /^([a-z]+)@([a-z0-9-]+)\.local$/i.exec(email.trim().toLowerCase());
  if (!match) return null;
  const role = match[1].toLowerCase();
  if (!isKnownRole(role)) return null;
  const tenantLabel = match[2].toLowerCase();
  if (tenantLabel.length === 0 || tenantLabel.length > 64) return null;
  return { role, tenantId: tenantLabel };
}

/** local-dev 사용자 ID — 이메일에서 결정론적으로 도출(재시작 후에도 동일). */
export function devUserId(email: string): string {
  return `dev-user-${email.trim().toLowerCase()}`;
}

// ---------------------------------------------------------------------------
// 쿠키 파싱/설정 헬퍼 (express.cookie-parser 없이 수동 처리 — 의존성 증가 방지)
// ---------------------------------------------------------------------------

export function parseCookieHeader(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const key = part.slice(0, eq).trim();
    if (key === name) {
      const value = part.slice(eq + 1).trim();
      return value.length > 0 ? value : null;
    }
  }
  return null;
}

export function sessionCookieOptions(maxAgeMs = SESSION_MAX_AGE_MS) {
  return {
    httpOnly: true,
    sameSite: 'lax' as const,
    secure: process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: Math.floor(maxAgeMs / 1000),
  };
}

/**
 * better-auth 모드에서 서버측 세션 검증.
 * user의 additionalFields(role/tenantId)를 읽되, 값이 없거나 잘못되면
 * 최소 권한(viewer) + 'default' 테넌트로 강등한다(페일 세이프).
 */
export async function resolveBetterAuthSession(
  headers: NodeJS.Dict<string | string[]>
): Promise<AuthSession | null> {
  const auth = getBetterAuth();
  if (!auth) return null;
  try {
    const { fromNodeHeaders } = await import('better-auth/node');
    const result = await auth.api.getSession({ headers: fromNodeHeaders(headers) });
    if (!result?.user) return null;
    const rawRole = (result.user as Record<string, unknown>).role;
    const rawTenant = (result.user as Record<string, unknown>).tenantId;
    return {
      userId: String(result.user.id),
      email: String(result.user.email ?? ''),
      tenantId: typeof rawTenant === 'string' && rawTenant.length > 0 && rawTenant.length <= 64 ? rawTenant : 'default',
      role: isKnownRole(rawRole) ? rawRole : 'viewer',
    };
  } catch (err) {
    console.error('[auth] 세션 검증 오류:', err);
    return null;
  }
}
