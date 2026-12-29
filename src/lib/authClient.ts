/**
 * [F07] 프론트엔드 인증 클라이언트.
 *
 * 서버는 두 가지 인증 모드(better-auth / local-dev)를 지원하지만, 노출하는
 * HTTP 계약은 두 모드 모두 동일하다:
 *   - POST /api/auth/sign-in/email  {email, password} → {user, session} | 401
 *   - POST /api/auth/sign-out       → {success: true}
 *   - GET  /api/auth/get-session    → {user, session} | null
 *
 * 세션은 HttpOnly 쿠키로만 관리되며, 프론트엔드는 세션 내용(역할/테넌트)만
 * 표시에 사용한다. 인가 판단은 항상 서버측(req.auth)에서 수행된다.
 */

export interface AuthClientUser {
  id: string;
  email: string;
  name?: string;
  role?: string;
  tenantId?: string;
  /** 관리자 초대/비밀번호 초기화 이후 "본인 비밀번호로 변경 필요" 플래그(서버 소유 필드). */
  passwordChangeRequired?: boolean;
}

export interface AuthClientSession {
  user: AuthClientUser;
  session?: { id?: string; expiresAt?: string };
}

const JSON_HEADERS: Record<string, string> = { 'Content-Type': 'application/json' };

/** 현재 세션을 조회한다. 미로그인 시 null. */
export async function fetchSession(): Promise<AuthClientSession | null> {
  const res = await fetch('/api/auth/get-session', { credentials: 'include' });
  if (!res.ok) return null;
  const data = (await res.json()) as AuthClientSession | null;
  if (!data || typeof data !== 'object' || !data.user) return null;
  return data;
}

/**
 * 이메일/비밀번호 로그인.
 * 실패(401/네트워크) 시 Error를 던진다 — LoginView에서 사용자에게 노출.
 */
export async function signIn(email: string, password: string): Promise<AuthClientSession> {
  const res = await fetch('/api/auth/sign-in/email', {
    method: 'POST',
    credentials: 'include',
    headers: JSON_HEADERS,
    body: JSON.stringify({ email, password }),
  });
  if (res.status === 401) {
    throw new Error('이메일 또는 비밀번호가 올바르지 않습니다.');
  }
  if (res.status === 429) {
    throw new Error('로그인 시도가 너무 많습니다. 잠시 후 다시 시도하세요.');
  }
  if (!res.ok) {
    throw new Error(`로그인에 실패했습니다 (HTTP ${res.status}).`);
  }
  const data = (await res.json()) as AuthClientSession;
  if (!data || typeof data !== 'object' || !data.user) {
    throw new Error('로그인 응답이 유효하지 않습니다.');
  }
  return data;
}

/** 로그아웃 — 세션 쿠키를 서버에서 무효화한다. */
export async function signOut(): Promise<void> {
  await fetch('/api/auth/sign-out', {
    method: 'POST',
    credentials: 'include',
    headers: JSON_HEADERS,
  });
}

/**
 * [사용자 관리] 본인 비밀번호 변경 — better-auth change-password 엔드포인트.
 * 현재 비밀번호 검증 후 새 비밀번호로 교체하며, 성공 시 서버가
 * passwordChangeRequired 플래그를 자동 해제한다(계정 갱신 훅).
 * 실패 시 Error를 던진다 — 모달에서 사용자에게 노출.
 */
export async function changePassword(currentPassword: string, newPassword: string): Promise<void> {
  const res = await fetch('/api/auth/change-password', {
    method: 'POST',
    credentials: 'include',
    headers: JSON_HEADERS,
    body: JSON.stringify({ currentPassword, newPassword, revokeOtherSessions: false }),
  });
  if (res.status === 401) {
    throw new Error('현재 비밀번호가 올바르지 않습니다.');
  }
  if (res.status === 403) {
    throw new Error('요청이 차단되었습니다(세션/출처 검증 실패). 페이지를 새로 고침 후 다시 시도하세요.');
  }
  if (!res.ok) {
    throw new Error(`비밀번호 변경에 실패했습니다 (HTTP ${res.status}).`);
  }
}

/** 테넌트 스코프 지속성 API — 이벤트 저장/조회 (POST/GET /api/persist/events). */
export async function persistEvents(
  events: Array<{ id: string; payload: unknown }>
): Promise<void> {
  const res = await fetch('/api/persist/events', {
    method: 'POST',
    credentials: 'include',
    headers: JSON_HEADERS,
    body: JSON.stringify({ events }),
  });
  if (!res.ok) {
    throw new Error(`이벤트 저장 실패 (HTTP ${res.status}).`);
  }
}

export async function loadPersistedEvents(): Promise<Array<{ id: string; payload: unknown }>> {
  const res = await fetch('/api/persist/events', { credentials: 'include' });
  if (!res.ok) throw new Error(`이벤트 조회 실패 (HTTP ${res.status}).`);
  const data = (await res.json()) as { events?: Array<{ id: string; payload: unknown }> };
  return Array.isArray(data?.events) ? data.events : [];
}

/** 테넌트 스코프 지속성 API — 라벨 저장/조회 (POST/GET /api/persist/labels). */
export async function persistLabels(labels: Record<string, string>): Promise<void> {
  const res = await fetch('/api/persist/labels', {
    method: 'POST',
    credentials: 'include',
    headers: JSON_HEADERS,
    body: JSON.stringify({ labels }),
  });
  if (!res.ok) {
    throw new Error(`라벨 저장 실패 (HTTP ${res.status}).`);
  }
}

export async function loadPersistedLabels(): Promise<Record<string, string>> {
  const res = await fetch('/api/persist/labels', { credentials: 'include' });
  if (!res.ok) throw new Error(`라벨 조회 실패 (HTTP ${res.status}).`);
  const data = (await res.json()) as { labels?: Record<string, string> };
  return data?.labels && typeof data.labels === 'object' ? data.labels : {};
}