/**
 * SecOps API 클라이언트 래퍼.
 *
 * - 5초 타임아웃(AbortController) + no-store로 캐시된 오류 응답 방지
 * - 모든 요청에 `x-tenant-id` 헤더를 실어 서버의 테넌트 격리 검증을 거친다
 * - 토큰 등 시크릿은 클라이언트에서 전송하지 않는다 (서버 환경변수가 정본)
 */
export class SecOpsApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'SecOpsApiError';
    this.status = status;
  }
}

export async function secopsFetch<T>(
  path: string,
  init: RequestInit = {},
  options: { timeoutMs?: number; tenantId?: string } = {}
): Promise<T> {
  const timeoutMs = options.timeoutMs ?? 5000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(path, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        'x-tenant-id': options.tenantId ?? 'default',
        ...(init.headers ?? {}),
      },
      signal: controller.signal,
      cache: 'no-store',
    });
    if (!res.ok) {
      let message = `SecOps API 오류 (${res.status})`;
      try {
        const body = (await res.json()) as { error?: string };
        if (body.error) message = body.error;
      } catch {
        /* 본문이 JSON이 아니면 상태 코드 메시지를 유지 */
      }
      throw new SecOpsApiError(res.status, message);
    }
    return (await res.json()) as T;
  } catch (err) {
    if (err instanceof SecOpsApiError) throw err;
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new SecOpsApiError(0, 'API 요청 시간 초과 (5초)');
    }
    throw new SecOpsApiError(0, 'API 네트워크 오류');
  } finally {
    clearTimeout(timer);
  }
}
