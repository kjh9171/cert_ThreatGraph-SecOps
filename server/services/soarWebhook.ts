/**
 * [Phase 2] SOAR 실행 웹훅 — 실행 기록을 운영자가 설정한 웹훅으로 전달한다.
 *
 * 설계:
 * - 전달은 fire-and-forget이다. 웹훅 실패/타임아웃이 SOAR 실행 응답을 바꾸지
 *   않으며(감사 로그 기록이 이미 성공한 뒤에 발송), 실패는 경고 로그로 남긴다.
 * - 수신처는 배포 환경변수 SOAR_WEBHOOK_URL로만 지정한다(요청 본문이 아닌
 *   운영자 설정이므로 SSRF 표면은 설정자 본인이다). 그래도 URL을 검증한다:
 *   - https만 허용. 단, 루프백(127.0.0.1/localhost/::1)은 로컬 검증용으로
 *     http도 허용한다.
 *   - URL 자격증명(user:pass@) 포함 URL 거부.
 *   - 사설/링크 로컬/예약 IP 리터럴 호스트 거부(10/8, 172.16/12, 192.168/16,
 *     169.254/16, 100.64/10, 0/8, 멀티캐스트·예약 대역, IPv6 ULA/link-local).
 *   - DNS 이름의 해석 결과(리바인딩)는 검증하지 않는다 — 운영자 설정 URL에
 *     한정된 전달이며, 자격증명 없는 플랫폼 공용 웹훅을 전제로 한다.
 * - 페이로드에 시크릿·원본 로그는 포함하지 않는다(실행 식별·액션·타깃·상태만).
 */
import { isIP } from 'node:net';
import type { SoarExecutionRecord } from '../../src/types/security.ts';

const DEFAULT_TIMEOUT_MS = 5_000;

export interface SoarWebhookPayload {
  event: 'soar.executed' | 'soar.failed';
  executionId: string;
  action: SoarExecutionRecord['action'];
  target: string;
  detectionId: string;
  status: SoarExecutionRecord['status'];
  connectorStatus: SoarExecutionRecord['connectorStatus'];
  approvedBy: string;
  executedAt: string;
  tenantId: string;
}

export interface SoarWebhookNotifyResult {
  /** 유효한 웹훅 URL이 설정되어 발송을 시도했는가 */
  attempted: boolean;
  /** 수신처가 2xx로 응답했는가 */
  delivered: boolean;
}

/** SOAR 실행 기록 → 웹훅 페이로드. status='failed'면 soar.failed 이벤트로 구분한다. */
export function buildSoarWebhookPayload(
  record: SoarExecutionRecord,
  tenantId: string
): SoarWebhookPayload {
  return {
    event: record.status === 'failed' ? 'soar.failed' : 'soar.executed',
    executionId: record.executionId,
    action: record.action,
    target: record.target,
    detectionId: record.detectionId,
    status: record.status,
    connectorStatus: record.connectorStatus,
    approvedBy: record.approvedBy,
    executedAt: record.executedAt,
    tenantId,
  };
}

function isLoopbackHost(host: string): boolean {
  // host.docker.internal은 Docker에서 호스트 루프백을 가리키므로 로컬 호스트로 취급한다.
  return (
    host === '127.0.0.1' ||
    host === 'localhost' ||
    host === '::1' ||
    host === '[::1]' ||
    host === 'host.docker.internal'
  );
}

/** 사설/링크로컬/예약 IP 리터럴인가 — DNS 이름은 대상이 아니다. */
function isBlockedIpLiteral(host: string): boolean {
  const version = isIP(host);
  if (version === 4) {
    const octets = host.split('.');
    const a = Number(octets[0]);
    const b = Number(octets[1]);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (version === 6) {
    const lower = host.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    const firstHextet = lower.split(':')[0] ?? '';
    if (/^f[cd]/.test(firstHextet)) return true; // fc00::/7 ULA
    if (/^fe[89ab]/.test(firstHextet)) return true; // fe80::/10 link-local
    return false;
  }
  return false;
}

/**
 * SOAR_WEBHOOK_URL 검증 — 통과 시 URL, 아니면 null(미설정/거부).
 * 루프백은 http 허용, 그 외 공용 호스트는 https + 공용 IP 리터럴만 허용한다.
 */
export function validateSoarWebhookUrl(raw: string | undefined): URL | null {
  if (raw === undefined || raw.trim().length === 0) return null;
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return null;
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) return null;
  const host = parsed.hostname;
  if (isLoopbackHost(host)) {
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed : null;
  }
  if (parsed.protocol !== 'https:') return null;
  if (isBlockedIpLiteral(host)) return null;
  return parsed;
}

function timeoutMs(): number {
  const raw = Number(process.env.SOAR_WEBHOOK_TIMEOUT_MS ?? DEFAULT_TIMEOUT_MS);
  return Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_TIMEOUT_MS;
}

/**
 * 웹훅 발송 — 절대 예외를 던지지 않는다.
 * 미설정/잘못된 URL이면 attempted=false, 전송 실패면 attempted=true·delivered=false.
 */
export async function notifySoarExecution(
  payload: SoarWebhookPayload
): Promise<SoarWebhookNotifyResult> {
  const raw = process.env.SOAR_WEBHOOK_URL ?? '';
  const url = validateSoarWebhookUrl(raw);
  if (url === null) {
    if (raw.trim().length > 0) {
      console.warn('[soar-webhook] SOAR_WEBHOOK_URL이 유효하지 않아 발송을 건너뜁니다.');
    }
    return { attempted: false, delivered: false };
  }
  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(timeoutMs()),
    });
    if (!resp.ok) {
      console.warn(
        `[soar-webhook] 웹훅 응답 실패 HTTP ${resp.status} (execution=${payload.executionId})`
      );
      return { attempted: true, delivered: false };
    }
    return { attempted: true, delivered: true };
  } catch (err) {
    console.warn(
      `[soar-webhook] 웹훅 전송 실패 (execution=${payload.executionId}):`,
      err instanceof Error ? err.message : String(err)
    );
    return { attempted: true, delivered: false };
  }
}
