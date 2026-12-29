/**
 * [Phase 2] SOAR 실커넥터 어댑터 (백로그 #4 잔여 ②) — 운영자 인프라 위임.
 *
 * 배경: block_ip/isolate_subnet 등의 실제 반영(방화벽 API·클라우드 SG)은
 * 벤더/인프라마다 다르므로 이 서버가 직접 구현하지 않는다. 대신 운영자가
 * 자체 커넥터 엔드포인트(SOAR_CONNECTOR_URL)를 제공하면, 승인된 실행 요청을
 * 그 엔드포인트로 POST해 반영을 위임하고 결과를 실행 기록에 정직하게 남긴다.
 *
 * 계약:
 * - 미설정/유효하지 않은 URL → attempted=false. 호출부는 기존
 *   connectorStatus='pending'(미배선 정직 표기)을 유지한다.
 * - 설정됨 + 2xx → ok=true (connectorStatus='sent').
 * - 설정됨 + 오류/타임아웃 → ok=false + error (connectorStatus='failed',
 *   HTTP 502 — notify_telegram 실패와 동일한 정직성 규칙).
 * - URL 정책은 웹훅과 동일하다(soarWebhook의 검증 재사용): https만,
 *   루프백 http는 로컬 개발/검증용 예외, 사설/링크 로컬 IP·자격증명 URL 거부.
 * - SOAR_CONNECTOR_TOKEN이 있으면 Bearer 헤더로 전달한다(로그에 남기지 않음).
 * - 페이로드에 시크릿·원본 로그는 포함하지 않는다.
 */
import type { SoarExecutionRecord } from '../../src/types/security.ts';
import { validateSoarWebhookUrl } from './soarWebhook.ts';

const DEFAULT_TIMEOUT_MS = 5_000;

export interface SoarConnectorRequest {
  event: 'soar.action.request';
  executionId: string;
  action: SoarExecutionRecord['action'];
  target: string;
  detectionId: string;
  note: string;
  approvedBy: string;
  executedAt: string;
  tenantId: string;
}

export interface SoarConnectorResult {
  /** 유효한 커넥터 URL이 설정되어 호출을 시도했는가 */
  attempted: boolean;
  /** 커넥터가 2xx로 성공을 보고했는가 */
  ok: boolean;
  error?: string;
}

/** 실행 기록 → 커넥터 요청 페이로드. */
export function buildSoarConnectorRequest(
  record: SoarExecutionRecord,
  tenantId: string
): SoarConnectorRequest {
  return {
    event: 'soar.action.request',
    executionId: record.executionId,
    action: record.action,
    target: record.target,
    detectionId: record.detectionId,
    note: record.note,
    approvedBy: record.approvedBy,
    executedAt: record.executedAt,
    tenantId,
  };
}

function connectorUrl(): URL | null {
  return validateSoarWebhookUrl(process.env.SOAR_CONNECTOR_URL ?? '');
}

/** 커넥터가 유효하게 설정되어 있는가 — 핸들러가 pending/sent 분기에 사용한다. */
export function soarConnectorConfigured(): boolean {
  return connectorUrl() !== null;
}

function timeoutMs(): number {
  const raw = Number(process.env.SOAR_CONNECTOR_TIMEOUT_MS ?? DEFAULT_TIMEOUT_MS);
  return Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_TIMEOUT_MS;
}

/**
 * 커넥터 실행 위임 — 절대 예외를 던지지 않는다.
 * 미설정이면 attempted=false를 즉시 반환한다(호출부 pending 유지).
 */
export async function executeSoarConnector(
  record: SoarExecutionRecord,
  tenantId: string
): Promise<SoarConnectorResult> {
  const url = connectorUrl();
  if (url === null) return { attempted: false, ok: false };

  const token = (process.env.SOAR_CONNECTOR_TOKEN ?? '').trim();
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (token.length > 0) headers.authorization = `Bearer ${token}`;

  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(buildSoarConnectorRequest(record, tenantId)),
      signal: AbortSignal.timeout(timeoutMs()),
    });
    if (!resp.ok) {
      return {
        attempted: true,
        ok: false,
        error: `SOAR 커넥터 응답 실패(HTTP ${resp.status}) — 실행이 반영되지 않았습니다.`,
      };
    }
    return { attempted: true, ok: true };
  } catch (err) {
    return {
      attempted: true,
      ok: false,
      error: `SOAR 커넥터에 도달하지 못했습니다: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
