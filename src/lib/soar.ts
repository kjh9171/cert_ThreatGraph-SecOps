/**
 * [Phase 1] SOAR 실행 API 클라이언트 — POST /api/v1/soar/execute · GET /api/v1/soar/executions 래퍼.
 *
 * - 응답 shape는 방어적으로 파싱한다(알 수 없는 필드는 정규화하거나 레코드 자체를 폐기).
 * - 서버 오류 메시지(SecOpsApiError.error)는 그대로 사용자 토스트에 노출된다.
 * - validateSoarTarget은 서버 검증과 동일 규칙의 사전 검사 — 모달에서 즉시 피드백을 준다.
 */
import { secopsFetch, SecOpsApiError } from './api-client';
import type {
  SoarAction,
  SoarConnectorStatus,
  SoarExecutionRecord,
  SoarExecutionStatus,
  SoarExecuteRequest,
} from '../types/security';

/** SOAR 액션 허용목록 — 서버 SOAR_ALLOWED_ACTIONS와 동일. */
export const SOAR_ACTIONS: readonly SoarAction[] = [
  'block_ip',
  'isolate_subnet',
  'revoke_credentials',
  'notify_telegram',
  'create_ticket',
];

/** 액션 → 한국어 라벨(화면 표시 전용). */
export const SOAR_ACTION_LABEL: Record<SoarAction, string> = {
  block_ip: 'IP 차단',
  isolate_subnet: '서브넷 격리',
  revoke_credentials: '자격 증명 폐기',
  notify_telegram: 'Telegram 알림',
  create_ticket: '티켓 생성',
};

export function soarActionLabel(action: SoarAction): string {
  return SOAR_ACTION_LABEL[action] ?? action;
}

export function isSoarAction(value: unknown): value is SoarAction {
  return typeof value === 'string' && (SOAR_ACTIONS as readonly string[]).includes(value);
}

/**
 * 타깃 사전 검증 — 서버 규칙과 동일:
 * - block_ip: IP 또는 CIDR
 * - isolate_subnet: CIDR만
 * - 나머지: 1~256자 자유 텍스트
 * @returns 오류 메시지(검증 실패) 또는 null(통과)
 */
export function validateSoarTarget(action: SoarAction, targetRaw: string): string | null {
  const target = targetRaw.trim();
  if (target.length < 1 || target.length > 256) {
    return 'target은 1~256자여야 합니다.';
  }
  if (action === 'block_ip') {
    return isValidIpOrCidr(target) ? null : 'IP 또는 CIDR 형식이 아닙니다(예: 203.0.113.10).';
  }
  if (action === 'isolate_subnet') {
    return isValidCidr(target) ? null : 'CIDR 형식이 아닙니다(예: 10.0.0.0/24).';
  }
  return null;
}

function isValidPrefix(prefix: string, ipVersion: number): boolean {
  if (!/^\d{1,3}$/.test(prefix)) return false;
  const max = ipVersion === 6 ? 128 : 32;
  const value = Number(prefix);
  return value >= 0 && value <= max;
}

/**
 * 브라우저용 IPv4 검증 — 서버(node:net isIP)와 동일한 판별 기준을 순수 TS로 미러링한다.
 * 선행 0('010')은 8진수 혼동 가능성으로 거부한다(libuv와 동일 동작).
 */
function isIPv4(address: string): boolean {
  const parts = address.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    if (Number(part) > 255) return false;
  }
  return true;
}

/**
 * 브라우저용 IPv6 검증 — '::' 압축과 말단 임베디드 IPv4(::ffff:1.2.3.4)를 지원한다.
 * 서버(node:net isIP)가 최종 판단권이며, 이 함수는 UI 사전 검사 전용이다.
 */
function isIPv6(address: string): boolean {
  let value = address;
  // 임베디드 IPv4는 마지막 그룹에서만 허용 — 2개 16진수 그룹으로 치환한다.
  const lastColon = value.lastIndexOf(':');
  if (lastColon !== -1 && value.slice(lastColon + 1).includes('.')) {
    const octets = value.slice(lastColon + 1).split('.');
    if (!isIPv4(value.slice(lastColon + 1))) return false;
    const hi = ((Number(octets[0]) << 8) | Number(octets[1])) & 0xffff;
    const lo = ((Number(octets[2]) << 8) | Number(octets[3])) & 0xffff;
    const hex = hi.toString(16).padStart(4, '0') + lo.toString(16).padStart(4, '0');
    value = `${value.slice(0, lastColon + 1)}${hex.slice(0, 2)}:${hex.slice(2)}`;
  }
  const sides = value.split('::');
  if (sides.length > 2) return false;
  const parseSide = (side: string): string[] | null => {
    if (side === '') return [];
    const groups = side.split(':');
    for (const group of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    }
    return groups;
  };
  if (sides.length === 2) {
    const head = parseSide(sides[0]);
    const tail = parseSide(sides[1]);
    if (!head || !tail) return false;
    // '::'는 최소 1개 그룹을 대체해야 하므로 양쪽 합은 7 이하여야 한다.
    return head.length + tail.length <= 7;
  }
  const groups = parseSide(sides[0]);
  return groups !== null && groups.length === 8;
}

function ipVersionOf(address: string): 0 | 4 | 6 {
  if (isIPv4(address)) return 4;
  if (isIPv6(address)) return 6;
  return 0;
}

function isValidIpOrCidr(target: string): boolean {
  const parts = target.split('/');
  if (parts.length > 2) return false;
  const version = ipVersionOf(parts[0] as string);
  if (version === 0) return false;
  if (parts.length === 1) return true;
  return isValidPrefix(parts[1] as string, version);
}

function isValidCidr(target: string): boolean {
  const parts = target.split('/');
  if (parts.length !== 2) return false;
  const version = ipVersionOf(parts[0] as string);
  if (version === 0) return false;
  return isValidPrefix(parts[1] as string, version);
}

/**
 * 실행 기록 방어적 파싱 — 서버가 보낸 JSON에서 계약 필드만 추출한다.
 * action이 허용목록에 없거나 필수 문자열이 비어 있으면 null(폐기).
 */
function parseSoarExecutionRecord(value: unknown): SoarExecutionRecord | null {
  if (typeof value !== 'object' || value === null) return null;
  const candidate = value as Record<string, unknown>;
  if (!isSoarAction(candidate.action)) return null;
  const str = (field: string): string => (typeof candidate[field] === 'string' ? (candidate[field] as string) : '');
  const executionId = str('executionId');
  const target = str('target');
  if (!executionId || !target) return null;
  const connectorStatus = str('connectorStatus');
  return {
    executionId,
    action: candidate.action,
    target,
    detectionId: str('detectionId'),
    note: str('note'),
    status: str('status') === 'failed' ? ('failed' as SoarExecutionStatus) : ('executed' as SoarExecutionStatus),
    connectorStatus:
      connectorStatus === 'sent' || connectorStatus === 'failed'
        ? (connectorStatus as SoarConnectorStatus)
        : ('pending' as SoarConnectorStatus),
    approvedBy: str('approvedBy'),
    executedAt: str('executedAt'),
  };
}

/** SOAR 액션 실행 — 승인(approved: true) 게이트를 통과한 요청만 서버에서 실행된다. */
export async function executeSoarAction(request: SoarExecuteRequest): Promise<SoarExecutionRecord> {
  const data = await secopsFetch<{ ok?: boolean; execution?: unknown }>('/api/v1/soar/execute', {
    method: 'POST',
    body: JSON.stringify(request),
  });
  const record = parseSoarExecutionRecord(data?.execution);
  if (!record) {
    throw new SecOpsApiError(502, 'SOAR 실행 응답 형식이 올바르지 않습니다.');
  }
  return record;
}

/** SOAR 실행 이력 조회 — 최근 실행부터 내림차순. */
export async function fetchSoarExecutions(limit = 20): Promise<SoarExecutionRecord[]> {
  const safeLimit = Math.max(1, Math.min(100, Math.floor(limit)));
  const data = await secopsFetch<{ executions?: unknown }>(`/api/v1/soar/executions?limit=${safeLimit}`);
  if (!Array.isArray(data?.executions)) return [];
  const records: SoarExecutionRecord[] = [];
  for (const item of data.executions) {
    const parsed = parseSoarExecutionRecord(item);
    if (parsed) records.push(parsed);
  }
  return records;
}