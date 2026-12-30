/**
 * [Phase 1] SOAR 실행 API 클라이언트 — POST /api/v1/soar/execute · GET /api/v1/soar/executions 래퍼.
 * [통합 파이프라인] 이중 승인(4-eyes) 요청 워크플로 — POST /api/v1/soar/requests
 * · approve-l1/approve-l2/reject · GET /api/v1/soar/requests 래퍼를 함께 제공한다.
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
  SoarRequestRecord,
  SoarRequestStatus,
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

// ---------------------------------------------------------------------------
// [통합 파이프라인] SOAR 이중 승인(4-eyes) 요청 클라이언트
// 상태 머신: PENDING_L1 →(L1 승인)→ PENDING_L2 →(L2 승인, 4-eyes 강제)→ EXECUTED
// ---------------------------------------------------------------------------

const SOAR_REQUEST_STATUSES: readonly SoarRequestStatus[] = [
  'PENDING_L1',
  'PENDING_L2',
  'EXECUTED',
  'REJECTED',
];

export function isSoarRequestStatus(value: unknown): value is SoarRequestStatus {
  return (
    typeof value === 'string' &&
    (SOAR_REQUEST_STATUSES as readonly string[]).includes(value)
  );
}

/** 상태 → 한국어 라벨(화면 표시 전용). */
export const SOAR_REQUEST_STATUS_LABEL: Record<SoarRequestStatus, string> = {
  PENDING_L1: '1차 승인 대기',
  PENDING_L2: '2차 승인 대기',
  EXECUTED: '실행 완료',
  REJECTED: '반려됨',
};

/**
 * 이중 승인 요청 레코드 방어적 파싱 — 서버 계약(requestId/action/status)이
 * 맞지 않으면 null(폐기). execution은 선택 필드로 재파싱한다.
 */
function parseSoarRequestRecord(value: unknown): SoarRequestRecord | null {
  if (typeof value !== 'object' || value === null) return null;
  const candidate = value as Record<string, unknown>;
  const str = (field: string): string =>
    typeof candidate[field] === 'string' ? (candidate[field] as string) : '';
  const requestId = str('requestId');
  if (!requestId || !isSoarAction(candidate.action) || !isSoarRequestStatus(candidate.status)) {
    return null;
  }
  const executionRaw = candidate.execution;
  const execution =
    executionRaw === null || executionRaw === undefined
      ? null
      : parseSoarExecutionRecord(executionRaw);
  const record: SoarRequestRecord = {
    requestId,
    action: candidate.action,
    target: str('target'),
    detectionId: str('detectionId'),
    note: str('note'),
    status: candidate.status,
    createdBy: str('createdBy'),
    createdAt: str('createdAt'),
    version: Number.isFinite(candidate.version) ? Math.max(1, Math.floor(Number(candidate.version))) : 1,
    firstApproverId: str('firstApproverId'),
    firstApproverEmail: str('firstApproverEmail'),
    l1ApprovedAt: str('l1ApprovedAt'),
    l2ApprovedAt: str('l2ApprovedAt'),
    execution,
    updatedAt: str('updatedAt'),
  };
  if (record.status === 'REJECTED') {
    record.rejectedBy = str('rejectedBy');
    record.rejectReason = str('rejectReason');
    record.rejectedAt = str('rejectedAt');
  }
  return record;
}

/** 이중 승인 요청 생성 — PENDING_L1로 대기열에 편입된다(실행은 아직 아님). */
export async function createSoarRequest(input: {
  action: SoarAction;
  target: string;
  detectionId?: string;
  note?: string;
}): Promise<SoarRequestRecord> {
  const data = await secopsFetch<{ ok?: boolean; request?: unknown }>('/api/v1/soar/requests', {
    method: 'POST',
    body: JSON.stringify({
      action: input.action,
      target: input.target,
      detectionId: input.detectionId ?? '',
      note: input.note ?? '',
    }),
  });
  const record = parseSoarRequestRecord(data?.request);
  if (!record) {
    throw new SecOpsApiError(502, 'SOAR 승인 요청 응답 형식이 올바르지 않습니다.');
  }
  return record;
}

/** 이중 승인 요청 대기열 조회 — updatedAt 내림차순(서버 정렬). */
export async function fetchSoarRequests(): Promise<SoarRequestRecord[]> {
  const data = await secopsFetch<{ requests?: unknown }>('/api/v1/soar/requests');
  if (!Array.isArray(data?.requests)) return [];
  const records: SoarRequestRecord[] = [];
  for (const item of data.requests) {
    const parsed = parseSoarRequestRecord(item);
    if (parsed) records.push(parsed);
  }
  return records;
}

/** L1(1차) 승인 — analyst/admin/responder. 실패 시 SecOpsApiError(서버 메시지 노출). */
export async function approveSoarRequestL1(requestId: string): Promise<SoarRequestRecord> {
  const data = await secopsFetch<{ ok?: boolean; request?: unknown }>(
    `/api/v1/soar/requests/${encodeURIComponent(requestId)}/approve-l1`,
    { method: 'POST' }
  );
  const record = parseSoarRequestRecord(data?.request);
  if (!record) {
    throw new SecOpsApiError(502, 'L1 승인 응답 형식이 올바르지 않습니다.');
  }
  return record;
}

/**
 * L2(2차) 승인 — admin/responder. 서버가 4-eyes를 강제한다:
 * L1 승인자와 동일인이면 403(SecOpsApiError로 노출).
 */
export async function approveSoarRequestL2(requestId: string): Promise<SoarRequestRecord> {
  const data = await secopsFetch<{ ok?: boolean; request?: unknown }>(
    `/api/v1/soar/requests/${encodeURIComponent(requestId)}/approve-l2`,
    { method: 'POST' }
  );
  const record = parseSoarRequestRecord(data?.request);
  if (!record) {
    throw new SecOpsApiError(502, 'L2 승인 응답 형식이 올바르지 않습니다.');
  }
  return record;
}

/** 승인 요청 반려 — PENDING_L1/PENDING_L2에서만 가능. */
export async function rejectSoarRequest(
  requestId: string,
  reason?: string
): Promise<SoarRequestRecord> {
  const data = await secopsFetch<{ ok?: boolean; request?: unknown }>(
    `/api/v1/soar/requests/${encodeURIComponent(requestId)}/reject`,
    { method: 'POST', body: JSON.stringify({ reason: reason ?? '' }) }
  );
  const record = parseSoarRequestRecord(data?.request);
  if (!record) {
    throw new SecOpsApiError(502, '반려 응답 형식이 올바르지 않습니다.');
  }
  return record;
}