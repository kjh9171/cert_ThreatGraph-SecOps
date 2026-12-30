/**
 * [Step 2] 이기종 로그 → NormalizedSecurityEvent(ECS/OCSF 지향) 정규화기.
 *
 * 파이프라인: 포맷 감지(formatDetector) → 포맷별 필드 추출 → 네트워크 튜플 보강
 * (src/lib/logParsing.ts의 extractNetworkTuple 재사용 — app.ts와 동일 소스,
 * 의존성 없는 파일이라 서버 import 그래프 규칙 준수) → 구조화 실패 시
 * Drain-lite 템플릿 그룹핑(raw_payload 해시) + parse_status='PARTIAL'.
 *
 * 정규화 원칙:
 * - source.ip가 비어 있으면 'Unknown'(표현 계층의 displaySrcIp과 호환되는 상수).
 * - event.timestamp는 ISO8601로 통일하되, 파싱 불가 시 원문 보존 + PARTIAL.
 * - 원문(event.raw)은 항상 보존 — 마스킹은 영속화 경계(PII masker)에서 수행.
 * - 이벤트 ID는 원문+수신시각+시퀀스 해시로 결정론적으로 생성한다(중복 라인 허용).
 */
import { stableHashHex } from '../../src/lib/killChain.ts';
import { assetIdFromNetwork, extractNetworkTuple } from '../../src/lib/logParsing.ts';
import type { LogFormat } from '../../src/types/security.ts';
import {
  detectLineFormat,
  detectLogFormat,
  parseCsvRows,
  parseLineFields,
} from './formatDetector.ts';

/** source.ip 미식별 시 채우는 상수 — 프론트 표시 계층과 동기화 유지. */
export const UNKNOWN_SOURCE_IP = 'Unknown';

export type ParseStatus = 'FULL' | 'PARTIAL';

export type EventOutcome = 'success' | 'failure' | 'unknown';

/**
 * 정규화된 보안 이벤트 — ECS(OCSF) 핵심 필드를 평탄화한 형태.
 * 주석의 도트 표기가 ECS 원본 필드명이다(event.timestamp, source.ip 등).
 */
export interface NormalizedSecurityEvent {
  /** 결정론적 이벤트 ID — `NEVT-` + 해시(원문|수신시각|시퀀스) */
  eventId: string;
  /** 적용된 포맷(지정 또는 감지) */
  format: LogFormat;
  /** FULL: 구조화 필드(타임스탬프/네트워크/사용자) 추출 성공, PARTIAL: 폴백+템플릿만 */
  parseStatus: ParseStatus;
  /** event.timestamp — ISO8601(파싱 불가 시 원문 보존) */
  timestamp: string;
  /** event.raw — 원문 로그 라인(마스킹은 영속화 경계에서) */
  raw: string;
  /** source.ip — 비어 있으면 'Unknown' */
  sourceIp: string;
  /** source.port — 0이면 미상 */
  sourcePort: number;
  /** destination.ip — 빈 문자열이면 미상 */
  destinationIp: string;
  /** destination.port — 0이면 미상 */
  destinationPort: number;
  /** user.name */
  userName: string;
  /** event.action — 규칙명/요청 메서드 등 */
  action: string;
  /** event.outcome — success | failure | unknown */
  outcome: EventOutcome;
  /** http.response.status_code — 3자리 숫자가 있을 때만 */
  httpStatusCode?: number;
  /** network.transport 이 추정된 경우의 프로토콜(proto/protocol/app/service) */
  protocol: string;
  /** 이벤트 메시지(message/short_message/request 등) */
  message: string;
  /** 목적지 자산 ID(assetIdFromNetwork 결과) */
  assetId: string;
  /** Drain-lite 템플릿 ID — PARTIAL 이벤트 그룹핑 키(전 이벤트에 대해 계산) */
  templateId: string;
  /** Drain-lite 템플릿 패턴 — 변수부가 마스킹된 와일드카드 형태 */
  templatePattern: string;
  /** 포맷 파서가 추출한 전체 원시 필드(소문자 키) */
  fields: Record<string, string>;
}

export interface NormalizeOptions {
  /** 송신자가 지정한 포맷 힌트. 'auto' 또는 미지정 시 콘텐츠로 감지. */
  format?: LogFormat;
  /** 확장자 폴백에 사용할 파일명(배치 감지용, 선택). */
  fileName?: string;
  /** 수신(ingest) 시각 ISO — 타임스탬프 폴백·ID 유일성 계산에 사용. */
  now?: string;
  /** 배치 내 순서(0부터) — 동일 원문 중복 라인의 ID 충돌 방지. */
  sequence?: number;
}

export interface NormalizedBatchResult {
  /** 정규화된 이벤트 목록(입력이 없으면 빈 배열) */
  events: NormalizedSecurityEvent[];
  /** 실제로 적용된 포맷(지정 포맷 우선, 없으면 감지) */
  format: LogFormat;
  /** 콘텐츠/확장자 감지 결과(참조용) */
  detectedFormat: LogFormat;
}

// ---------------------------------------------------------------------------
// 필드 별칭 — 클라이언트 logFormats.ts의 FIELD_ALIASES와 동기화
// ---------------------------------------------------------------------------

const TIMESTAMP_KEYS = [
  'timestamp', 'ts', 'time', 'datetime', 'date', 'eventtime', 'event_time',
  '@timestamp', 'event_created', 'eventcreated',
];

const MESSAGE_KEYS = [
  'msg', 'message', 'request', 'url', 'uri', 'query', 'event_message',
  'eventmessage', 'description', 'raw', 'log', 'short_message', 'full_message',
  'eventcategory', 'event_category', 'eventdescription', 'event_description', 'summary',
];

const USER_KEYS = [
  'user', 'username', 'user_name', 'user.name', 'suser', 'cs-username',
  'cs_www', 'account', 'account_name', 'logon_account', 'target_user_name',
  'targetusername', 'auth_user', 'ruser', 'userid', 'user_id', 'login', 'name',
];

const ACTION_KEYS = ['action', 'event_action', 'cs1', 'cs1_label', 'name', 'rule', 'signature'];

/** 명시적 outcome 필드 — 값이 success/failure면 추론보다 우선한다. */
const OUTCOME_KEYS = ['outcome', 'event_outcome', 'event.outcome'];

/**
 * 필드 기반 IP/포트 폴백 키 — src/lib/logParsing.ts의 SRC_KEYS/DST_KEYS와 동일한
 * 목록을 쓴다. 텍스트 휴리스틱(tuple)이 실패한 경우에만 보강용으로 사용한다.
 */
const SRC_IP_FALLBACK_KEYS = [
  'src_ip', 'source_ip', 'sourceip', 'src', 'saddr', 'client_ip', 'clientip',
  'c_ip', 'remote_addr', 'remote_ip',
];
const DST_IP_FALLBACK_KEYS = [
  'dst_ip', 'destination_ip', 'destinationip', 'dst', 'daddr', 'server_ip',
  'serverip', 's_ip', 'host_ip', 'target_ip',
];
const SRC_PORT_FALLBACK_KEYS = ['spt', 'src_port', 'source_port', 'sport', 'sourceport'];
const DST_PORT_FALLBACK_KEYS = ['dpt', 'dst_port', 'destination_port', 'dport', 'dstport', 'port'];

const STATUS_KEYS = [
  'status', 'status_code', 'http_status', 'http_response_code', 'response',
  'sc_status', 'sstatus',
];

const PROTOCOL_KEYS = ['proto', 'protocol', 'app', 'application', 'service'];

const HTTP_METHOD_RE = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT)\b/i;

const FAILURE_RE = /\b(denied|blocked|fail(?:ed|ure)?|reject(?:ed)?|invalid|error|unauthorized|forbidden|malware|attack)\b/i;
const SUCCESS_RE = /\b(allowed|accepted|success(?:ful)?|pass(?:ed)?|grant(?:ed)?|permitted)\b/i;

function pickField(record: Record<string, string>, keys: string[]): string {
  for (const key of keys) {
    const value = record[key];
    if (value !== undefined && value.trim() !== '') return value.trim();
  }
  return '';
}

// ---------------------------------------------------------------------------
// 타임스탬프 정규화
// ---------------------------------------------------------------------------

const RFC3164_MONTHS: Record<string, number> = {
  Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5,
  Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11,
};

/**
 * 타임스탬프 문자열을 ISO8601로 정규화한다.
 * - epoch 초(10자리)/밀리초(13자리) → ISO
 * - RFC3164("Dec 30 12:00:00", 연도 없음) → 현재 연도 보정(UTC 가정)
 * - ISO 등 Date 파싱 가능 → ISO
 * - 그 외 → 원문 보존 + valid=false(호출 측에서 PARTIAL 처리)
 */
export function normalizeTimestampValue(
  value: string,
  nowIso: string
): { timestamp: string; valid: boolean } {
  const trimmed = value.trim();
  if (!trimmed) return { timestamp: nowIso, valid: false };

  if (/^\d{10}$/.test(trimmed)) {
    const date = new Date(Number(trimmed) * 1000);
    if (!Number.isNaN(date.getTime())) return { timestamp: date.toISOString(), valid: true };
  }
  if (/^\d{13}$/.test(trimmed)) {
    const date = new Date(Number(trimmed));
    if (!Number.isNaN(date.getTime())) return { timestamp: date.toISOString(), valid: true };
  }

  const rfc3164 = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$/.exec(trimmed);
  if (rfc3164) {
    const month = RFC3164_MONTHS[rfc3164[1]];
    if (month !== undefined) {
      const year = new Date(nowIso).getUTCFullYear();
      const date = new Date(Date.UTC(
        year, month, Number(rfc3164[2]),
        Number(rfc3164[3]), Number(rfc3164[4]), Number(rfc3164[5])
      ));
      if (!Number.isNaN(date.getTime())) return { timestamp: date.toISOString(), valid: true };
    }
  }

  // CLF(Common Log Format): "30/Dec/2026:08:50:11 +0000" — 오프셋 보정 후 UTC ISO로.
  const clf = /^(\d{1,2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-]\d{4}))?$/.exec(trimmed);
  if (clf) {
    const month = RFC3164_MONTHS[clf[2]];
    if (month !== undefined) {
      let date = new Date(Date.UTC(
        Number(clf[3]), month, Number(clf[1]),
        Number(clf[4]), Number(clf[5]), Number(clf[6])
      ));
      if (!Number.isNaN(date.getTime()) && clf[7]) {
        // "+0900"은 UTC+9h를 의미 → UTC 환산을 위해 오프셋을 뺀다.
        const sign = clf[7][0] === '-' ? -1 : 1;
        const offsetMinutes =
          sign * (Number(clf[7].slice(1, 3)) * 60 + Number(clf[7].slice(3, 5)));
        date = new Date(date.getTime() - offsetMinutes * 60_000);
      }
      if (!Number.isNaN(date.getTime())) return { timestamp: date.toISOString(), valid: true };
    }
  }

  const parsed = new Date(trimmed);
  if (!Number.isNaN(parsed.getTime())) return { timestamp: parsed.toISOString(), valid: true };

  return { timestamp: trimmed, valid: false };
}

// ---------------------------------------------------------------------------
// Drain-lite 템플릿 그룹핑
// ---------------------------------------------------------------------------

export interface DrainTemplate {
  /** 템플릿 해시 ID — 같은 패턴의 로그를 그룹핑하는 키 */
  templateId: string;
  /** 변수부(IP/HEX/UUID/숫자/따옴표 문자열)가 마스킹된 패턴 */
  pattern: string;
}

/**
 * Drain-lite: 원문을 토큰화하되 가변부(IP·MAC·UUID·긴 HEX·숫자·따옴표 문자열)를
 * 와일드카드 마스킹한 뒤, 마스킹 패턴의 해시로 템플릿 ID를 만든다.
 * 구조화 파싱에 실패한 이벤트의 사후 그룹핑(포맷 미스 통계·유사 이벤트 클러스터링)에 사용한다.
 */
export function buildDrainTemplate(line: string): DrainTemplate {
  const pattern = line
    .trim()
    .replace(/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g, '<UUID>')
    .replace(/\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b/g, '<MAC>')
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, '<IP>')
    .replace(/"[^"]*"/g, '<STR>')
    .replace(/'[^']*'/g, '<STR>')
    .replace(/\b[0-9a-fA-F]{12,}\b/g, '<HEX>')
    .replace(/\b\d{1,5}\b/g, '<NUM>')
    .split(/\s+/)
    .filter(Boolean)
    .join(' ');
  return {
    templateId: `TPL-${stableHashHex(pattern).slice(0, 12).toUpperCase()}`,
    pattern,
  };
}

// ---------------------------------------------------------------------------
// outcome/action 추론
// ---------------------------------------------------------------------------

function inferOutcome(text: string): EventOutcome {
  // 실패 신호를 먼저 검사한다("failed to allow" 같은 혼합 문장에서 실패가 우세).
  if (FAILURE_RE.test(text)) return 'failure';
  if (SUCCESS_RE.test(text)) return 'success';
  return 'unknown';
}

const FIRST_IPV4_RE = /\b\d{1,3}(?:\.\d{1,3}){3}\b/;

function firstIpv4(value: string): string {
  return FIRST_IPV4_RE.exec(value)?.[0] ?? '';
}

function parsePortValue(value: string): number {
  const match = /\b(\d{1,5})\b/.exec(value);
  if (!match) return 0;
  const port = Number(match[1]);
  return port >= 1 && port <= 65535 ? port : 0;
}

// ---------------------------------------------------------------------------
// 코어 정규화 — 필드 맵 + 원문 → NormalizedSecurityEvent
// ---------------------------------------------------------------------------

function normalizeRecord(
  record: Record<string, string>,
  rawLine: string,
  format: LogFormat,
  options: NormalizeOptions
): NormalizedSecurityEvent {
  const now = options.now ?? new Date().toISOString();
  const line = rawLine.trim();

  // 네트워크 튜플은 원문 전체에서 추출한다(포맷 무관 — 필드명/화살표/from 표기 모두 커버).
  const tuple = extractNetworkTuple(line);

  // 필드 기반 보강 — 텍스트 휴리스틱이 실패한 경우에만 채운다(CSV 행, 중첩 JSON 등).
  const sourceIp = tuple.srcIp || firstIpv4(pickField(record, SRC_IP_FALLBACK_KEYS));
  const destinationIp = tuple.dstIp || firstIpv4(pickField(record, DST_IP_FALLBACK_KEYS));
  const sourcePort = tuple.srcPort || parsePortValue(pickField(record, SRC_PORT_FALLBACK_KEYS));
  const destinationPort =
    tuple.dstPort || parsePortValue(pickField(record, DST_PORT_FALLBACK_KEYS));

  const timestampRaw = pickField(record, TIMESTAMP_KEYS);
  const { timestamp, valid: timestampValid } = normalizeTimestampValue(timestampRaw, now);

  const message = pickField(record, MESSAGE_KEYS);
  const userName = pickField(record, USER_KEYS);

  let action = pickField(record, ACTION_KEYS);
  if (!action && format === 'clf' && message) {
    // CLF request("GET /path ...")에서 메서드를 event.action으로 승격.
    const method = HTTP_METHOD_RE.exec(message);
    if (method) action = method[1].toUpperCase();
  }

  const statusRaw = pickField(record, STATUS_KEYS);
  const httpStatusCode = /^\d{3}$/.test(statusRaw) ? Number(statusRaw) : undefined;

  const protocol = pickField(record, PROTOCOL_KEYS);
  // 명시적 outcome 필드가 있으면 우선, 없으면 action+message 키워드로 추론한다.
  const explicitOutcome = pickField(record, OUTCOME_KEYS).toLowerCase();
  const outcome: EventOutcome =
    explicitOutcome === 'success' || explicitOutcome === 'failure'
      ? explicitOutcome
      : inferOutcome(`${action} ${message}`);
  const template = buildDrainTemplate(line);

  // 구조화 성공 기준: 유효 타임스탬프 또는 네트워크 튜플 또는 사용자명 중 하나 이상.
  const structured =
    timestampValid || Boolean(sourceIp) || Boolean(destinationIp) || Boolean(userName);
  const parseStatus: ParseStatus = structured ? 'FULL' : 'PARTIAL';

  // ID 유일성: 동일 원문이 배치에 반복돼도(반복 로그인 실패 등) 시퀀스+수신시각으로 분리.
  const eventId = `NEVT-${stableHashHex(`${line}|${now}|${options.sequence ?? 0}`).slice(0, 12).toUpperCase()}`;

  return {
    eventId,
    format,
    parseStatus,
    timestamp,
    raw: line,
    sourceIp: sourceIp || UNKNOWN_SOURCE_IP,
    sourcePort,
    destinationIp,
    destinationPort,
    userName,
    action,
    outcome,
    ...(httpStatusCode !== undefined ? { httpStatusCode } : {}),
    protocol,
    message,
    assetId: assetIdFromNetwork(tuple.dstIp, tuple.hostname),
    templateId: template.templateId,
    templatePattern: template.pattern,
    fields: record,
  };
}

// ---------------------------------------------------------------------------
// 공개 API — 라인 단위 / 배치 단위
// ---------------------------------------------------------------------------

/**
 * 로그 1줄을 정규화한다. 포맷이 지정되지 않았거나 'auto'면 라인 콘텐츠로 감지.
 * CSV 한 라인을 단독으로 넣으면 헤더가 없으므로 PARTIAL(템플릿만)로 처리된다.
 */
export function normalizeLine(
  rawLine: string,
  options: NormalizeOptions = {}
): NormalizedSecurityEvent {
  const line = (rawLine ?? '').trim();
  const requested = options.format ?? 'auto';
  const format: LogFormat = requested !== 'auto' ? requested : detectLineFormat(line);
  const record = parseLineFields(line, format);
  return normalizeRecord(record, line, format, options);
}

/**
 * 배치 텍스트(JSON 배열/NDJSON/CSV/라인 혼합)를 정규화한다.
 * server/app.ts의 parseFormatLines 분기 규칙을 미러링하되, 라인을 문자열로
 * 뭉개지 않고 구조화 필드를 유지한 채 NormalizedSecurityEvent로 변환한다.
 */
export function normalizeBatch(
  text: string,
  options: NormalizeOptions = {}
): NormalizedBatchResult {
  const trimmed = (text ?? '').trim();
  const now = options.now ?? new Date().toISOString();
  const detectedFormat = detectLogFormat(options.fileName ?? '', trimmed);
  const requested = options.format ?? 'auto';
  const format: LogFormat = requested !== 'auto' ? requested : detectedFormat;

  const lines = trimmed.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (lines.length === 0) {
    return { events: [], format, detectedFormat };
  }

  const events: NormalizedSecurityEvent[] = [];
  const jsonLike =
    format === 'json' ||
    format === 'gelf' ||
    (format === 'auto' && (trimmed.startsWith('[') || trimmed.startsWith('{')));

  // 1) JSON 배열 — 항목별 문자열/객체 정규화
  if (jsonLike && trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        parsed.forEach((item, index) => {
          if (typeof item === 'string') {
            if (!item.trim()) return;
            // 문자열 항목은 내장 포맷(CEF 등)일 수 있어 라인 감지에 맡긴다.
            events.push(normalizeLine(item, { ...options, now, sequence: index }));
          } else if (item !== null && typeof item === 'object') {
            const raw = JSON.stringify(item);
            events.push(
              normalizeRecord(parseLineFields(raw, 'json'), raw, 'json', {
                ...options,
                now,
                sequence: index,
              })
            );
          }
        });
        return { events, format, detectedFormat };
      }
    } catch {
      // 배열 파싱 실패 시 라인 단위 폴백.
    }
  }

  // 2) CSV — 헤더 기준 행 단위 정규화
  if (format === 'csv') {
    const { rows } = parseCsvRows(trimmed.split(/\r?\n/));
    rows.forEach((row, index) => {
      events.push(
        normalizeRecord(row.fields, row.raw, 'csv', { ...options, now, sequence: index })
      );
    });
    return { events, format, detectedFormat };
  }

  // 3) 라인 단위(NDJSON/Syslog/CEF/LEEF/CLF/WELF/KV/혼합)
  lines.forEach((line, index) => {
    // 지정 포맷이 있으면 적용, 'auto'면 normalizeLine이 라인별로 재추론한다.
    events.push(normalizeLine(line, { ...options, now, sequence: index }));
  });

  return { events, format, detectedFormat };
}