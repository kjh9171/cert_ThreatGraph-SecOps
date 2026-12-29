import type { LogFormat } from '../types/security';

export const LOG_FORMAT_OPTIONS: Array<{ value: LogFormat; label: string }> = [
  { value: 'auto', label: '자동 감지' },
  { value: 'syslog', label: 'Syslog (RFC5424/3164)' },
  { value: 'cef', label: 'CEF (보안장비/ArcSight)' },
  { value: 'leef', label: 'LEEF (QRadar)' },
  { value: 'json', label: 'JSON / NDJSON' },
  { value: 'csv', label: 'CSV' },
  { value: 'clf', label: 'CLF (웹서버 Access)' },
  { value: 'welf', label: 'WELF (Windows Event)' },
  { value: 'gelf', label: 'GELF (Graylog)' },
  { value: 'kv', label: 'Key=Value' },
];

export const LOG_FILE_ACCEPT =
  '.log,.txt,.json,.ndjson,.csv,.cef,.leef,.clf,.welf,.gelf,.kv';

/**
 * 브라우저에서 한 번에 읽을 로그 파일 최대 크기(약 1.5MB).
 * Express JSON body 제한(2MB) 안에서 안전하게 전송하기 위한 값이다.
 */
export const MAX_LOG_FILE_BYTES = 1_500_000;

// ---------------------------------------------------------------------------
// 포맷 감지 (콘텐츠 시그니처 우선, 확장자 폴백)
// ---------------------------------------------------------------------------

/** 라인의 key=value 토큰 수를 셉니다(따옴표 안의 `=`까지 포함하는 단순 카운트). */
function countKvTokens(line: string): number {
  return (line.match(/[A-Za-z_][A-Za-z0-9_.]*\s*=/g) ?? []).length;
}

function countCommas(line: string): number {
  let count = 0;
  for (const ch of line) if (ch === ',') count += 1;
  return count;
}

/** GELF는 version + short_message를 담은 JSON 한 줄입니다. */
function isGelfLine(line: string): boolean {
  if (!line.startsWith('{')) return false;
  try {
    const parsed: unknown = JSON.parse(line);
    if (typeof parsed !== 'object' || parsed === null) return false;
    const obj = parsed as Record<string, unknown>;
    return obj.version !== undefined && obj.short_message !== undefined;
  } catch {
    return false;
  }
}

/**
 * 파일명과 본문을 기준으로 로그 포맷을 추정한다.
 * 1) 콘텐츠 시그니처 우선: CEF/LEEF/GELF/JSON/Syslog/WELF(강한 시그니처) → CLF/CSV/KV(첫 줄 휴리스틱)
 * 2) 확장자 폴백: .cef/.leef/.gelf/.clf/.welf/.evt/.kv/.json/.ndjson/.csv
 * 3) 둘 다 실패하면 'auto'(서버가 라인별로 재추론).
 * WELF는 Key=Value보다 먼저 검사한다(WELF 이벤트 라인은 KV 토큰을 3개 이상 포함하므로).
 */
export function detectLogFormat(fileName: string, text: string): LogFormat {
  const firstLine = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);

  if (firstLine) {
    if (/^CEF:\d+\|/.test(firstLine)) return 'cef';
    if (/^LEEF:\d/.test(firstLine)) return 'leef';
    if (isGelfLine(firstLine)) return 'gelf';
    if (firstLine.startsWith('{')) return 'json';
    if (/^<\d{1,3}>/.test(firstLine)) return 'syslog';
    if (/^[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}\s/.test(firstLine)) return 'syslog';
    if (/\bEventID\s*=/i.test(firstLine) || /\bid\s*=\s*firewall\b/i.test(firstLine)) return 'welf';
    if (/^\d{1,3}(\.\d{1,3}){3}\s+\S+\s+\S+\s+\[/.test(firstLine)) return 'clf';
    if (countCommas(firstLine) >= 2 && countKvTokens(firstLine) < 2) return 'csv';
    if (countKvTokens(firstLine) >= 3) return 'kv';
  }

  // 확장자 폴백
  const ext = fileName.split('.').pop()?.toLowerCase();
  if (ext === 'json' || ext === 'ndjson') return 'json';
  if (ext === 'csv') return 'csv';
  if (ext === 'cef') return 'cef';
  if (ext === 'leef') return 'leef';
  if (ext === 'gelf') return 'gelf';
  if (ext === 'clf') return 'clf';
  if (ext === 'welf' || ext === 'evt') return 'welf';
  if (ext === 'kv') return 'kv';

  return 'auto';
}

// ---------------------------------------------------------------------------
// 샘플 파싱 미리보기 (업로드 직후 "감지된 포맷 + 첫 줄 필드 추출" 표시용)
// ---------------------------------------------------------------------------

export interface ParsedSampleField {
  /** 정규화 필드 키(timestamp/srcIp/... ) */
  key: string;
  /** 화면 표기 라벨(국문) */
  label: string;
  value: string;
}

export interface LogSamplePreview {
  format: LogFormat;
  fields: ParsedSampleField[];
  rawLine: string;
}

const FIELD_LABELS: Record<string, string> = {
  timestamp: '타임스탬프',
  srcIp: '출발지 IP',
  srcPort: '출발지 포트',
  dstIp: '목적지 IP',
  dstPort: '목적지 포트',
  protocol: '프로토콜',
  message: '메시지 / 요청',
};

const FIELD_ORDER = ['timestamp', 'srcIp', 'srcPort', 'dstIp', 'dstPort', 'protocol', 'message'] as const;

const FIELD_ALIASES: Record<(typeof FIELD_ORDER)[number], string[]> = {
  timestamp: [
    'timestamp', 'ts', 'time', 'datetime', 'date', 'eventtime', 'event_time',
    '@timestamp', 'event_created', 'eventcreated',
  ],
  srcIp: [
    'src', 'srcip', 'src_ip', 'source', 'sourceip', 'source_ip', 'client',
    'clientip', 'client_ip', 'cip', 'c_ip', 'sip', 'remote_addr', 'remote_ip',
    'http_x_forwarded_for', 'xff', 'orig_ip', 'sender',
  ],
  dstIp: [
    'dst', 'dstip', 'dst_ip', 'destination', 'dest', 'destip', 'destination_ip',
    'target', 'targetip', 'target_ip', 'server', 'serverip', 'server_ip',
    'dhost', 'rhost',
  ],
  srcPort: ['sport', 'srcport', 'src_port', 'sourceport', 'clientport', 'client_port', 'spt'],
  dstPort: [
    'dport', 'dstport', 'dst_port', 'dpt', 'destinationport', 'destport',
    'destination_port', 'port',
  ],
  protocol: ['proto', 'protocol', 'app', 'application', 'service'],
  message: [
    'msg', 'message', 'request', 'url', 'uri', 'query', 'event_message',
    'eventmessage', 'description', 'raw', 'log', 'short_message', 'full_message',
  ],
};

/** 따옴표를 포함한 key=value를 인식하는 파서. (예: msg="a b", request=GET /x?q=1) */
function parseKvString(text: string): Record<string, string> {
  const pairs: Record<string, string> = {};
  const regex = /([A-Za-z0-9_][A-Za-z0-9_.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|(\S*))/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(text)) !== null) {
    const key = match[1].toLowerCase();
    const value = match[2] ?? match[3] ?? match[4] ?? '';
    pairs[key] = value;
  }
  return pairs;
}

/** `key=...`(따옴표 없이 줄 끝까지) 값을 회수한다. CEF request= 같은 잘린 값 보완용. */
function extractTailValue(text: string, key: string): string | undefined {
  const match = new RegExp(`(?:^|\\s)${key}\\s*=\\s*(.*)$`, 'i').exec(text);
  return match ? match[1].trim() : undefined;
}

function parseKvLine(line: string): Record<string, string> {
  const pairs = parseKvString(line);
  // 따옴표 없이 줄 끝까지 이어지는 값(예: CEF request=GET /search?q=1 ...)을
  // 회수해 잘린 메시지를 보완한다. 이미 따옴표로 감싼 값이 회수되면 quotes를 벗긴다.
  for (const key of ['request', 'msg', 'message', 'url', 'query', 'event_message']) {
    const tail = extractTailValue(line, key);
    if (!tail) continue;
    const quoted = /^"(.*)"$/.exec(tail);
    pairs[key] = quoted ? quoted[1] : tail;
  }
  return pairs;
}

function parseCefLine(line: string): Record<string, string> {
  // CEF:version|vendor|product|version|eventId|name|severity|extensions
  const parts = line.split('|');
  const extension = parts.slice(7).join('|');
  return parseKvLine(extension);
}

function parseLeefLine(line: string): Record<string, string> {
  // LEEF:version|vendor|product|eventCategory|eventId|severity|extensions(\t 구분)
  const parts = line.split('|');
  const extension = parts.slice(6).join('|').replace(/\t/g, ' ');
  return parseKvLine(extension);
}

function parseJsonLine(line: string): Record<string, string> {
  try {
    const parsed: unknown = JSON.parse(line);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return {};
    const pairs: Record<string, string> = {};
    const walk = (obj: Record<string, unknown>, depth: number): void => {
      for (const [rawKey, value] of Object.entries(obj)) {
        const key = rawKey.toLowerCase();
        if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
          if (pairs[key] === undefined) pairs[key] = String(value);
        } else if (value !== null && typeof value === 'object' && depth < 2 && !Array.isArray(value)) {
          walk(value as Record<string, unknown>, depth + 1);
        }
      }
    };
    walk(parsed as Record<string, unknown>, 0);
    return pairs;
  } catch {
    return {};
  }
}

/** 따옴표를 인식하는 한 줄 CSV 파서. */
function parseCsvLine(line: string): string[] {
  const cells: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let index = 0; index < line.length; index += 1) {
    const ch = line[index];
    if (inQuotes) {
      if (ch === '"') {
        if (line[index + 1] === '"') {
          current += '"';
          index += 1;
        } else {
          inQuotes = false;
        }
      } else {
        current += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      cells.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  cells.push(current);
  return cells.map((cell) => cell.trim());
}

function parseCsvFirstRow(lines: string[]): Record<string, string> {
  const nonEmpty = lines.map((line) => line.trim()).filter((line) => line.length > 0);
  if (nonEmpty.length === 0) return {};
  const header = parseCsvLine(nonEmpty[0]);
  const dataLine = nonEmpty.find((line, index) => index > 0 && countCommas(line) >= 1);
  if (!dataLine) return {};
  const cells = parseCsvLine(dataLine);
  const pairs: Record<string, string> = {};
  header.forEach((name, index) => {
    const key = name.toLowerCase().replace(/^"|"$/g, '');
    const value = cells[index];
    if (value !== undefined && pairs[key] === undefined) pairs[key] = value;
  });
  return pairs;
}

function parseClfLine(line: string): Record<string, string> {
  // ip ident user [time] "request" status bytes
  const match = /^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]*)"(?:\s+(\d{3}))?/.exec(line);
  if (!match) return {};
  const pairs: Record<string, string> = {
    src: match[1],
    timestamp: match[4],
    request: match[5],
  };
  const protocol = /\s(HTTP\/\d\.\d)\s*$/.exec(match[5]);
  if (protocol) pairs.protocol = protocol[1];
  return pairs;
}

function parseSyslogLine(line: string): Record<string, string> {
  const withoutPriority = line.replace(/^<\d{1,3}>\s*/, '').trim();
  const pairs: Record<string, string> = {};
  let rest = withoutPriority;
  const iso = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+([\s\S]*)$/.exec(rest);
  const rfc3164 = /^([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+([\s\S]*)$/.exec(rest);
  if (iso) {
    pairs.timestamp = iso[1];
    rest = iso[2];
  } else if (rfc3164) {
    pairs.timestamp = rfc3164[1];
    rest = rfc3164[2];
  }
  const ips = rest.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g);
  if (ips && ips.length > 0) pairs.src = ips[0];
  pairs.message = rest;
  return pairs;
}

function parseAutoLine(line: string): Record<string, string> {
  if (line.startsWith('{')) return parseJsonLine(line);
  if (countKvTokens(line) >= 2) return parseKvLine(line);
  // 헤더 없이 쉼표로만 구분된 줄은 필드명을 알 수 없어 원문 메시지 처리한다.
  return { message: line };
}

function normalizeTimestampValue(value: string): string {
  // GELF의 epoch 초/밀리초를 ISO로 변환해 미리보기 가독성을 높인다.
  if (/^\d{10}$/.test(value)) return new Date(Number(value) * 1000).toISOString();
  if (/^\d{13}$/.test(value)) return new Date(Number(value)).toISOString();
  return value;
}

function normalizeFields(raw: Record<string, string>): ParsedSampleField[] {
  const fields: ParsedSampleField[] = [];
  const usedAliases = new Set<string>();
  for (const key of FIELD_ORDER) {
    for (const alias of FIELD_ALIASES[key]) {
      const value = raw[alias];
      if (value === undefined || value.trim() === '' || usedAliases.has(alias)) continue;
      usedAliases.add(alias);
      fields.push({
        key,
        label: FIELD_LABELS[key],
        value: key === 'timestamp' ? normalizeTimestampValue(value.trim()) : value.trim(),
      });
      break;
    }
  }
  return fields;
}

/**
 * 업로드한 로그의 첫 유효 줄을 감지된 포맷에 맞춰 파싱한 필드 미리보기를 반환한다.
 * 유효 줄이 없으면 null.
 */
export function parseLogSample(fileName: string, text: string): LogSamplePreview | null {
  const firstLine = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);
  if (!firstLine) return null;
  const format = detectLogFormat(fileName, text);
  let raw: Record<string, string>;
  switch (format) {
    case 'cef':
      raw = parseCefLine(firstLine);
      break;
    case 'leef':
      raw = parseLeefLine(firstLine);
      break;
    case 'json':
    case 'gelf':
      raw = parseJsonLine(firstLine);
      break;
    case 'csv':
      raw = parseCsvFirstRow(text.split(/\r?\n/));
      break;
    case 'clf':
      raw = parseClfLine(firstLine);
      break;
    case 'syslog':
      raw = parseSyslogLine(firstLine);
      break;
    case 'kv':
    case 'welf':
      raw = parseKvLine(firstLine);
      break;
    case 'auto':
      raw = parseAutoLine(firstLine);
      break;
  }
  return { format, fields: normalizeFields(raw), rawLine: firstLine };
}