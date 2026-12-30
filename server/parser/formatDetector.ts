/**
 * [Step 2] 서버 측 로그 포맷 감지 + 포맷별 라인 파서.
 *
 * 클라이언트 구현(src/lib/logFormats.ts)을 미러링한다. 해당 파일은 상대 타입
 * specifier에 명시적 확장자가 없어 서버 reachable import 그래프 감사
 * (tests/p6-serverless-esm.test.ts)를 위반하므로 서버에서 직접 import할 수
 * 없고, 감지 순서·파서 로직을 서버 측에 동일하게 재작업한다. 타입만은
 * 의존성이 없는 src/types/security.ts에서 import한다.
 *
 * 감지 우선순위(콘텐츠 시그니처 → 확장자 폴백 → 'auto'):
 *   CEF → LEEF → GELF → JSON → Syslog → WELF → CLF → CSV → KV
 * WELF를 KV보다 먼저 검사하는 이유: WELF 이벤트 라인은 KV 토큰을 3개 이상 포함.
 */
import type { LogFormat } from '../../src/types/security.ts';

// ---------------------------------------------------------------------------
// 휴리스틱 카운터
// ---------------------------------------------------------------------------

/** 라인의 key=value 토큰 수를 셉니다(따옴표 안의 `=`까지 포함하는 단순 카운트). */
export function countKvTokens(line: string): number {
  return (line.match(/[A-Za-z_][A-Za-z0-9_.]*\s*=/g) ?? []).length;
}

export function countCommas(line: string): number {
  let count = 0;
  for (const ch of line) if (ch === ',') count += 1;
  return count;
}

/** GELF는 version + short_message를 담은 JSON 한 줄입니다. */
export function isGelfLine(line: string): boolean {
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

// ---------------------------------------------------------------------------
// 포맷 감지
// ---------------------------------------------------------------------------

/**
 * 단일 라인 기준 콘텐츠 시그니처 감지(확신 시그니처가 없으면 'auto').
 * 배치 포맷이 'auto'인 혼합 로그에서 라인별 재추론에 사용한다.
 */
export function detectLineFormat(line: string): LogFormat {
  const trimmed = line.trim();
  if (!trimmed) return 'auto';
  if (/^CEF:\d+\|/.test(trimmed)) return 'cef';
  if (/^LEEF:\d/.test(trimmed)) return 'leef';
  if (isGelfLine(trimmed)) return 'gelf';
  if (trimmed.startsWith('{')) return 'json';
  if (/^<\d{1,3}>/.test(trimmed)) return 'syslog';
  if (/^[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}\s/.test(trimmed)) return 'syslog';
  if (/\bEventID\s*=/i.test(trimmed) || /\bid\s*=\s*firewall\b/i.test(trimmed)) return 'welf';
  if (/^\d{1,3}(\.\d{1,3}){3}\s+\S+\s+\S+\s+\[/.test(trimmed)) return 'clf';
  if (countCommas(trimmed) >= 2 && countKvTokens(trimmed) < 2) return 'csv';
  if (countKvTokens(trimmed) >= 3) return 'kv';
  return 'auto';
}

/**
 * 파일명과 본문을 기준으로 로그 포맷을 추정한다.
 * 1) 콘텐츠 시그니처 우선(첫 유효 줄): CEF/LEEF/GELF/JSON/Syslog/WELF(강한 시그니처) → CLF/CSV/KV(휴리스틱)
 * 2) 확장자 폴백: .cef/.leef/.gelf/.clf/.welf/.evt/.kv/.json/.ndjson/.csv
 * 3) 둘 다 실패하면 'auto'(라인별로 재추론).
 */
export function detectLogFormat(fileName: string, text: string): LogFormat {
  const firstLine = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);

  if (firstLine) {
    const detected = detectLineFormat(firstLine);
    if (detected !== 'auto') return detected;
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
// 포맷별 라인 파서 — 모두 소문자 키 Record<string, string>를 반환한다.
// ---------------------------------------------------------------------------

/** 따옴표를 포함한 key=value를 인식하는 파서. (예: msg="a b", request=GET /x?q=1) */
export function parseKvString(text: string): Record<string, string> {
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

export function parseKvLine(line: string): Record<string, string> {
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

export function parseCefLine(line: string): Record<string, string> {
  // CEF:version|vendor|product|version|eventId|name|severity|extensions
  const parts = line.split('|');
  const extension = parts.slice(7).join('|');
  return parseKvLine(extension);
}

export function parseLeefLine(line: string): Record<string, string> {
  // LEEF:version|vendor|product|eventCategory|eventId|severity|extensions(\t 구분)
  const parts = line.split('|');
  const extension = parts.slice(6).join('|').replace(/\t/g, ' ');
  return parseKvLine(extension);
}

export function parseJsonLine(line: string): Record<string, string> {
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
export function parseCsvLine(line: string): string[] {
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

/** CSV 한 행 = 원문(raw) + 헤더 기준 필드 맵. */
export interface CsvRow {
  /** 원문 라인(정규화의 네트워크 튜플 추출·원문 보존에 사용) */
  raw: string;
  /** 헤더(소문자) → 셀 값 */
  fields: Record<string, string>;
}

export interface CsvParseResult {
  header: string[];
  rows: CsvRow[];
}

/**
 * 헤더 + 데이터 행 CSV를 행 단위로 파싱한다.
 * 첫 행을 헤더로 간주하고, 쉼표를 포함하지 않는 후속 행·빈 행은 건너뛴다.
 */
export function parseCsvRows(lines: string[]): CsvParseResult {
  const nonEmpty = lines.map((line) => line.trim()).filter((line) => line.length > 0);
  if (nonEmpty.length === 0) return { header: [], rows: [] };
  const header = parseCsvLine(nonEmpty[0]).map((name) =>
    name.toLowerCase().replace(/^"|"$/g, '')
  );
  const rows: CsvRow[] = [];
  for (let index = 1; index < nonEmpty.length; index += 1) {
    const raw = nonEmpty[index];
    if (!raw.includes(',')) continue;
    const cells = parseCsvLine(raw);
    const fields: Record<string, string> = {};
    header.forEach((name, cellIndex) => {
      const value = cells[cellIndex];
      if (value !== undefined && fields[name] === undefined) fields[name] = value;
    });
    rows.push({ raw, fields });
  }
  return { header, rows };
}

export function parseClfLine(line: string): Record<string, string> {
  // ip ident user [time] "request" status bytes
  const match = /^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]*)"(?:\s+(\d{3}))?/.exec(line);
  if (!match) return {};
  const pairs: Record<string, string> = {
    src: match[1],
    timestamp: match[4],
    request: match[5],
  };
  // 클라이언트 미리보기 파서와의 동기화를 유지하되, 서버 정규화는
  // http.response.status_code가 필요하므로 3자리 status를 회수한다(클라이언트 대비 유일한 확장).
  if (match[6]) pairs.status = match[6];
  const protocol = /\s(HTTP\/\d\.\d)\s*$/.exec(match[5]);
  if (protocol) pairs.protocol = protocol[1];
  return pairs;
}

export function parseSyslogLine(line: string): Record<string, string> {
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

/**
 * WELF 전용: 멀티워드 값을 다음 `Key=` 토큰 또는 줄 끝까지 회수한다.
 * parseKvString의 따옴표 없는 값(\S*)은 공백에서 잘리므로
 * EventCategory="Logon Failure" 같은 값을 온전히 보존하지 못한다.
 */
function extractWelfValue(line: string, key: string): string | undefined {
  const match = new RegExp(
    `(?:^|\\s)${key}\\s*=\\s*(.+?)(?=\\s[A-Za-z_][A-Za-z0-9_.]*\\s*=|$)`,
    'i'
  ).exec(line);
  return match ? match[1].trim() : undefined;
}

/**
 * WELF(Windows Event) 라인 파서 — parseKvLine을 기준으로 다음을 보강한다(서버 전용 확장):
 * eventcategory/eventdescription/message/summary의 멀티워드 값을 완전 회수하고,
 * parseKvLine의 줄말미 회수(extractTailValue)가 삼킬 수 있는 뒤속 KV를 차단한다.
 */
export function parseWelfLine(line: string): Record<string, string> {
  const pairs = parseKvLine(line);
  for (const key of ['eventcategory', 'eventdescription', 'message', 'summary']) {
    const value = extractWelfValue(line, key);
    if (value) pairs[key] = value;
  }
  return pairs;
}

export function parseAutoLine(line: string): Record<string, string> {
  if (line.startsWith('{')) return parseJsonLine(line);
  if (countKvTokens(line) >= 2) return parseKvLine(line);
  // 헤더 없이 쉼표로만 구분된 줄은 필드명을 알 수 없어 원문 메시지 처리한다.
  return { message: line };
}

/**
 * 감지된 포맷에 맞춰 한 줄을 필드 맵으로 파싱한다.
 * 'csv'는 헤더가 필요하므로 라인 단위에서는 빈 맵을 반환한다(배치는 parseCsvRows 사용).
 */
export function parseLineFields(line: string, format: LogFormat): Record<string, string> {
  switch (format) {
    case 'cef':
      return parseCefLine(line);
    case 'leef':
      return parseLeefLine(line);
    case 'json':
    case 'gelf':
      return parseJsonLine(line);
    case 'clf':
      return parseClfLine(line);
    case 'syslog':
      return parseSyslogLine(line);
    case 'kv':
      return parseKvLine(line);
    case 'welf':
      return parseWelfLine(line);
    case 'auto':
      return parseAutoLine(line);
    case 'csv':
      return {};
  }
}