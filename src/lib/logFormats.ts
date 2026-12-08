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

/** 파일명 확장자와 첫 줄을 기준으로 로그 포맷을 추정한다. */
export function detectLogFormat(fileName: string, text: string): LogFormat {
  const ext = fileName.split('.').pop()?.toLowerCase();
  if (ext === 'json' || ext === 'ndjson') return 'json';
  if (ext === 'csv') return 'csv';
  if (ext === 'cef') return 'cef';
  if (ext === 'leef') return 'leef';
  if (ext === 'gelf') return 'gelf';
  if (ext === 'clf') return 'clf';
  if (ext === 'welf' || ext === 'evt') return 'welf';
  if (ext === 'kv') return 'kv';
  const firstLine = text.split('\n').find((line) => line.trim())?.trim() ?? '';
  if (firstLine.startsWith('CEF:')) return 'cef';
  if (firstLine.startsWith('LEEF:')) return 'leef';
  if (firstLine.startsWith('{')) return 'json';
  if (/^\d+\.\d+\.\d+\.\d+ .+ \[/.test(firstLine)) return 'clf';
  if (/^<\d{1,3}>/.test(firstLine)) return 'syslog';
  return 'auto';
}
