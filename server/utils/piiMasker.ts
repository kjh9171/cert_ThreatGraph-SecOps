/**
 * 서버측 PII/시크릿 마스커.
 *
 * 로그/프롬프트가 외부 LLM(@google/genai)으로 전달되기 전에 이메일, 전화번호,
 * 주민등록번호, JWT/Bearer 토큰을 고정 토큰으로 치환한다. 원문 값은 반환하지 않는다.
 *
 * [F09 확장] 마스킹 대상에 아래 시크릿 유형을 추가했다:
 * - 비밀번호 필드(password=..., pwd: ..., 비밀번호: ...)
 * - API 키/액세스 토큰 필드 및 벤더 접두 키(sk-..., AKIA..., ghp_..., gho_...)
 * - 세션 쿠키(Set-Cookie, sessionid=, JSESSIONID=, PHPSESSID=)
 * - 카드번호(13~19자리, 구분자 포함, Luhn 검증 통과 시에만 마스킹 — 오탐 방지)
 */

const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const RRN_PATTERN = /(?<!\d)\d{6}[- ]?[1-4]\d{6}(?!\d)/g;
const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_PATTERN = /(?<!\d)(?:\+?\d{1,3}[- ]?)?(?:01[016789]|0\d{1,2})[- ]?\d{3,4}[- ]?\d{4}(?!\d)/g;

// [F09] 비밀번호 필드: password=abc123, "pwd": "x", 비밀번호: y 형태.
const PASSWORD_PATTERN =
  /\b(password|passwd|pwd|passcode|비밀번호)\b(\s*["']?\s*[=:]\s*|["']?\s*:\s*)["']?[^\s"',;}&]{1,120}/gi;

// [F09] API 키/토큰 필드 + 벤더 접두 형식의 키.
const API_KEY_FIELD_PATTERN =
  /\b(api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token|api[_-]?secret)\b(\s*["']?\s*[=:]\s*)["']?[^\s"',;}&]{6,200}/gi;
const VENDOR_KEY_PATTERN = /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g;
const AWS_KEY_PATTERN = /\bAKIA[0-9A-Z]{16}\b/g;
const GITHUB_TOKEN_PATTERN = /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g;
const SLACK_TOKEN_PATTERN = /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g;

// [F09] 세션 쿠키: Set-Cookie 헤더 값과 세션 ID 파라미터.
const SET_COOKIE_PATTERN = /\bset-cookie\s*:\s*[^\n\r]{1,300}/gi;
const SESSION_ID_PATTERN =
  /\b(sessionid|session_id|jsessionid|phpsessid|sid|connect\.sid)\s*=\s*[A-Za-z0-9._%+-]{8,200}/gi;

export interface PIIDetection {
  jwt: number;
  rrn: number;
  email: number;
  phone: number;
  password: number;
  apiKey: number;
  sessionCookie: number;
  cardNumber: number;
}

export class PIIMaskingError extends Error {
  constructor(public readonly remaining: PIIDetection) {
    super('마스킹 후에도 개인정보/시크릿이 남아 있습니다.');
    this.name = 'PIIMaskingError';
  }
}

/**
 * Luhn 알고리즘 — 카드번호 오탐(일반 긴 숫자 열)을 걸러낸다.
 * 13~19자리 숫자(구분자 포함)만 검사 대상이다.
 */
export function passesLuhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

const CARD_CANDIDATE_PATTERN = /(?<!\d)(?:\d[ -]?){13,19}\d(?!\d)/g;

/** 카드번호 후보 중 Luhn 검증을 통과한 것만 마스킹 대상 목록으로 반환한다. */
function findCardNumbers(text: string): string[] {
  const matches = text.match(CARD_CANDIDATE_PATTERN) ?? [];
  return matches.filter((m) => passesLuhn(m.replace(/[ -]/g, '')));
}

export function detectPII(text: string): PIIDetection {
  return {
    jwt: text.match(JWT_PATTERN)?.length ?? 0,
    rrn: text.match(RRN_PATTERN)?.length ?? 0,
    email: text.match(EMAIL_PATTERN)?.length ?? 0,
    phone: text.match(PHONE_PATTERN)?.length ?? 0,
    password: text.match(PASSWORD_PATTERN)?.length ?? 0,
    apiKey:
      (text.match(API_KEY_FIELD_PATTERN)?.length ?? 0) +
      (text.match(VENDOR_KEY_PATTERN)?.length ?? 0) +
      (text.match(AWS_KEY_PATTERN)?.length ?? 0) +
      (text.match(GITHUB_TOKEN_PATTERN)?.length ?? 0) +
      (text.match(SLACK_TOKEN_PATTERN)?.length ?? 0),
    sessionCookie:
      (text.match(SET_COOKIE_PATTERN)?.length ?? 0) + (text.match(SESSION_ID_PATTERN)?.length ?? 0),
    cardNumber: findCardNumbers(text).length,
  };
}

function hasRemainingPii(detection: PIIDetection): boolean {
  return Boolean(
    detection.jwt ||
      detection.rrn ||
      detection.email ||
      detection.phone ||
      detection.password ||
      detection.apiKey ||
      detection.sessionCookie ||
      detection.cardNumber
  );
}

export function maskPII(text: string): string {
  // 카드번호는 Luhn 검증이 필요하므로 정규식 치환과 분리해 처리한다.
  let masked = text;
  for (const card of findCardNumbers(text)) {
    masked = masked.split(card).join('[CARD_MASKED]');
  }
  return masked
    .replace(JWT_PATTERN, '[JWT_MASKED]')
    .replace(RRN_PATTERN, '[RRN_MASKED]')
    .replace(EMAIL_PATTERN, '[EMAIL_MASKED]')
    .replace(PHONE_PATTERN, '[PHONE_MASKED]')
    .replace(PASSWORD_PATTERN, '[PASSWORD_MASKED]')
    .replace(API_KEY_FIELD_PATTERN, '[API_KEY_MASKED]')
    .replace(VENDOR_KEY_PATTERN, '[API_KEY_MASKED]')
    .replace(AWS_KEY_PATTERN, '[API_KEY_MASKED]')
    .replace(GITHUB_TOKEN_PATTERN, '[API_KEY_MASKED]')
    .replace(SLACK_TOKEN_PATTERN, '[API_KEY_MASKED]')
    .replace(SET_COOKIE_PATTERN, '[SESSION_COOKIE_MASKED]')
    .replace(SESSION_ID_PATTERN, '[SESSION_ID_MASKED]');
}

/** 마스킹 후 재검증까지 수행한다. 잔존 PII/시크릿이 있으면 예외([F09]). */
export function maskPIIStrict(text: string): string {
  const masked = maskPII(text);
  const remaining = detectPII(masked);
  if (hasRemainingPii(remaining)) {
    throw new PIIMaskingError(remaining);
  }
  return masked;
}
