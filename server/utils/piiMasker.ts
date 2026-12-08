/**
 * 서버측 PII 마스커.
 *
 * 로그/프롬프트가 외부 LLM(@google/genai)으로 전달되기 전에 이메일, 전화번호,
 * 주민등록번호, JWT/Bearer 토큰을 고정 토큰으로 치환한다. 원문 값은 반환하지 않는다.
 */

const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const RRN_PATTERN = /(?<!\d)\d{6}[- ]?[1-4]\d{6}(?!\d)/g;
const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_PATTERN = /(?<!\d)(?:\+?\d{1,3}[- ]?)?(?:01[016789]|0\d{1,2})[- ]?\d{3,4}[- ]?\d{4}(?!\d)/g;

export interface PIIDetection {
  jwt: number;
  rrn: number;
  email: number;
  phone: number;
}

export class PIIMaskingError extends Error {
  constructor(public readonly remaining: PIIDetection) {
    super('마스킹 후에도 개인정보가 남아 있습니다.');
    this.name = 'PIIMaskingError';
  }
}

export function detectPII(text: string): PIIDetection {
  return {
    jwt: text.match(JWT_PATTERN)?.length ?? 0,
    rrn: text.match(RRN_PATTERN)?.length ?? 0,
    email: text.match(EMAIL_PATTERN)?.length ?? 0,
    phone: text.match(PHONE_PATTERN)?.length ?? 0,
  };
}

export function maskPII(text: string): string {
  return text
    .replace(JWT_PATTERN, '[JWT_MASKED]')
    .replace(RRN_PATTERN, '[RRN_MASKED]')
    .replace(EMAIL_PATTERN, '[EMAIL_MASKED]')
    .replace(PHONE_PATTERN, '[PHONE_MASKED]');
}

/** 마스킹 후 재검증까지 수행한다. 잔존 PII가 있으면 예외. */
export function maskPIIStrict(text: string): string {
  const masked = maskPII(text);
  const remaining = detectPII(masked);
  if (remaining.jwt || remaining.rrn || remaining.email || remaining.phone) {
    throw new PIIMaskingError(remaining);
  }
  return masked;
}
