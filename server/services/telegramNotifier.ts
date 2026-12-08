/**
 * 관리자 문의 알림용 Telegram Bot API 클라이언트.
 *
 * 봇 토큰은 절대 클라이언트 번들/로그에 노출하지 않는다. 서버 환경 변수
 * (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`)로만 주입한다.
 */

import type { ContactInquiry } from '../../src/types/security.ts';

export interface TelegramConfig {
  botToken: string;
  chatId: string;
}

export interface TelegramSendResult {
  ok: boolean;
  messageId?: number;
  error?: string;
}

interface TelegramApiResponse {
  ok?: boolean;
  result?: { message_id?: number };
  description?: string;
}

const TELEGRAM_API_BASE = 'https://api.telegram.org';
const MAX_MESSAGE_LENGTH = 3900;

export class TelegramConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TelegramConfigError';
  }
}

export function formatInquiryMessage(
  inquiry: ContactInquiry,
  inquiryId: string,
  receivedAt: string
): string {
  const content =
    inquiry.content.length > 3000
      ? `${inquiry.content.slice(0, 3000)}\n... (이하 생략)`
      : inquiry.content;
  const message = [
    '[ThreatGraph SecOps 문의 접수]',
    `문의 ID: ${inquiryId}`,
    `접수 시각: ${receivedAt}`,
    `문의 유형: ${inquiry.inquiryType}`,
    `이름: ${inquiry.name}`,
    `회신 이메일: ${inquiry.email}`,
    `제목: ${inquiry.title}`,
    '',
    '--- 문의 내용 ---',
    content,
  ].join('\n');
  return message.length > MAX_MESSAGE_LENGTH
    ? `${message.slice(0, MAX_MESSAGE_LENGTH)}\n... (이하 생략)`
    : message;
}

/**
 * Telegram `sendMessage` 호출.
 *
 * `fetchImpl`은 단위 테스트에서 실제 전송 없이 요청을 검증하기 위한 주입점이다.
 */
export async function sendTelegramMessage(
  config: TelegramConfig,
  text: string,
  options: { fetchImpl?: typeof fetch; timeoutMs?: number } = {}
): Promise<TelegramSendResult> {
  const botToken = config.botToken.trim();
  const chatId = config.chatId.trim();
  if (!botToken || !chatId) {
    throw new TelegramConfigError('TELEGRAM_BOT_TOKEN과 TELEGRAM_CHAT_ID가 필요합니다.');
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetchImpl(
      `${TELEGRAM_API_BASE}/bot${botToken}/sendMessage`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: chatId,
          text,
          disable_web_page_preview: true,
        }),
        signal: controller.signal,
      }
    );
    const data = (await response.json()) as TelegramApiResponse;
    if (!response.ok || !data.ok) {
      return {
        ok: false,
        error: data.description ?? `Telegram API HTTP ${response.status}`,
      };
    }
    return { ok: true, messageId: data.result?.message_id };
  } catch {
    // 토큰이 포함될 수 있는 원본 오류 메시지는 반환/기록하지 않는다.
    return { ok: false, error: 'Telegram API 호출에 실패했습니다.' };
  } finally {
    clearTimeout(timer);
  }
}
