/**
 * Step 1-② 인제스트 웹훅 라우터 + 상태 API.
 *
 * 엔드포인트:
 * - POST /api/v1/ingest/webhook — 외부 장비/에이전트가 로그를 푸시하는 외부 공개 경로.
 *   세션 인증 대신 X-API-Key를 쓴다: 키 원문이 아니라 SHA-256 해시로만
 *   INGEST_API_KEYS(JSON: {sha256hex: tenantId}) 맵에서 테넌트를 역조회한다.
 *   - 미설정: 503(fail-closed). 잘못된 키: 401(키 존재 여부를 구분해 노출하지 않는다).
 *   - 키별 슬라이딩 윈도우 rate limit(기본 600req/분, INGEST_RATE_LIMIT_PER_MIN).
 *     일반 /api rate limiter(app.ts)는 이 경로를 건너뛰므로 전용 리미터가 유일 게이트다.
 *   - 본문: 배열 또는 { logs: [...] }. 항목은 문자열 또는 { raw|line|message, format? }.
 *   - 성공: 202 Accepted(비동기 큐 적재 — 처리 완료를 기다리지 않는다).
 * - GET /api/v1/ingest/status — 대시보드 위젯용. 전역 requireAuth 게이트를 통과하며
 *   포맷 통계는 세션 테넌트만 조회한다(교차 테넌트 열거 방지). 큐 깊이/EPS는
 *   운영 지표라 전역 값이다(로그 내용 미포함).
 *
 * PUBLIC_PATH_PREFIXES(authMiddleware.ts)에 웹훅 경로가 등록되어 있으므로
 * requireAuth 게이트를 통과하지 않는다(공개 경로로 건너뜀) — 웹훅은 local-dev/
 * 프로덕션 모드와 무관하게 동작해야 하며(DATABASE_URL 유무 무관), 이는 본 설계의
 * 핵심 제약이다.
 */
import { createHash } from 'node:crypto';
import type { Express, Request, Response } from 'express';
import type { LogFormat } from '../../src/types/security.ts';
import { tenantIdOf } from '../authMiddleware.ts';
import {
  enqueueIngestMessage,
  getQueueDiagnostics,
  startIngestionConsumer,
  type IngestItem,
} from './queueAdapter.ts';
import { getFormatStats, handleIngestBatch } from './pipeline.ts';

// ---------------------------------------------------------------------------
// 상수
// ---------------------------------------------------------------------------

const WEBHOOK_PATH = '/api/v1/ingest/webhook';
const STATUS_PATH = '/api/v1/ingest/status';

const VALID_FORMATS: ReadonlySet<string> = new Set([
  'auto', 'syslog', 'cef', 'json', 'csv', 'leef', 'clf', 'welf', 'gelf', 'kv',
]);
const DEFAULT_BATCH_MAX = 200;
const MAX_RAW_LENGTH = 65_536;
const DEFAULT_RATE_LIMIT_PER_MIN = 600;
const RATE_WINDOW_MS = 60_000;

// ---------------------------------------------------------------------------
// 환경 변수
// ---------------------------------------------------------------------------

function batchMax(): number {
  const raw = Number(process.env.INGEST_BATCH_MAX ?? DEFAULT_BATCH_MAX);
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : DEFAULT_BATCH_MAX;
}

function rateLimitPerMin(): number {
  const raw = Number(process.env.INGEST_RATE_LIMIT_PER_MIN ?? DEFAULT_RATE_LIMIT_PER_MIN);
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : DEFAULT_RATE_LIMIT_PER_MIN;
}

// ---------------------------------------------------------------------------
// API 키 → 테넌트 역조회 (SHA-256 해시 맵)
// ---------------------------------------------------------------------------

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

/**
 * INGEST_API_KEYS(JSON)에서 해시 → 테넌트 ID를 역조회한다.
 * 형식이 잘못되면 null(설정 오류) — 호출부에서 401/503으로 수렴시킨다.
 */
function tenantForKey(apiKey: string): string | null {
  const raw = process.env.INGEST_API_KEYS;
  if (!raw) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null;
  const tenant = (parsed as Record<string, unknown>)[sha256Hex(apiKey)];
  return typeof tenant === 'string' && tenant.trim().length > 0 ? tenant.trim() : null;
}

// ---------------------------------------------------------------------------
// 키별 rate limiter (슬라이딩 윈도우)
// ---------------------------------------------------------------------------

const ingestBuckets = new Map<string, number[]>();

interface RateLimitOutcome {
  allowed: boolean;
  retryAfterSec: number;
}

function ingestRateLimit(keyHash: string): RateLimitOutcome {
  const now = Date.now();
  const limit = rateLimitPerMin();
  const hits = (ingestBuckets.get(keyHash) ?? []).filter((at) => now - at < RATE_WINDOW_MS);
  if (hits.length >= limit) {
    ingestBuckets.set(keyHash, hits);
    const oldest = hits[0];
    const retryAfterSec = Math.max(1, Math.ceil((oldest + RATE_WINDOW_MS - now) / 1_000));
    return { allowed: false, retryAfterSec };
  }
  hits.push(now);
  ingestBuckets.set(keyHash, hits);
  // 메모리 누수 방지 — 버킷 수가 임계치를 크게 넘으면 만료 항목을 정리한다(app.ts와 동일 관행).
  if (ingestBuckets.size > 10_000) {
    for (const [key, bucket] of ingestBuckets) {
      const alive = bucket.filter((at) => now - at < RATE_WINDOW_MS);
      if (alive.length === 0) ingestBuckets.delete(key);
      else ingestBuckets.set(key, alive);
    }
  }
  return { allowed: true, retryAfterSec: 0 };
}

// ---------------------------------------------------------------------------
// 본문 스키마 검증 (경계 검증 — 외부 입력)
// ---------------------------------------------------------------------------

type ValidationResult =
  | { ok: true; items: IngestItem[] }
  | { ok: false; error: string };

/**
 * 배열 또는 { logs: [...] } 본문을 검증한다. 항목별 오류는 인덱스와 함께 보고한다.
 * 원본 길이는 MAX_RAW_LENGTH로 제한한다(express.json 2mb 한도의 1/32 — 단일 라인 폭주 방지).
 */
function validateBatchBody(body: unknown): ValidationResult {
  let entries: unknown[];
  if (Array.isArray(body)) {
    entries = body;
  } else if (typeof body === 'object' && body !== null && Array.isArray((body as { logs?: unknown }).logs)) {
    entries = (body as { logs: unknown[] }).logs;
  } else {
    return { ok: false, error: '본문은 로그 배열 또는 { logs: [...] } 객체여야 합니다.' };
  }

  const max = batchMax();
  if (entries.length === 0) return { ok: false, error: '로그 항목은 최소 1건이어야 합니다.' };
  if (entries.length > max) {
    return { ok: false, error: `단일 요청에는 최대 ${max}건까지 담을 수 있습니다.` };
  }

  const items: IngestItem[] = [];
  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    let raw: unknown;
    let format: unknown;
    if (typeof entry === 'string') {
      raw = entry;
    } else if (typeof entry === 'object' && entry !== null) {
      const obj = entry as Record<string, unknown>;
      // raw/line/message 중 첫 비어 있지 않은 문자열을 원본으로 채택한다.
      raw = [obj.raw, obj.line, obj.message].find(
        (candidate) => typeof candidate === 'string' && (candidate as string).trim().length > 0
      );
      format = obj.format;
    } else {
      return { ok: false, error: `#${index} 항목은 문자열 또는 객체여야 합니다.` };
    }

    if (typeof raw !== 'string' || raw.trim().length === 0) {
      return { ok: false, error: `#${index} 항목 — raw(비어 있지 않은 문자열)가 필요합니다.` };
    }
    if (raw.length > MAX_RAW_LENGTH) {
      return { ok: false, error: `#${index} 항목 — 원본 길이가 ${MAX_RAW_LENGTH}자를 초과합니다.` };
    }
    if (format !== undefined && (typeof format !== 'string' || !VALID_FORMATS.has(format))) {
      return { ok: false, error: `#${index} 항목 — 유효하지 않은 format 힌트입니다.` };
    }

    items.push({ raw, format: format as LogFormat | undefined });
  }
  return { ok: true, items };
}

// ---------------------------------------------------------------------------
// 핸들러
// ---------------------------------------------------------------------------

function webhookHandler(req: Request, res: Response): void {
  const apiKey = req.headers['x-api-key'];
  if (typeof apiKey !== 'string' || apiKey.trim().length === 0) {
    res.status(401).json({ error: 'X-API-Key 헤더가 필요합니다.' });
    return;
  }

  const configured = Boolean(process.env.INGEST_API_KEYS);
  const tenantId = configured ? tenantForKey(apiKey.trim()) : null;
  if (!tenantId) {
    // 미설정 시 503(fail-closed), 설정 시 잘못된 키는 401로 수렴 — 키 존재
    // 여부를 구별하지 않아 키 열거 공격을 막는다.
    res.status(configured ? 401 : 503).json({
      error: configured
        ? '유효하지 않은 API 키입니다.'
        : '인제스트 웹훅이 설정되어 있지 않습니다.',
    });
    return;
  }

  const keyHash = sha256Hex(apiKey.trim());
  const limit = ingestRateLimit(keyHash);
  if (!limit.allowed) {
    res.setHeader('retry-after', String(limit.retryAfterSec));
    res.status(429).json({ error: '인제스트 요청 한도를 초과했습니다. 잠시 후 다시 시도하세요.' });
    return;
  }

  const validated = validateBatchBody(req.body);
  if (!validated.ok) {
    res.status(400).json({ error: validated.error });
    return;
  }

  enqueueIngestMessage({
    tenantId,
    items: validated.items,
    ingestedAt: new Date().toISOString(),
  });
  res.status(202).json({ accepted: validated.items.length, status: 'accepted' });
}

function statusHandler(req: Request, res: Response): void {
  try {
    const tenantId = tenantIdOf(req);
    const queue = getQueueDiagnostics();
    res.json({
      queue: {
        backend: queue.backend,
        depth: queue.depth,
        enqueued: queue.enqueued,
        consumed: queue.consumed,
        dropped: queue.dropped,
        errors: queue.errors,
        eps: queue.eps,
        redisConnected: queue.redisConnected,
      },
      formats: getFormatStats(tenantId),
    });
  } catch (err) {
    console.error('[ingest/status] 조회 실패:', err);
    res.status(500).json({ error: '인제스트 상태를 불러오지 못했습니다.' });
  }
}

// ---------------------------------------------------------------------------
// 마운트
// ---------------------------------------------------------------------------

/**
 * 인제스트 라우트를 앱에 마운트하고 컨슈머를 시작한다(멱등).
 * app.ts는 이 함수를 requireAuth 게이트 뒤에 호출한다 — 웹훅 경로는
 * PUBLIC_PATH_PREFIXES에 등록되어 게이트를 통과하고, 일반 rate limiter는
 * 웹훅 경로를 건너뛴다(전용 키 리미터가 대체).
 */
export function mountIngestion(app: Express): void {
  startIngestionConsumer(handleIngestBatch);
  app.post(WEBHOOK_PATH, webhookHandler);
  app.get(STATUS_PATH, statusHandler);
}

/** 테스트 격리용 — 키별 rate limit 버킷 초기화. */
export function resetIngestRouterForTests(): void {
  ingestBuckets.clear();
}