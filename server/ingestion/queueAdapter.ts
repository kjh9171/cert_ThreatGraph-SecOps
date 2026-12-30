/**
 * Step 1-① 인제스트 큐 어댑터 — Redis Stream(XADD/XREADGROUP) 또는 인메모리 큐.
 *
 * 동작 모드:
 * - REDIS_URL 설정 시: redis 패키지 동적 import를 시도한다. 패키지가 없거나
 *   연결/초기화 실패면 프로세스 수명 동안 인메모리 모드로 영구 폴백한다(경고 1회).
 *   redis는 선택 의존성(package.json 미포함) — Kafka/ClickHouse 전환 시 설치하면
 *   이 파일의 구조적 타입만 맞추면 교체 지점이 된다.
 * - 그 외(기본): 인메모리 버퍼 + 폴링 컨슈머 루프.
 *
 * 컨슈머 계약:
 * - 배치 최대 50건(Redis: XREADGROUP COUNT 50, 인메모리: splice(0, 50)).
 * - 핸들러 실패는 루프를 멈추지 않는다 — 오류를 계수하고 해당 메시지를 폐기한다
 *   (best-effort 의미론, llmQuota/verdictWorker와 동일한 가드). Redis 모드에서도
 *   성공/실패와 무관하게 ACK한다 — 포이즌 메시지가 루프에 무한 재유입되는 것을 막는다.
 * - Polling sleep은 unref 처리한다 — 테스트 프로세스(node --test)가 컨슈머 루프
 *   때문에 종료되지 않는다.
 *
 * 한계(문서화):
 * - 인메모리 모드는 프로세스/인스턴스 간 상태를 공유하지 않는다(Serverless 한계).
 *   Docker Compose 단일 인스턴스 배포에서는 충분하며, 다중 인스턴스가 필요하면
 *   REDIS_URL을 설정하면 된다.
 * - Redis 컨슈머 그룹(XGROUP CREATE MKSTREAM)은 최초 연결 시 1회 생성 시도하며,
 *   이미 존재하는 그룹(BUSYGROUP 오류)은 정상으로 취급한다.
 */
import { randomUUID } from 'node:crypto';
import type { LogFormat } from '../../src/types/security.ts';

// ---------------------------------------------------------------------------
// 타입
// ---------------------------------------------------------------------------

export interface IngestItem {
  /** 원본 로그 라인 — 경계 검증(비어 있지 않은 문자열)을 통과한 값 */
  raw: string;
  /** 송신자 포맷 힌트 — 'auto'/미지정 시 콘텐츠 감지 */
  format?: LogFormat;
}

export interface IngestMessage {
  tenantId: string;
  items: IngestItem[];
  /** 수신 시각(ISO) — 타임스탬프 폴백·슬라이딩 윈도우 기준 */
  ingestedAt: string;
}

export type BatchHandler = (
  tenantId: string,
  items: IngestItem[],
  ingestedAt: string
) => Promise<void>;

export interface QueueDiagnostics {
  backend: 'memory' | 'redis';
  /** 인메모리 버퍼 깊이(redis 모드에서는 추적하지 않는다) */
  depth: number;
  enqueued: number;
  consumed: number;
  /** 버퍼 오버플로로 폐기된 메시지 수(인메모리 모드 전용) */
  dropped: number;
  /** 핸들러가 실패해 폐기된 메시지 수 */
  errors: number;
  /** 최근 60초 소비율(건/초) */
  eps: number;
  redisConnected: boolean;
  lastError: string | null;
}

/** redis 클라이언트의 최소 구조적 타입 — 패키지가 없어도 타입 검사만 통과한다. */
interface RedisClientLike {
  on?(event: string, cb: (err: unknown) => void): unknown;
  connect(): Promise<unknown>;
  xAdd(
    key: string,
    options: Record<string, unknown>,
    fields: Record<string, string>
  ): Promise<unknown>;
  xGroupCreate?(
    key: string,
    group: string,
    id: string,
    options?: Record<string, unknown>
  ): Promise<unknown>;
  xReadGroup(
    group: string,
    consumer: string,
    streams: Array<{ key: string; id: string }>,
    options: { COUNT: number; BLOCK?: number }
  ): Promise<unknown>;
  xAck(key: string, group: string, ids: string[]): Promise<unknown>;
  quit?(): Promise<unknown>;
}

// ---------------------------------------------------------------------------
// 상수/상태
// ---------------------------------------------------------------------------

const STREAM_KEY = 'tg:ingest:stream';
const GROUP_NAME = 'tg-ingest-consumers';
const BATCH_SIZE = 50;
const READ_BLOCK_MS = 2_000;
const MEMORY_TICK_MS = 20;
const DEFAULT_BUFFER_MAX = 5_000;
const EPS_WINDOW_MS = 60_000;
const CONSUMER_NAME = `consumer-${process.pid}-${randomUUID().slice(0, 8)}`;

let running = false;
let backendInitialized = false;
let memoryMode = true;
let redisClient: RedisClientLike | null = null;
let redisConnected = false;
let lastError: string | null = null;

const memoryQueue: IngestMessage[] = [];
let enqueued = 0;
let consumed = 0;
let dropped = 0;
let errors = 0;
/** 최근 소비 시각 스탬프(60초 롤링) — EPS 계산용. */
const consumeStamps: number[] = [];

function bufferMaxFromEnv(): number {
  const raw = Number(process.env.INGEST_BUFFER_MAX ?? DEFAULT_BUFFER_MAX);
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : DEFAULT_BUFFER_MAX;
}

function describeError(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    // 테스트 프로세스 종료 블로킹 방지 — 대기 중인 타이머가 있어도 exit을 막지 않는다.
    timer.unref?.();
  });
}

// ---------------------------------------------------------------------------
// Redis 백엔드
// ---------------------------------------------------------------------------

async function ensureBackend(): Promise<void> {
  if (backendInitialized) return;
  backendInitialized = true;
  const url = process.env.REDIS_URL;
  if (!url) return; // 인메모리 유지(기본값)
  try {
    // redis 패키지는 선택 의존성(package.json 미포함) — 리터럴 specifier는 tsc가
    // 타입 선언을 찾지 못하므로 변수로 넘겨 런타임 해석에 맡긴다. 미설치면
    // import 자체가 실패하고 인메모리로 폴백한다.
    const redisSpecifier = 'redis';
    const mod = (await import(redisSpecifier)) as {
      createClient: (opts: { url: string }) => RedisClientLike;
    };
    const client = mod.createClient({ url });
    client.on?.('error', (err: unknown) => {
      redisConnected = false;
      lastError = describeError(err);
    });
    await client.connect();
    try {
      await client.xGroupCreate?.(STREAM_KEY, GROUP_NAME, '0', { MKSTREAM: true });
    } catch {
      // BUSYGROUP(이미 존재) 외 오류여도 읽기 시점에 실패하면 폴백하므로 here는 통과.
    }
    redisClient = client;
    redisConnected = true;
    memoryMode = false;
    console.log(`[ingest-queue] Redis Stream 백엔드 활성화 — ${STREAM_KEY} (group=${GROUP_NAME})`);
  } catch (err) {
    lastError = describeError(err);
    memoryMode = true;
    console.warn(
      `[ingest-queue] Redis 초기화 실패 — 인메모리 큐로 폴백한다: ${lastError}`
    );
  }
}

function parseMessageFields(fields: Record<string, string> | undefined): IngestMessage | null {
  if (!fields || typeof fields.tenantId !== 'string' || !fields.tenantId) return null;
  let items: unknown;
  try {
    items = JSON.parse(fields.items ?? '[]');
  } catch {
    return null;
  }
  if (!Array.isArray(items)) return null;
  const valid = items.every(
    (item) =>
      typeof item === 'object' &&
      item !== null &&
      typeof (item as IngestItem).raw === 'string' &&
      (item as IngestItem).raw.trim().length > 0
  );
  if (!valid) return null;
  return {
    tenantId: fields.tenantId,
    items: items as IngestItem[],
    ingestedAt: typeof fields.ingestedAt === 'string' ? fields.ingestedAt : new Date().toISOString(),
  };
}

function fallbackToMemory(): void {
  if (memoryMode) return;
  memoryMode = true;
  redisClient = null;
  redisConnected = false;
}

async function consumeRedisBatch(handler: BatchHandler): Promise<void> {
  const client = redisClient;
  if (!client) {
    fallbackToMemory();
    return;
  }
  try {
    const reply = await client.xReadGroup(
      GROUP_NAME,
      CONSUMER_NAME,
      [{ key: STREAM_KEY, id: '>' }],
      { COUNT: BATCH_SIZE, BLOCK: READ_BLOCK_MS }
    );
    if (!Array.isArray(reply) || reply.length === 0) return; // idle
    for (const stream of reply as Array<{
      key: string;
      messages?: Array<{ id: string; message?: Record<string, string> }>;
    }>) {
      const messages = Array.isArray(stream.messages) ? stream.messages : [];
      if (messages.length === 0) continue;
      const batch: IngestMessage[] = [];
      for (const entry of messages) {
        const parsed = parseMessageFields(entry.message);
        if (parsed) batch.push(parsed);
      }
      await processBatch(handler, batch);
      try {
        await client.xAck(STREAM_KEY, GROUP_NAME, messages.map((entry) => entry.id));
      } catch (err) {
        // ACK 실패 시 같은 메시지가 재전달될 수 있다 — 핸들러는 멱등하지 않지만
        // eventId가 원문 기반 해시라 중복 저장 시 동일 ID upsert로 수렴한다.
        console.warn('[ingest-queue] XACK 실패(메시지 재전달 가능):', describeError(err));
      }
    }
  } catch (err) {
    redisConnected = false;
    lastError = describeError(err);
    console.warn('[ingest-queue] Redis 소비 실패 — 인메모리 큐로 폴백한다:', lastError);
    fallbackToMemory();
  }
}

// ---------------------------------------------------------------------------
// 소비 루프
// ---------------------------------------------------------------------------

async function processBatch(handler: BatchHandler, batch: IngestMessage[]): Promise<void> {
  for (const message of batch) {
    try {
      await handler(message.tenantId, message.items, message.ingestedAt);
      consumed += 1;
      consumeStamps.push(Date.now());
      const cutoff = Date.now() - EPS_WINDOW_MS;
      while (consumeStamps.length > 0 && consumeStamps[0] < cutoff) consumeStamps.shift();
    } catch (err) {
      errors += 1;
      console.error('[ingest-queue] 컨슈머 핸들러 실패 — 메시지 폐기:', describeError(err));
    }
  }
}

async function runLoop(handler: BatchHandler): Promise<void> {
  await ensureBackend();
  while (running) {
    if (memoryMode) {
      const batch = memoryQueue.splice(0, BATCH_SIZE);
      if (batch.length === 0) {
        await sleep(MEMORY_TICK_MS);
        continue;
      }
      await processBatch(handler, batch);
    } else {
      await consumeRedisBatch(handler);
    }
  }
}

// ---------------------------------------------------------------------------
// 공개 API
// ---------------------------------------------------------------------------

/**
 * 메시지를 큐에 넣는다. 반환값은 항상 true(수락) — 인메모리 버퍼가 가득 차면
 * 가장 오래된 메시지를 폐기하고 dropped를 증가시킨다(최신 유지).
 */
export function enqueueIngestMessage(message: IngestMessage): boolean {
  enqueued += 1;
  if (memoryMode) {
    const bufferMax = bufferMaxFromEnv();
    while (memoryQueue.length >= bufferMax) {
      memoryQueue.shift();
      dropped += 1;
    }
    memoryQueue.push(message);
    return true;
  }
  // Redis 모드는 직렬 실패가 수락 의미를 깨지 않는다 — best-effort로 부팅하고,
  // 실패 시 인메모리로 폴백되므로 여기서는 fire-and-forget이다.
  const client = redisClient;
  if (client) {
    void client
      .xAdd(STREAM_KEY, { ID: '*' }, {
        tenantId: message.tenantId,
        ingestedAt: message.ingestedAt,
        items: JSON.stringify(message.items),
      })
      .catch((err: unknown) => {
        console.warn('[ingest-queue] XADD 실패 — 인메모리 폴백:', describeError(err));
        fallbackToMemory();
        memoryQueue.push(message);
      });
  } else {
    memoryQueue.push(message);
  }
  return true;
}

/**
 * 컨슈머 루프를 시작한다 — 멱등(이미 실행 중이면 no-op).
 * app 생성 시 1회 호출되며, 테스트에서는 start/stop으로 제어한다.
 */
export function startIngestionConsumer(handler: BatchHandler): void {
  if (running) return;
  running = true;
  void runLoop(handler).catch((err: unknown) => {
    console.error('[ingest-queue] 컨슈머 루프 충돌:', describeError(err));
    running = false;
  });
}

/** 컨슈머 루프를 정지시킨다(다음 tick에서 종료). */
export async function stopIngestionConsumer(): Promise<void> {
  running = false;
}

/** 테스트 격리용 — 큐/카운터/백엔드 상태 전체 초기화. */
export async function resetIngestionQueueForTests(): Promise<void> {
  running = false;
  await new Promise((resolve) => setTimeout(resolve, 0));
  memoryQueue.length = 0;
  enqueued = 0;
  consumed = 0;
  dropped = 0;
  errors = 0;
  consumeStamps.length = 0;
  redisClient = null;
  redisConnected = false;
  memoryMode = true;
  backendInitialized = false;
  lastError = null;
}

export function getQueueDiagnostics(): QueueDiagnostics {
  const now = Date.now();
  const recentCount = consumeStamps.filter((stamp) => now - stamp < EPS_WINDOW_MS).length;
  return {
    backend: memoryMode ? 'memory' : 'redis',
    depth: memoryQueue.length,
    enqueued,
    consumed,
    dropped,
    errors,
    eps: Math.round((recentCount / (EPS_WINDOW_MS / 1_000)) * 100) / 100,
    redisConnected,
    lastError,
  };
}

/** 테스트/운영 진단용 상한 상수 참조. */
export const INGEST_QUEUE_LIMITS = {
  batchSize: BATCH_SIZE,
  defaultBufferMax: DEFAULT_BUFFER_MAX,
} as const;