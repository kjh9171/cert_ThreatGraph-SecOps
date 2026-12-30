/**
 * [Step 4] 에이전트리스 로그 인제스트 → 9포맷 파싱/정규화 → 하이브리드 탐지 →
 * 영속화 End-to-End 통합 테스트.
 *
 * 실행: `npm test` (node --import tsx --test tests/*.test.ts)
 *
 * 검증 항목:
 * 1. 웹훅 인증 게이트 — X-API-Key 누락/오류 → 401(공개 경로, 세션 인증 없음).
 * 2. 9포맷 샘플(syslog/cef/json/csv/leef/clf/welf/gelf/kv) — format 힌트 없이
 *    전송하여 콘텐츠 시그니처 자동 감지가 의도된 포맷으로 적중하는지 검증.
 * 3. 컨슈머 왕복 — 202 수락 → 큐 → 정규화 → 탐지 → 영속화(persisted payload).
 * 4. 하이브리드 탐지 메타데이터 — templateId(TPL-*)/ruleScore/combinedScore/
 *    threatLevel/matchedRules 영속화. SQLi 페이로드 포함 json 샘플은
 *    TG-SQLI-001 적중 + T1190 매핑을 증명한다(LLM 게이트는 비활성 — 결정론적).
 * 5. 영속화 API — GET /api/persist/events 가 세션 테넌트 이벤트 9건을 반환.
 * 6. 상태 API — GET /api/v1/ingest/status 큐 진단(백엔드/깊이/EPS/오류) +
 *    테넌트 스코프 포맷 통계(9포맷, FULL 100%).
 * 7. 테넌트 격리 — 다른 테넌트 세션의 이벤트/포맷 통계는 비어 있다(교차 열거 방지).
 *
 * 모든 요청은 로컬 임시 포트(127.0.0.1)의 프로세스 내 Express 앱으로만 보낸다.
 * 운영 서버(soc.certlab.work, localhost:13100)에 대한 테스트가 아니다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import { resetPersistStore } from '../server/db/persistStore.ts';
import {
  stopIngestionConsumer,
  resetIngestionQueueForTests,
} from '../server/ingestion/queueAdapter.ts';
import { resetIngestRouterForTests } from '../server/ingestion/ingestRouter.ts';
import { resetIngestionStatsForTests } from '../server/ingestion/pipeline.ts';
import type { LogFormat } from '../src/types/security.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

// --- 환경 고정 (local-dev 모드 + 결정론적 탐지) ---
delete process.env.DATABASE_URL; // local-dev HMAC 세션 모드 강제
delete process.env.GEMINI_API_KEY;
delete process.env.REDIS_URL; // 인메모리 큐 강제(호스트 Redis 유무 무관)
process.env.LLM_ANOMALY_ENABLED = 'false'; // LLM 리뷰 게이트 비활성 — 결정론적 탐지만 검증
process.env.API_RATE_LIMIT_MAX = '100000'; // 비동기 영속화 폴링이 IP rate limiter(기본 200/min)에
// 저촉되지 않도록 이 테스트 프로세스의 상한을 높인다 — 웹훅 전용 키 리미터는 그대로 동작한다.
process.env.INGEST_BATCH_MAX = '50';
delete process.env.INGEST_RATE_LIMIT_PER_MIN; // 기본값(600/min) 사용
useTempDataDir(); // DEV_DATA_DIR 임시 격리 + persistStore 리셋

const API_KEY = 'integration-ingest-key';
/** 웹훅 키 → 테넌트 매핑. admin@ingesttest.local 세션 테넌트와 동일하게 맞춘다. */
const TENANT = 'ingesttest';
const WEBHOOK = '/api/v1/ingest/webhook';
const STATUS = '/api/v1/ingest/status';

process.env.INGEST_API_KEYS = JSON.stringify({
  [createHash('sha256').update(API_KEY, 'utf8').digest('hex')]: TENANT,
});

// ---------------------------------------------------------------------------
// 9포맷 샘플 — format 힌트를 보내지 않는다(자동 감지 검증이 목적).
// json 샘플은 SQLi 페이로드를 포함해 결정론적 규칙 적증(TG-SQLI-001)을 함께 증명한다.
// ---------------------------------------------------------------------------

interface Sample {
  format: LogFormat;
  raw: string;
}

const SAMPLES: readonly Sample[] = [
  {
    format: 'syslog',
    raw: '<34>Oct 11 22:14:15 fw-edge-01 sshd[2317]: Failed password for root from 203.0.113.90 port 51888 ssh2',
  },
  {
    format: 'cef',
    raw: 'CEF:0|ThreatGraph|NetProtector|2.1|100|Blocked outbound connection|8|src=198.51.100.71 dst=10.9.0.9 spt=55123 dpt=6667 msg=IRC C2 channel attempt blocked',
  },
  {
    format: 'json',
    raw: '{"timestamp":"2026-12-30T09:00:13Z","src_ip":"198.51.100.73","dst_ip":"10.11.0.11","user":"jdoe","action":"deny","message":"blocked request: id=1\' UNION SELECT password FROM users--"}',
  },
  {
    format: 'csv',
    raw: '2026-12-30T09:00:14Z,192.0.2.60,10.7.0.5,443,GET,/status,200,98',
  },
  {
    format: 'leef',
    raw: 'LEEF:2.0|ThreatGraph|SecGate|Malware|301|7|src=198.51.100.72 dst=10.10.0.10 usr=svc-ghost cat=Malware',
  },
  {
    format: 'clf',
    raw: '192.0.2.80 - - [30/Dec/2026:09:00:12 +0000] "GET /api/v1/login HTTP/1.1" 401 213',
  },
  {
    format: 'welf',
    raw: 'EventID=4625 Level=4 Computer=SRV-APP-01 User=administrator SourceNetworkAddress=203.0.113.50 IpAddress=10.6.0.10',
  },
  {
    format: 'gelf',
    raw: '{"version":"1.1","host":"ingest-gw","short_message":"TCP connection from 203.0.113.99 to 10.12.0.12 port 443 refused","level":5,"timestamp":1798700413.5}',
  },
  {
    format: 'kv',
    raw: 'ts=2026-12-30T09:00:11Z src=198.51.100.70 dst=10.8.0.7 proto=TCP sport=49152 dport=22 action=accept',
  },
];

const VALID_LEVELS = new Set(['SAFE', 'CAUTION', 'WARNING', 'CRITICAL']);

interface PersistedEventRow {
  id: string;
  payload: Record<string, unknown>;
}

interface StatusResponse {
  queue: {
    backend: string;
    depth: number;
    enqueued: number;
    consumed: number;
    dropped: number;
    errors: number;
    eps: number;
    redisConnected: boolean;
  };
  formats: Array<{ format: string; total: number; full: number; partial: number }>;
}

async function waitFor<T>(
  fn: () => Promise<T>,
  predicate: (value: T) => boolean,
  timeoutMs = 20_000,
  diagnostics?: () => Promise<string>
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let last: T | undefined;
  while (Date.now() < deadline) {
    last = await fn();
    if (predicate(last)) return last;
    // 폴링 간격 150ms — 비동기 완료를 기다리면서도 서버 요청 압력을 낮춘다.
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  const diag = diagnostics ? `\n진단 스냅샷: ${await diagnostics()}` : '';
  throw new Error(`waitFor timeout — last=${JSON.stringify(last)}${diag}`);
}

let server: Server | null = null;

test('웹훅 9포맷 인제스트 → 파싱 → 하이브리드 탐지 → 영속화 통합', async () => {
  const app: Express = createApiApp();
  server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server?.once('listening', resolve));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const origin = `http://127.0.0.1:${(address as AddressInfo).port}`;

  try {
    // =========================================================================
    // 1) 웹훅 인증 게이트 (공개 경로 — 세션 인증 대신 X-API-Key 해시 역조회)
    // =========================================================================
    {
      const noKey = await fetch(`${origin}${WEBHOOK}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify([{ raw: 'gate probe' }]),
      });
      assert.equal(noKey.status, 401, 'X-API-Key 없으면 401');

      const badKey = await fetch(`${origin}${WEBHOOK}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': 'wrong-key' },
        body: JSON.stringify([{ raw: 'gate probe' }]),
      });
      assert.equal(badKey.status, 401, '잘못된 키는 401(열거 방지)');
    }

    // =========================================================================
    // 2) 9포맷 샘플 웹훅 전송 — format 힌트 없이 202 수락
    // =========================================================================
    const postResp = await fetch(`${origin}${WEBHOOK}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
      body: JSON.stringify({ logs: SAMPLES.map((s) => ({ raw: s.raw })) }),
    });
    assert.equal(postResp.status, 202, '9건 배치는 202 Accepted');
    const postBody = (await postResp.json()) as { accepted?: number; status?: string };
    assert.equal(postBody.accepted, SAMPLES.length);
    assert.equal(postBody.status, 'accepted');

    // =========================================================================
    // 3) 영속화 왕복 — 세션 테넌트로 9건 조회 + 포맷별 메타데이터 검증
    // =========================================================================
    const cookie = await signInDev(origin, `admin@${TENANT}.local`);
    const loadEvents = async (): Promise<PersistedEventRow[]> => {
      const res = await fetch(`${origin}/api/persist/events`, { headers: authHeaders(cookie) });
      // rate limit(429)은 재시도 가능한 신호로 간주하고 폴링을 계속한다.
      if (res.status === 429) return [];
      assert.equal(res.status, 200);
      const body = (await res.json()) as { events?: PersistedEventRow[] };
      return body.events ?? [];
    };

    const events = await waitFor(
      loadEvents,
      (list) => list.length >= SAMPLES.length,
      20_000,
      // 타임아웃 시 큐 진단 + 스토어 직접 조회를 함께 덤프한다 — 컨슈머 오류
      // (errors/lastError), 적재 미소비(depth), 세션 테넌트 불일치(API []인데
      // 스토어에 N건) 여부를 바로 구분할 수 있게 한다.
      async () => {
        const { getPersistStore } = await import('../server/db/persistStore.ts');
        const direct = await getPersistStore().loadEvents(TENANT);
        const res = await fetch(`${origin}${STATUS}`, { headers: authHeaders(cookie) });
        const body = (await res.json()) as StatusResponse;
        return JSON.stringify({ queue: body.queue, directEventsUnderTenant: direct.length });
      }
    );
    assert.ok(events.length >= SAMPLES.length, `영속화 이벤트 수 >= ${SAMPLES.length}`);

    const byRaw = new Map<string, PersistedEventRow>();
    for (const row of events) byRaw.set(String(row.payload.rawLog ?? ''), row);

    for (const sample of SAMPLES) {
      const row = byRaw.get(sample.raw);
      assert.ok(row, `원본 ${sample.format} 이벤트가 영속화되어야 함: ${sample.raw.slice(0, 60)}`);
      const payload = row.payload;

      assert.match(String(payload.id), /^NEVT-/, '이벤트 ID는 NEVT-*');
      assert.equal(payload.format, sample.format, `${sample.format} 포맷 자동 감지 적중`);
      assert.equal(payload.parseStatus, 'FULL', '모든 샘플은 구조화 필드(IP/타임스탬프) 보유 → FULL');
      assert.match(String(payload.templateId), /^TPL-/, 'Drain-lite 템플릿 ID는 TPL-*');
      assert.equal(typeof payload.templatePattern, 'string');
      assert.ok(
        typeof payload.ruleScore === 'number' && payload.ruleScore >= 0 && payload.ruleScore <= 1,
        'ruleScore는 0~1'
      );
      assert.ok(
        typeof payload.anomalyScore === 'number' && payload.anomalyScore >= 0 && payload.anomalyScore <= 1,
        'anomalyScore는 0~1'
      );
      assert.ok(
        typeof payload.combinedScore === 'number' && payload.combinedScore >= 0 && payload.combinedScore <= 1,
        'combinedScore는 0~1'
      );
      assert.ok(VALID_LEVELS.has(String(payload.threatLevel)), `threatLevel 유효: ${payload.threatLevel}`);
      assert.ok(Array.isArray(payload.matchedRules), 'matchedRules 배열');
      assert.ok(Array.isArray(payload.anomalyReasons), 'anomalyReasons 배열');
      assert.equal(payload.llmReview, null, 'LLM 게이트 비활성 → llmReview null');
      assert.equal(typeof payload.sourceIp, 'string');
      assert.ok(String(payload.sourceIp).length > 0, 'sourceIp 비어 있지 않음');
    }

    // SQLi 페이로드 json 샘플 — 결정론적 규칙 적중 + ATT&CK 매핑 증명
    {
      const sqliSample = SAMPLES.find((s) => s.raw.includes('UNION SELECT'));
      assert.ok(sqliSample);
      const row = byRaw.get(sqliSample.raw);
      assert.ok(row);
      const matched = row.payload.matchedRules as Array<{ ruleId: string; attackId: string }>;
      assert.ok(
        matched.some((rule) => rule.ruleId === 'TG-SQLI-001'),
        'SQLi 페이로드는 TG-SQLI-001에 적중해야 함'
      );
      assert.equal(row.payload.attackId, 'T1190', '최고 점수 규칙의 ATT&CK ID로 매핑');
      assert.equal(row.payload.cweId, 'CWE-89');
      assert.ok((row.payload.ruleScore as number) >= 0.9, 'SQLi 규칙 점수 0.9');
      assert.notEqual(row.payload.threatLevel, 'SAFE', '탐지된 이벤트는 SAFE가 아니어야 함');
      assert.equal(row.payload.matchedBy, 'Sigma Rule', 'LLM 미호출 → Sigma Rule');
    }

    // =========================================================================
    // 4) 상태 API — 인증 게이트 + 큐 진단 + 테넌트 스코프 포맷 통계
    // =========================================================================
    {
      const anon = await fetch(`${origin}${STATUS}`);
      assert.equal(anon.status, 401, 'status는 세션 인증 필요(공개 경로 아님)');

      // 큐가 완전히 비어 있을 때까지 대기 — depth/consumed 단정 레이스 방지.
      // consumed는 "메시지(배치)" 단위다 — 9항목 배치는 1메시지로 적재되므로
      // consumed >= 1이면 충분하고, 항목 단위 완성은 포맷 통계 합으로 검증한다.
      const drained = await waitFor(
        async () => {
          const res = await fetch(`${origin}${STATUS}`, { headers: authHeaders(cookie) });
          assert.equal(res.status, 200);
          return (await res.json()) as StatusResponse;
        },
        (status) => status.queue.depth === 0 && status.queue.consumed >= 1
      );

      assert.equal(drained.queue.backend, 'memory', 'REDIS_URL 없음 → 인메모리 큐');
      assert.equal(drained.queue.errors, 0, '컨슈머 오류 0건');
      assert.ok(drained.queue.eps >= 0, 'EPS는 0 이상');
      assert.equal(drained.queue.enqueued, drained.queue.consumed + drained.queue.dropped);

      const formatNames = drained.formats.map((f) => f.format).sort();
      assert.deepEqual(
        formatNames,
        SAMPLES.map((s) => s.format).sort(),
        '포맷 통계는 전송한 9포맷과 일치'
      );
      for (const stat of drained.formats) {
        assert.ok(stat.total >= 1, `${stat.format} total >= 1`);
        assert.equal(stat.full, stat.total, `${stat.format}는 전부 FULL 파싱`);
        assert.equal(stat.partial, 0);
      }
      const totalSum = drained.formats.reduce((sum, f) => sum + f.total, 0);
      assert.equal(totalSum, SAMPLES.length, '포맷 통계 합 = 9건');
    }

    // =========================================================================
    // 5) 테넌트 격리 — 다른 테넌트는 이벤트/포맷 통계 모두 비어 있음
    // =========================================================================
    {
      const otherCookie = await signInDev(origin, 'admin@othertenant.local');
      const otherEvents = await (async () => {
        const res = await fetch(`${origin}/api/persist/events`, { headers: authHeaders(otherCookie) });
        assert.equal(res.status, 200);
        const body = (await res.json()) as { events?: PersistedEventRow[] };
        return body.events ?? [];
      })();
      assert.equal(otherEvents.length, 0, '교차 테넌트 이벤트 없음');

      const otherStatus = await (async () => {
        const res = await fetch(`${origin}${STATUS}`, { headers: authHeaders(otherCookie) });
        assert.equal(res.status, 200);
        return (await res.json()) as StatusResponse;
      })();
      assert.equal(otherStatus.formats.length, 0, '교차 테넌트 포맷 통계 없음(열거 방지)');
      // 큐 진단은 전역 운영 지표이므로 값이 존재한다(내용 미포함).
      assert.equal(typeof otherStatus.queue.backend, 'string');
    }
  } finally {
    await stopIngestionConsumer();
    await resetIngestionQueueForTests();
    resetIngestRouterForTests();
    resetIngestionStatsForTests();
    resetPersistStore();
    if (server) {
      await new Promise<void>((resolve) => server?.close(() => resolve()));
      server = null;
    }
  }
});