/**
 * 9종 로그 인제스트 통합 검증 스크립트 — POST /api/v1/ingest/webhook.
 *
 * 실행:
 *   node --env-file=.env --import tsx scripts/test-9formats.ts
 *
 * 환경 변수:
 *   INGEST_BASE_URL   기본 http://localhost:13100 (루프백 Docker 앱)
 *   INGEST_API_KEY    필수 — 웹훅 X-API-Key 원시 키(.env의 INGEST_API_KEYS 해시 대응 키)
 *   DATABASE_URL      필수 — 영속화 검증용 읽기 전용 조회(Docker: 127.0.0.1:15432)
 *   TENANT_ID         기본 certlab — INGEST_API_KEYS 맵의 테넌트와 동일해야 한다
 *   POLL_TIMEOUT_SEC  기본 30 — 큐 소비 대기 최대 시간
 *
 * 흐름:
 *   1. GET /api/health 생존 확인
 *   2. 9종 샘플(CEF/LEEF/JSON/GELF/Syslog/CLF/WELF/Key=Value/CSV) 각 1건을
 *      웹훅에 전송 → 202 Accepted + accepted=9 기대
 *   3. Postgres(events 테이블, 테넌트 스코프) 폴링 검증:
 *      - 포맷별 NEVT-* 이벤트 1건 이상 적재
 *      - ruleScore/anomalyScore/combinedScore/threatLevel/parseStatus 계산·저장 확인
 *   4. 검증 표 출력, 실패 시 exit 1
 *
 * 보안: 자격 증명은 환경 변수로만 전달하고 어떤 출력에도 키를 노출하지 않는다.
 *       DB는 SELECT만 사용한다(쓰기/삭제 금지).
 */
import { Pool } from 'pg';

const BASE_URL = (process.env.INGEST_BASE_URL ?? 'http://localhost:13100').replace(/\/+$/, '');
const API_KEY = process.env.INGEST_API_KEY ?? '';
const DATABASE_URL = process.env.DATABASE_URL ?? '';
const TENANT_ID = process.env.TENANT_ID ?? 'certlab';
const POLL_TIMEOUT_SEC = Number(process.env.POLL_TIMEOUT_SEC ?? '30');
const POLL_INTERVAL_MS = 500;

if (!API_KEY) {
  console.error('[test-9formats] INGEST_API_KEY 환경 변수가 필요합니다(웹훅 X-API-Key 원시 키).');
  process.exit(1);
}
if (!DATABASE_URL) {
  console.error('[test-9formats] DATABASE_URL 환경 변수가 필요합니다(영속화 검증).');
  process.exit(1);
}

const nowIso = new Date().toISOString();

// 9종 포맷 샘플 — 포맷 힌트 없이 콘텐츠 시그니처로 자동 감지되어야 한다.
const SAMPLES: Array<{ format: string; raw: string }> = [
  {
    format: 'cef',
    raw: 'CEF:0|ThreatGraph|NetProtector|2.1|100|Blocked outbound connection|8|src=198.51.100.71 dst=10.9.0.9 spt=55123 dpt=6667 msg=IRC C2 channel attempt blocked',
  },
  {
    format: 'leef',
    raw: 'LEEF:2.0|ThreatGraph|SecGate|Malware|301|7|src=198.51.100.72 dst=10.10.0.10 usr=svc-ghost cat=Malware',
  },
  {
    format: 'json',
    raw: JSON.stringify({
      timestamp: nowIso,
      src_ip: '198.51.100.73',
      dst_ip: '10.11.0.11',
      user: 'jdoe',
      action: 'deny',
      message: "blocked request: id=1' UNION SELECT password FROM users--",
    }),
  },
  {
    format: 'gelf',
    raw: JSON.stringify({
      version: '1.1',
      host: 'ingest-gw',
      short_message: 'TCP connection from 203.0.113.99 to 10.12.0.12 port 443 refused',
      level: 5,
      timestamp: Date.now() / 1000,
    }),
  },
  {
    format: 'syslog',
    raw: '<34>Oct 11 22:14:15 fw-edge-01 sshd[2317]: Failed password for root from 203.0.113.90 port 51888 ssh2',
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
    format: 'kv',
    raw: `ts=${nowIso} src=198.51.100.70 dst=10.8.0.7 proto=TCP sport=49152 dport=22 action=accept`,
  },
  {
    format: 'csv',
    raw: `${nowIso},192.0.2.60,10.7.0.5,443,GET,/status,200,98`,
  },
];

interface FormatRow {
  fmt: string;
  n: number;
  rule_ok: boolean;
  anomaly_ok: boolean;
  combined_ok: boolean;
  level_ok: boolean;
  parse_ok: boolean;
}

async function main(): Promise<void> {
  // 1) 생존 확인
  const healthResp = await fetch(`${BASE_URL}/api/health`);
  if (!healthResp.ok) {
    console.error(`[test-9formats] 서버 unhealthy — /api/health ${healthResp.status}`);
    process.exit(1);
  }
  console.log(`[test-9formats] 서버 확인: ${BASE_URL}`);

  // 2) 웹훅 전송 — 202 + accepted=9 기대
  const cutoff = new Date(Date.now() - 120_000); // 전송 시작 2분 전 — 기존 데이터와 구분
  const webhookResp = await fetch(`${BASE_URL}/api/v1/ingest/webhook`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': API_KEY },
    body: JSON.stringify({ logs: SAMPLES.map((s) => ({ raw: s.raw })) }),
  });
  const webhookBody = (await webhookResp.json().catch(() => ({}))) as { accepted?: number };
  if (webhookResp.status !== 202 || webhookBody.accepted !== SAMPLES.length) {
    console.error(
      `[test-9formats] 웹훅 기대값 불일치 — HTTP ${webhookResp.status}, accepted=${String(webhookBody.accepted)}`
    );
    process.exit(1);
  }
  console.log(`[test-9formats] 웹훅 202 Accepted — ${webhookBody.accepted}건 큐 적재 확인`);

  // 3) Postgres 폴링 검증 (읽기 전용)
  const pool = new Pool({ connectionString: DATABASE_URL, max: 1, connectionTimeoutMillis: 5_000 });
  const deadline = Date.now() + POLL_TIMEOUT_SEC * 1000;
  let rows: FormatRow[] = [];
  try {
    while (Date.now() < deadline) {
      const result = await pool.query(
        `SELECT payload->>'format' AS fmt,
                count(*)::int AS n,
                bool_and(payload ? 'ruleScore') AS rule_ok,
                bool_and(payload ? 'anomalyScore') AS anomaly_ok,
                bool_and(payload ? 'combinedScore') AS combined_ok,
                bool_and(payload ? 'threatLevel') AS level_ok,
                bool_and(payload ? 'parseStatus') AS parse_ok
         FROM events
         WHERE tenant_id = $1 AND id LIKE 'NEVT-%' AND created_at >= $2
         GROUP BY payload->>'format'`,
        [TENANT_ID, cutoff]
      );
      rows = result.rows as FormatRow[];
      const found = new Set(rows.map((r) => r.fmt));
      if (SAMPLES.every((s) => found.has(s.format))) break;
      await new Promise((resolve) => setTimeout(resolve, POLL_INTERVAL_MS));
    }
  } finally {
    await pool.end();
  }

  // 4) 검증 표 출력 + 판정
  const foundFormats = new Set(rows.map((r) => r.fmt));
  const expectedFormats = SAMPLES.map((s) => s.format);
  const missing = expectedFormats.filter((f) => !foundFormats.has(f));
  const scoreBroken = rows.filter(
    (r) => !(r.rule_ok && r.anomaly_ok && r.combined_ok && r.level_ok && r.parse_ok)
  );

  console.log('');
  console.log('format   | count | rule | anomaly | combined | level | parse');
  console.log('---------+-------+------+---------+----------+-------+------');
  for (const fmt of expectedFormats) {
    const row = rows.find((r) => r.fmt === fmt);
    if (!row) {
      console.log(`${fmt.padEnd(8)} |   0   |   -  |    -    |    -     |   -   |   -`);
      continue;
    }
    const mark = (ok: boolean) => (ok ? ' OK ' : 'FAIL');
    console.log(
      `${fmt.padEnd(8)} | ${String(row.n).padStart(5)} |${mark(row.rule_ok)}|${mark(row.anomaly_ok)}|${mark(row.combined_ok)}   |${mark(row.level_ok)}|${mark(row.parse_ok)}`
    );
  }
  console.log('');

  if (missing.length > 0) {
    console.error(`[test-9formats] 실패 — 미적재 포맷: ${missing.join(', ')}`);
    process.exit(1);
  }
  if (scoreBroken.length > 0) {
    console.error(
      `[test-9formats] 실패 — 점수/등급/파싱 상태 누락 포맷: ${scoreBroken.map((r) => r.fmt).join(', ')}`
    );
    process.exit(1);
  }
  console.log('[test-9formats] PASS — 9종 포맷 전부 파싱·하이브리드 점수 계산·영속화 확인');
}

main().catch((err: unknown) => {
  console.error('[test-9formats] 치명 오류:', err instanceof Error ? err.message : err);
  process.exit(1);
});
