/**
 * 샘플로그 장비별 수집 스크립트 — 운영(prod) API 인제스트.
 *
 * 실행:
 *   PROD_BASE_URL=https://certthreatgraph-secops.vercel.app \
 *   PROD_ADMIN_EMAIL=admin@certlab.work PROD_ADMIN_PASSWORD='<비밀번호>' \
 *   npx tsx scripts/ingest_sample_logs.ts
 *
 * 흐름:
 *   1. Better Auth 로그인(POST /api/auth/sign-in/email) → 세션 쿠키 수집
 *   2. GET /api/auth/get-session 으로 신원/테넌트 확인
 *   3. POST /api/analyze-logs 2회
 *      - 호출 ①: 장비별 connectorEntries 4종
 *        (waf_sample.cef → WAF/CEF, api_gateway.jsonl → API-GW WAF/JSON,
 *         nginx_access.clf → Nginx/CLF, pgaudit_sample.csv → DB-Audit/CSV)
 *      - 호출 ②: mixed_security.txt → rawLogs + auto-heterogeneous 라인별 라우팅.
 *        connectorEntries는 컬렉터당 deviceCategory 1개를 강제하므로(app.ts의
 *        forcedDeviceCategory 우선 로직) 이기종 혼합 파일의 라인별 장비 분류와
 *        결합할 수 없다 → 제품의 이기종 원본 업로드 경로(rawLogs 기본값
 *        'auto-heterogeneous')를 사용한다.
 *   4. 분석 이벤트를 POST /api/persist/events 로 영속화(운영 UI 자동 저장과 동일 동작)
 *   5. GET /api/persist/events 로 영속화 검증, GET /api/persist/labels 조회
 *   6. 분석 응답을 reports/sample_ingestion/api_responses/ 에 저장
 *      (generate_sample_reports.ts 의 입력)
 *
 * 보안: 자격 증명은 환경 변수로만 전달하고 어떤 로그에도 출력하지 않는다.
 *       세션 쿠키는 메모리에서만 유지한다.
 */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { AnalyzedEvent, LogCollectionBatch, LabelStatus } from '../src/types/security.ts';

const BASE_URL = (process.env.PROD_BASE_URL ?? 'https://certthreatgraph-secops.vercel.app').replace(/\/+$/, '');
const EMAIL = process.env.PROD_ADMIN_EMAIL ?? '';
const PASSWORD = process.env.PROD_ADMIN_PASSWORD ?? '';

if (!EMAIL || !PASSWORD) {
  console.error('[ingest] PROD_ADMIN_EMAIL / PROD_ADMIN_PASSWORD 환경 변수가 필요합니다.');
  process.exit(1);
}

const REPO_ROOT = resolve(import.meta.dirname, '..');
const SAMPLE_DIR = join(REPO_ROOT, 'sample_logs');
const OUT_DIR = join(REPO_ROOT, 'reports', 'sample_ingestion', 'api_responses');

/** 분석 기간 — 샘플 로그가 발생한 2026-12-08 하루로 고정해 합성 타임스탬프를 일관되게 만든다. */
const PERIOD_START = '2026-12-08T00:00:00.000Z';
const PERIOD_END = '2026-12-08T23:59:59.000Z';

interface AnalyzeResponse {
  events: AnalyzedEvent[];
  batchSummary: LogCollectionBatch;
  isBatchKillChain: boolean;
  usedFallback: boolean;
  llmFallbackReason: 'disabled' | 'daily-limit' | null;
  excludedLineCount: number;
  lineLimitNotice?: string;
}

interface ConnectorEntry {
  connectorId: string;
  vendor: string;
  sourceType: 'WAF' | 'Nginx' | 'DB-Audit';
  deviceCategory: '단일 보안장비' | '서버/클라우드' | '데이터베이스';
  fileFormat: 'cef' | 'json' | 'clf' | 'csv';
  rawLogs: string;
}

const requestTimeoutMs = 30_000;

async function parseJson<T>(res: Response, label: string): Promise<T> {
  const text = await res.text();
  if (!res.ok) {
    throw new Error(`${label} 실패: HTTP ${res.status} — ${text.slice(0, 500)}`);
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(`${label} 실패: JSON 파싱 오류 — ${text.slice(0, 200)}`);
  }
}

/** Set-Cookie 헤더에서 세션 쿠키 이름=value 쌍만 추출한다. */
function extractSessionCookies(res: Response): Map<string, string> {
  const cookies = new Map<string, string>();
  for (const raw of res.headers.getSetCookie()) {
    const [pair] = raw.split(';');
    const name = pair.split('=')[0]?.trim() ?? '';
    if (name.toLowerCase().includes('session_token')) {
      cookies.set(name, pair.trim());
    }
  }
  return cookies;
}

async function main(): Promise<void> {
  // 1. 로그인 (Better Auth는 state-changing 요청에 Origin 헤더 검증을 요구함)
  const signInRes = await fetch(`${BASE_URL}/api/auth/sign-in/email`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Origin: BASE_URL,
    },
    body: JSON.stringify({ email: EMAIL, password: PASSWORD }),
    signal: AbortSignal.timeout(requestTimeoutMs),
  });
  const signInBody = await parseJson<{ user?: { email?: string; role?: string; tenantId?: string } }>(
    signInRes,
    '로그인'
  );
  const cookies = extractSessionCookies(signInRes);
  if (cookies.size === 0) {
    throw new Error('로그인 응답에 세션 쿠키가 없습니다.');
  }
  const cookieHeader = Array.from(cookies.values()).join('; ');
  console.log(`[1/6] 로그인 성공 — ${signInBody.user?.email ?? '(이메일 미표시)'} (tenant: ${signInBody.user?.tenantId ?? '미표시'})`);

  const authFetch = (path: string, init: RequestInit = {}): Promise<Response> =>
    fetch(`${BASE_URL}${path}`, {
      ...init,
      headers: { Cookie: cookieHeader, ...(init.headers as Record<string, string> | undefined) },
      signal: AbortSignal.timeout(requestTimeoutMs),
    });

  // 2. 세션 확인
  const session = await parseJson<{
    user?: { email?: string; role?: string; tenantId?: string };
    session?: { expiresAt?: string };
  } | null>(await authFetch('/api/auth/get-session'), 'get-session');
  if (!session?.user) {
    throw new Error('세션 조회 실패 — get-session 이 null을 반환했습니다.');
  }
  console.log(`[2/6] 세션 확인 — role=${session.user.role ?? '미표시'}, tenantId=${session.user.tenantId ?? '미표시'}, expires=${session.session?.expiresAt ?? '미표시'}`);

  // 3-1. 샘플 파일 로드
  const readSample = (name: string): string => {
    const text = readFileSync(join(SAMPLE_DIR, name), 'utf8').trim();
    if (!text) throw new Error(`샘플 파일이 비어 있습니다: ${name}`);
    return text;
  };
  const wafCef = readSample('waf_sample.cef');
  const apiGwJsonl = readSample('api_gateway.jsonl');
  const nginxClf = readSample('nginx_access.clf');
  const pgauditCsv = readSample('pgaudit_sample.csv');
  const mixedTxt = readSample('mixed_security.txt');

  // 3-2. 호출 ① — 장비별 커넥터 4종
  const connectorEntries: ConnectorEntry[] = [
    {
      connectorId: 'COL-SMP-WAF-01',
      vendor: 'ThreatGraph WAF',
      sourceType: 'WAF',
      deviceCategory: '단일 보안장비',
      fileFormat: 'cef',
      rawLogs: wafCef,
    },
    {
      connectorId: 'COL-SMP-APIGW-02',
      vendor: 'API Gateway WAF',
      sourceType: 'WAF',
      deviceCategory: '단일 보안장비',
      fileFormat: 'json',
      rawLogs: apiGwJsonl,
    },
    {
      connectorId: 'COL-SMP-NGINX-03',
      vendor: 'Nginx',
      sourceType: 'Nginx',
      deviceCategory: '서버/클라우드',
      fileFormat: 'clf',
      rawLogs: nginxClf,
    },
    {
      connectorId: 'COL-SMP-DB-04',
      vendor: 'PostgreSQL pgaudit',
      sourceType: 'DB-Audit',
      deviceCategory: '데이터베이스',
      fileFormat: 'csv',
      rawLogs: pgauditCsv,
    },
  ];

  const devicesRes = await authFetch('/api/analyze-logs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      collectionMode: 'batch-upload',
      fileFormat: 'auto',
      periodStart: PERIOD_START,
      periodEnd: PERIOD_END,
      batchName: '샘플로그 수집 — 장비별 커넥터 4종 (2026-12-08)',
      connectorEntries,
    }),
  });
  const devicesBody = await parseJson<AnalyzeResponse>(devicesRes, 'analyze-logs(장비별 커넥터)');
  console.log(
    `[3/6] 장비별 분석 완료 — events=${devicesBody.events.length}, ` +
      `suppress=${devicesBody.batchSummary.suppressedCount}, usedFallback=${devicesBody.usedFallback}, ` +
      `excluded=${devicesBody.excludedLineCount}, batch=${devicesBody.batchSummary.id}`
  );

  // 3-3. 호출 ② — 이기종 혼합 스트림 (라인별 라우팅)
  const mixedRes = await authFetch('/api/analyze-logs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      collectionMode: 'batch-upload',
      fileFormat: 'auto',
      sourceType: 'auto-heterogeneous',
      periodStart: PERIOD_START,
      periodEnd: PERIOD_END,
      batchName: '샘플로그 수집 — 이기종 혼합 스트림 (2026-12-08)',
      rawLogs: mixedTxt,
    }),
  });
  const mixedBody = await parseJson<AnalyzeResponse>(mixedRes, 'analyze-logs(이기종 혼합)');
  console.log(
    `      이기종 분석 완료 — events=${mixedBody.events.length}, ` +
      `suppress=${mixedBody.batchSummary.suppressedCount}, usedFallback=${mixedBody.usedFallback}, ` +
      `excluded=${mixedBody.excludedLineCount}, batch=${mixedBody.batchSummary.id}`
  );

  const allEvents = [...devicesBody.events, ...mixedBody.events];
  if (devicesBody.excludedLineCount > 0 || mixedBody.excludedLineCount > 0) {
    console.warn('[ingest] 경고: 분석 한도(25줄)를 초과해 일부 라인이 제외되었습니다.');
  }

  // 4. 영속화 (운영 UI의 자동 저장과 동일 — tenant 스코프 upsert)
  const persistRes = await authFetch('/api/persist/events', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ events: allEvents.map((event) => ({ id: event.id, payload: event })) }),
  });
  const persistBody = await parseJson<{ ok: boolean; saved: number }>(persistRes, 'persist/events');
  console.log(`[4/6] 영속화 완료 — saved=${persistBody.saved}`);

  // 5. 영속화 검증 + 라벨 조회
  const loaded = await parseJson<{ events: AnalyzedEvent[] }>(
    await authFetch('/api/persist/events'),
    'persist/events 조회'
  );
  const persistedIds = new Set(loaded.events.map((event) => event.id));
  const missing = allEvents.filter((event) => !persistedIds.has(event.id));
  console.log(`[5/6] 영속화 검증 — DB 전체=${loaded.events.length}건, 이번 수집 ${allEvents.length}건 중 누락=${missing.length}건`);
  if (missing.length > 0) {
    throw new Error(`영속화 누락: ${missing.map((event) => event.id).join(', ')}`);
  }

  const labelsBody = await parseJson<{ labels: Record<string, LabelStatus> }>(
    await authFetch('/api/persist/labels'),
    'persist/labels 조회'
  );

  // 6. 응답 저장 (리포트 생성 스크립트의 입력)
  mkdirSync(OUT_DIR, { recursive: true });
  writeFileSync(join(OUT_DIR, 'analyze_devices.json'), JSON.stringify(devicesBody, null, 2), 'utf8');
  writeFileSync(join(OUT_DIR, 'analyze_mixed.json'), JSON.stringify(mixedBody, null, 2), 'utf8');
  writeFileSync(join(OUT_DIR, 'persisted_labels.json'), JSON.stringify(labelsBody, null, 2), 'utf8');
  console.log(`[6/6] 응답 저장 — ${OUT_DIR}`);

  console.log('\n[요약]');
  for (const batch of [devicesBody.batchSummary, mixedBody.batchSummary]) {
    console.log(`  - ${batch.id} | ${batch.name} | lines=${batch.totalLines} active=${batch.activeCount} suppressed=${batch.suppressedCount}`);
  }
  console.log(`  - 총 이벤트 ${allEvents.length}건 (고정 ID — 재분석/upsert 시 중복 없음)`);
}

main().catch((err: unknown) => {
  console.error(`[ingest] 치명 오류: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});