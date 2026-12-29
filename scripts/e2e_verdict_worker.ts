/**
 * [P3] LLM 판정 근거 워커 — 실모델 e2e 검증 스크립트 (턴키).
 *
 * 실행: `npm run e2e:verdict` (LM Studio 코더)
 *       `npm run e2e:verdict -- --engine strata` (로드된 Strata 실모델)
 *
 * 옵션:
 *   --mock               실모델 없이 내장 가상 OpenAI 호환 서버로 HTTP 배선 검증
 *   --base-url <url>     이미 떠 있는 dev 서버 사용(반드시 LLM_VERDICT_* env로 기동)
 *   --model <id>         모델 ID 지정(기본: 선택 엔진에서 로드된 모델 자동 감지)
 *   --engine <name>      lmstudio(기본) | strata — 실모델 공급 엔진 선택
 *   --port <n>           서버 spawn 전용 포트(기본 3211 — 사용자 dev 서버 3210 점유 안 함)
 *   --poll-timeout <ms>  워커 판정 캐시 도착 대기(기본 120000)
 *
 * 엔진 가드레일(단일 엔진 원칙 — 32GB 통합 메모리 공유):
 *   - LM Studio 모델 미로드 → 중단 후 수동 절차 안내(Strata 언로드가 선행되어야 함)
 *   - Strata ⊕ LM Studio 모델 동시 로드 → 중단(OOM·가드레일 차단 위험)
 *   - LLM 엔드포인트는 루프백(127.0.0.1/localhost)만 허용
 *   - 스크립트는 절대 모델 로드(lms load)를 시도하지 않는다 — JITL 자동 로드 유발 요청도 전송하지 않음
 *   - --engine strata: 이미 로드된 Strata(127.0.0.1:8080)를 공급 엔진으로 사용한다.
 *     LM Studio 모델이 로드돼 있지 않음을(lms ps) 전제로 하며 동시 로드면 중단된다.
 *     엔진 전환 없이 실모델 e2e를 완료하는 경로다(증분 검증 완료 시 기본값 불변).
 *
 * 검증 흐름(성공 경로):
 *   local-dev 로그인 → SSRF 이벤트 시드(persist) → 계약 API 조회(휴리스틱 확인)
 *   → verdict 폴링(source: heuristic → worker 전이 + 지연 측정)
 *   → 계약 재조회(xai.llm_verdict/labeling.verdict의 LLM 산출물 대체 확인)
 *
 * 단위 테스트(tests/v1-verdict-worker.test.ts)가 가상 서버로 워커 로직을 검증하는 것과
 * 달리, 이 스크립트는 실모델·실 dev 서버·실 인증/지속화 경로를 종합 검증한다.
 */
import { spawn, execFile, type ChildProcess } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const REPO_ROOT = resolve(import.meta.dirname, '..');

// ---------------------------------------------------------------------------
// 옵션 파싱
// ---------------------------------------------------------------------------

interface Options {
  mock: boolean;
  engine: 'lmstudio' | 'strata';
  baseUrl: string | null;
  model: string | null;
  port: number;
  pollTimeoutMs: number;
}

function parseArgs(argv: string[]): Options {
  const opts: Options = {
    mock: false,
    engine: 'lmstudio',
    baseUrl: null,
    model: null,
    port: 3211,
    pollTimeoutMs: 120_000,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--mock') {
      opts.mock = true;
    } else if (arg === '--engine') {
      const value = argv[i + 1];
      if (value !== 'lmstudio' && value !== 'strata') {
        throw new Error(`--engine은 lmstudio|strata여야 합니다(받음: ${value ?? '없음'})`);
      }
      opts.engine = value;
      i += 1;
    } else if (arg === '--base-url') {
      opts.baseUrl = argv[i + 1] ?? null;
      i += 1;
    } else if (arg === '--model') {
      opts.model = argv[i + 1] ?? null;
      i += 1;
    } else if (arg === '--port') {
      opts.port = Number(argv[i + 1]);
      i += 1;
    } else if (arg === '--poll-timeout') {
      opts.pollTimeoutMs = Number(argv[i + 1]);
      i += 1;
    }
  }
  if (!Number.isFinite(opts.port) || opts.port <= 0 || opts.port > 65_535) {
    throw new Error(`--port는 1~65535 정수여야 합니다(받음: ${argv.join(' ')})`);
  }
  if (!Number.isFinite(opts.pollTimeoutMs) || opts.pollTimeoutMs < 1_000) {
    throw new Error(`--poll-timeout은 1000 이상 정수(ms)여야 합니다`);
  }
  return opts;
}

// ---------------------------------------------------------------------------
// 결과 수집기(smoke 스크립트와 동일한 출력 규격)
// ---------------------------------------------------------------------------

interface CheckResult {
  name: string;
  ok: boolean;
  detail: string;
  skipped?: boolean;
}

const results: CheckResult[] = [];

function record(name: string, ok: boolean, detail = '', skipped = false): void {
  results.push({ name, ok, detail, skipped });
  const mark = skipped ? '−' : ok ? '✓' : '✗';
  console.log(`  ${mark} ${name}${detail ? ` — ${detail}` : ''}`);
}

function printSummary(): number {
  const passed = results.filter((r) => r.ok && !r.skipped).length;
  const failed = results.filter((r) => !r.ok && !r.skipped).length;
  const skipped = results.filter((r) => r.skipped).length;
  console.log(`\n결과: ${passed}/${passed + failed} 통과` + (skipped > 0 ? ` (건너뜀 ${skipped})` : ''));
  return failed === 0 ? 0 : 1;
}

// ---------------------------------------------------------------------------
// HTTP 헬퍼
// ---------------------------------------------------------------------------

const JSON_HEADERS = { 'content-type': 'application/json' } as const;

async function fetchJson(url: string, init: RequestInit = {}, timeoutMs = 10_000): Promise<Response> {
  return fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '[::1]' || hostname === '::1';
}

// ---------------------------------------------------------------------------
// 엔진 상태 점검(단일 엔진 원칙)
// ---------------------------------------------------------------------------

interface LmState {
  serverReachable: boolean;
  availableModels: string[];
  loadedModels: string[];
  lmsAvailable: boolean;
}

async function probeLmStudio(): Promise<LmState> {
  const state: LmState = {
    serverReachable: false,
    availableModels: [],
    loadedModels: [],
    lmsAvailable: false,
  };
  try {
    const resp = await fetchJson('http://127.0.0.1:1235/v1/models', {}, 3_000);
    if (resp.ok) {
      state.serverReachable = true;
      const body = (await resp.json()) as { data?: Array<{ id?: unknown }> };
      if (Array.isArray(body.data)) {
        state.availableModels = body.data
          .map((m) => (typeof m.id === 'string' ? m.id : ''))
          .filter((id) => id.length > 0);
      }
    }
  } catch {
    state.serverReachable = false;
  }
  // lms CLI로 실제 로드 상태 확인(요청을 유발하지 않는 유일한 방법)
  const lmsBin = (await (async () => {
    for (const candidate of ['lms', join(homedir(), '.lmstudio', 'bin', 'lms')]) {
      try {
        await execFileAsync(candidate, ['--version'], { timeout: 5_000 });
        return candidate;
      } catch {
        /* 다음 후보 */
      }
    }
    return null;
  })());
  if (lmsBin !== null) {
    state.lmsAvailable = true;
    try {
      const { stdout } = await execFileAsync(lmsBin, ['ps', '--json'], { timeout: 10_000 });
      const parsed: unknown = JSON.parse(stdout);
      if (Array.isArray(parsed)) {
        state.loadedModels = parsed
          .map((entry) => {
            if (typeof entry === 'string') return entry;
            if (typeof entry === 'object' && entry !== null) {
              const rec = entry as Record<string, unknown>;
              for (const key of ['identifier', 'id', 'model', 'path']) {
                if (typeof rec[key] === 'string') return rec[key] as string;
              }
            }
            return '';
          })
          .filter((id) => id.length > 0);
      }
    } catch {
      state.lmsAvailable = false;
    }
  }
  return state;
}

async function isStrataLoaded(): Promise<boolean> {
  try {
    const resp = await fetchJson('http://127.0.0.1:8080/v1/models', {}, 3_000);
    if (!resp.ok) return false;
    const body = (await resp.json()) as { data?: Array<{ status?: { value?: unknown } }> };
    if (!Array.isArray(body.data)) return false;
    return body.data.some((m) => m?.status?.value === 'loaded');
  } catch {
    return false;
  }
}

interface StrataState {
  reachable: boolean;
  loadedModels: string[];
}

/** Strata(127.0.0.1:8080) 도달성 + status=loaded 모델 목록. (--engine strata 전용) */
async function probeStrata(): Promise<StrataState> {
  const state: StrataState = { reachable: false, loadedModels: [] };
  try {
    const resp = await fetchJson('http://127.0.0.1:8080/v1/models', {}, 3_000);
    if (!resp.ok) return state;
    state.reachable = true;
    const body = (await resp.json()) as {
      data?: Array<{ id?: unknown; status?: { value?: unknown } }>;
    };
    if (Array.isArray(body.data)) {
      state.loadedModels = body.data
        .filter((m) => m?.status?.value === 'loaded' && typeof m.id === 'string' && m.id.length > 0)
        .map((m) => m.id as string);
    }
  } catch {
    state.reachable = false;
  }
  return state;
}

function pickVerdictModel(lm: LmState, override: string | null): string | null {
  if (override !== null && override.length > 0) return override;
  const nonEmbedding = (id: string): boolean => !id.includes('embed');
  const loaded = lm.loadedModels.filter(nonEmbedding);
  if (loaded.length === 1) return loaded[0];
  if (loaded.length > 1) return loaded[0];
  const available = lm.availableModels.filter(nonEmbedding);
  return available.length > 0 ? available[0] : null;
}

// ---------------------------------------------------------------------------
// 내장 가상 LLM 서버(--mock 전용)
// ---------------------------------------------------------------------------

const MOCK_VERDICT =
  '메타데이터 서비스(IMDS) 경로 접근 시도로 판단됩니다. 게이트웨이 아웃바운드 차단과 ' +
  'IMDSv2 필수화 즉시 적용을 권장합니다. SSRF 의심 트래픽입니다.';

interface MockLlm {
  origin: string;
  requests: number;
  close: () => Promise<void>;
}

async function startMockLlm(): Promise<MockLlm> {
  const counter = { count: 0 };
  const server: Server = createServer((req, res) => {
    counter.count += 1;
    res.setHeader('content-type', 'application/json');
    // 정제 로직(sanitizeVerdict)의 코드 펜스 제거 경로를 타도록 펜스를 감싼다
    res.end(JSON.stringify({ choices: [{ message: { content: '```\n' + MOCK_VERDICT + '\n```' } }] }));
  });
  await new Promise<void>((res, rej) => {
    server.once('error', rej);
    server.listen(0, '127.0.0.1', res);
  });
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('mock 포트 할당 실패');
  return {
    origin: `http://127.0.0.1:${address.port}`,
    get requests() {
      return counter.count;
    },
    close: () =>
      new Promise<void>((res, rej) => {
        server.close((err) => (err ? rej(err) : res()));
      }),
  };
}

// ---------------------------------------------------------------------------
// dev 서버 spawn(고립 환경: 임시 DEV_DATA_DIR + 전용 포트 + DATABASE_URL 제거)
// ---------------------------------------------------------------------------

interface SpawnedServer {
  child: ChildProcess;
  origin: string;
  logs: string;
  stop: () => Promise<void>;
}

const E2E_DEV_PASSWORD = 'ThreatGraph!Dev'; // auth.ts local-dev 기본값과 동일
const E2E_AUTH_SECRET = 'e2e-verdict-worker-secret-do-not-use-in-prod';

async function startDevServer(
  port: number,
  llmEndpoint: string,
  llmModel: string,
  extraEnv: Record<string, string> = {}
): Promise<SpawnedServer> {
  const dataDir = mkdtempSync(join(tmpdir(), 'tg-e2e-verdict-'));
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NODE_ENV: 'development',
    PORT: String(port),
    LOCAL_DEV_PASSWORD: E2E_DEV_PASSWORD,
    DEV_DATA_DIR: dataDir,
    // server.ts의 dotenv/config가 .env의 DATABASE_URL을 복원한다 — 키를 '존재하되
    // 빈 값'으로 선점해야 dotenv가 덮어쓰지 않고, auth/persistStore가 local-dev
    // 모드 + 파일 스토어로 강제된다(better-auth 모드의 403과 production DB 오염 방지).
    DATABASE_URL: '',
    AUTH_SECRET: E2E_AUTH_SECRET,
    TELEGRAM_BOT_TOKEN: '',
    TELEGRAM_CHAT_ID: '',
    DISABLE_HMR: 'true', // vite HMR ws 포트(24678) 충돌 방지 + 파일 감시 비활성
    LLM_VERDICT_ENDPOINT: llmEndpoint,
    LLM_VERDICT_MODEL: llmModel,
    LLM_VERDICT_WORKER_ENABLED: 'true',
    ...extraEnv,
  };
  delete env.GEMINI_API_KEY; // 결정론적 실행 — Gemini 키가 있으면 휴리스틱 경로가 바뀔 수 있음
  const child = spawn('npx', ['tsx', 'server.ts'], {
    cwd: REPO_ROOT,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  const appendLogs = (chunk: Buffer): void => {
    if (logs.length < 100_000) logs += chunk.toString('utf8');
  };
  child.stdout?.on('data', appendLogs);
  child.stderr?.on('data', appendLogs);

  const origin = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 60_000;
  let healthy = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) break;
    try {
      const resp = await fetchJson(`${origin}/api/health`, {}, 2_000);
      if (resp.ok) {
        healthy = true;
        break;
      }
    } catch {
      /* 기동 대기 */
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  if (!healthy) {
    void stopChild(child);
    throw new Error(`dev 서버 기동 실패(60초 타임아웃, 포트 ${port})\n--- 서버 로그 ---\n${logs}`);
  }
  return {
    child,
    origin,
    get logs() {
      return logs;
    },
    stop: () => stopChild(child).then(() => rmSync(dataDir, { recursive: true, force: true })),
  };
}

async function stopChild(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill('SIGTERM');
  await new Promise<void>((res) => {
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      res();
    }, 5_000);
    child.once('exit', () => {
      clearTimeout(timer);
      res();
    });
  });
}

// ---------------------------------------------------------------------------
// 시나리오 헬퍼
// ---------------------------------------------------------------------------

interface Session {
  cookie: string;
}

async function signInDev(origin: string, email: string): Promise<Session> {
  const resp = await fetchJson(
    `${origin}/api/auth/sign-in/email`,
    {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ email, password: E2E_DEV_PASSWORD }),
    },
    10_000
  );
  if (resp.status !== 200) {
    const hint =
      resp.status === 403 || resp.status === 401
        ? ' — 서버가 .env의 DATABASE_URL로 better-auth(운영) 모드로 떠 있을 수 있음. ' +
          'local-dev 모드로 떠 있는 서버인지 확인하거나 spawn 모드(기본)를 사용'
        : '';
    throw new Error(`local-dev 로그인 실패(${email}): HTTP ${resp.status}${hint}`);
  }
  const setCookies = typeof resp.headers.getSetCookie === 'function' ? resp.headers.getSetCookie() : [];
  const cookie = setCookies.find((c) => c.startsWith('tg_session='));
  if (!cookie) throw new Error(`세션 쿠키 미설정(${email})`);
  return { cookie: cookie.slice('tg_session='.length).split(';')[0] };
}

function authHeaders(cookie: string, extra: Record<string, string> = {}): Record<string, string> {
  return { ...extra, cookie: `tg_session=${cookie}` };
}

/** 계약 스키마 검증용 AnalyzedEvent payload — SSRF(T1552/CAPEC-76/CWE-918) 시나리오. */
function makeSsrfEventPayload(id: string): Record<string, unknown> {
  const timestamp = new Date(Date.now() - 10 * 60_000).toISOString();
  return {
    id,
    timestamp,
    sourceType: 'WAF',
    deviceCategory: '단일 보안장비',
    assetId: 'asset-web-01',
    targetAssetName: '주문 API 게이트웨이',
    dstIp: '10.0.0.5',
    dstPort: 443,
    sourceIp: '203.0.113.20',
    rawLog: `203.0.113.20 - - [${timestamp}] "GET /proxy?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1" 200 128 "-" "curl/8.4"`,
    attackId: 'T1552',
    tacticId: 'TA0009',
    capecId: 'CAPEC-76',
    cweId: 'CWE-918',
    matchedBy: 'Sigma + LLM',
    confidence: 93,
    baseSeverityScore: 8.0,
    assetRiskScore: 11.7,
    suppressedAsNoise: false,
    reasoningKo: 'IMDS 메타데이터 경로 접근 시도가 탐지되었습니다.',
  };
}

interface VerdictBody {
  detection_id: string;
  source: string;
  verdict: string;
  generated_at: string | null;
  worker_pending: boolean;
}

interface ContractBody {
  xai: { llm_verdict: string };
  labeling: { verdict: string };
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------------------
// 메인
// ---------------------------------------------------------------------------

async function main(): Promise<number> {
  let opts: Options;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[e2e] ${(err as Error).message}`);
    return 1;
  }

  // --- 섹션 A: 엔진 가드레일 사전 점검(--mock 제외) ---
  let llmEndpoint = 'http://127.0.0.1:1235/v1/chat/completions';
  let llmModel = 'threatgraph-verdict';
  let llmExtraEnv: Record<string, string> = {};
  let mock: MockLlm | null = null;

  if (opts.mock) {
    record('엔진 가드레일(--mock — 실제 모델 점검 건너뜀)', true, '', true);
    mock = await startMockLlm();
    llmEndpoint = `${mock.origin}/v1/chat/completions`;
    llmModel = 'mock-verdict';
  } else if (opts.engine === 'strata') {
    // [--engine strata] 이미 로드된 Strata를 공급 엔진으로 사용(엔진 전환 없음).
    // 단일 엔진 원칙: LM Studio 모델이 로드돼 있으면 중단한다.
    llmEndpoint = 'http://127.0.0.1:8080/v1/chat/completions';
    const strata = await probeStrata();
    const lm = await probeLmStudio();
    const loadedStrata = strata.loadedModels.filter((id) => !id.includes('embed'));
    const targetModel =
      opts.model ?? (loadedStrata.length > 0 ? loadedStrata[0] : null);
    const lmLoaded = lm.loadedModels.filter((id) => !id.includes('embed'));
    const dualLoaded = lm.lmsAvailable && lmLoaded.length > 0;

    record('Strata 서버 도달(127.0.0.1:8080)', strata.reachable,
      strata.reachable ? '' : '서버 다운 — Strata 구동 여부를 확인하세요');
    record('Strata 모델 로드 상태',
      targetModel !== null && strata.loadedModels.includes(targetModel),
      targetModel ?? '로드된 모델 없음 — Strata에 모델을 먼저 로드하세요');
    record('단일 엔진 원칙(LM Studio 모델 미로드)', !dualLoaded,
      dualLoaded
        ? `LM Studio 모델 로드 중(${lmLoaded[0]}) — Strata와 동시 로드 상태`
        : lm.lmsAvailable
          ? 'LM Studio 모델 미로드'
          : 'lms CLI 없음 — 로드 상태 미확인이나 Strata 단독 공급으로 진행');
    record('LLM 엔드포인트 루프백 전용', isLoopbackHost(new URL(llmEndpoint).hostname), '127.0.0.1:8080');

    const engineOk =
      strata.reachable &&
      targetModel !== null &&
      strata.loadedModels.includes(targetModel) &&
      !dualLoaded;
    if (!engineOk) {
      console.error(
        [
          '',
          '[e2e] 엔진 가드레일 미충족(--engine strata) — 실모델 e2e를 진행할 수 없습니다.',
          '',
          '수동 절차(단일 엔진 원칙, 32GB 통합 메모리 공유):',
          '  1) Strata 구동 + 모델 로드 확인: curl http://127.0.0.1:8080/v1/models',
          '  2) LM Studio 모델이 로드돼 있으면 언로드(lms unload 또는 LM Studio에서 제거)',
          '  3) npm run e2e:verdict -- --engine strata',
          '',
          '배선만 먼저 검증하려면: npm run e2e:verdict -- --mock',
          '',
        ].join('\n')
      );
      record('엔진 가드레일 종합', false);
      return printSummary();
    }
    llmModel = targetModel;
    // Strata(qwen4)는 추론 모델 — thinking-off + 넉넉한 타임아웃을 명시한다.
    llmExtraEnv = {
      LLM_VERDICT_DISABLE_THINKING: 'true',
      LLM_VERDICT_TIMEOUT_MS: '60000',
    };
  } else {
    const lm = await probeLmStudio();
    const strataLoaded = await isStrataLoaded();
    const targetModel = pickVerdictModel(lm, opts.model);

    record('LM Studio 서버 도달(127.0.0.1:1235)', lm.serverReachable, lm.serverReachable ? '' : '서버 다운 — lms server start');
    if (targetModel !== null) {
      record('LLM 모델 로드 상태(lms ps)', lm.loadedModels.includes(targetModel) || !lm.lmsAvailable,
        lm.loadedModels.includes(targetModel)
          ? targetModel
          : lm.lmsAvailable
            ? `미로드(감지: ${targetModel}) — 아래 수동 절차 참고`
            : `lms CLI 없음 — 로드 상태 미확인(감지: ${targetModel})`);
    } else {
      record('LLM 모델 감지', false, '비임베딩 모델 없음 — qwen3.8 코더 모델을 먼저 로드');
    }
    const dualLoaded = strataLoaded && targetModel !== null && lm.loadedModels.includes(targetModel);
    record('단일 엔진 원칙(Strata ⊕ LM 모델 동시 로드 아님)', !dualLoaded,
      dualLoaded ? '두 엔진 동시 로드 — 즉시 한쪽 언로드 필요(OOM 위험)' : strataLoaded ? 'Strata 로드 상태' : 'Strata 미로드');

    const endpointHost = new URL(llmEndpoint).hostname;
    record('LLM 엔드포인트 루프백 전용', isLoopbackHost(endpointHost), endpointHost);

    const engineOk =
      lm.serverReachable &&
      targetModel !== null &&
      (lm.loadedModels.includes(targetModel) || !lm.lmsAvailable) &&
      !dualLoaded;
    if (!engineOk) {
      console.error(
        [
          '',
          '[e2e] 엔진 가드레일 미충족 — 실모델 e2e를 진행할 수 없습니다.',
          '',
          '수동 절차(단일 엔진 원칙, 32GB 통합 메모리 공유):',
          '  1) Strata 언로드/종지(이 세션을 포함해 Strata 기반 작업 종료)',
          `  2) lms load "${targetModel ?? '<모델 ID>'}"`,
          '  3) npm run e2e:verdict',
          '',
          '배선만 먼저 검증하려면: npm run e2e:verdict -- --mock',
          '',
        ].join('\n')
      );
      record('엔진 가드레일 종합', false);
      return printSummary();
    }
    llmModel = targetModel;
  }

  // --- 섹션 B: 대상 dev 서버 확보 ---
  let server: SpawnedServer | null = null;
  let origin: string;
  if (opts.baseUrl !== null) {
    origin = opts.baseUrl.replace(/\/$/, '');
    try {
      const health = await fetchJson(`${origin}/api/health`, {}, 5_000);
      record('대상 서버 health(--base-url)', health.ok);
    } catch (err) {
      record('대상 서버 health(--base-url)', false, String(err));
      return printSummary();
    }
  } else {
    try {
      server = await startDevServer(opts.port, llmEndpoint, llmModel, llmExtraEnv);
      origin = server.origin;
      record('dev 서버 기동(spawn, 임시 데이터 디렉토리)', true, `port ${opts.port}`);
    } catch (err) {
      record('dev 서버 기동(spawn)', false, (err as Error).message);
      if (mock !== null) await mock.close();
      return printSummary();
    }
  }

  const exitCode = await runScenario(origin, opts, mock, server);

  // --- 정리 ---
  if (server !== null) await server.stop();
  if (mock !== null) await mock.close();
  return exitCode;
}

async function runScenario(
  origin: string,
  opts: Options,
  mock: MockLlm | null,
  server: SpawnedServer | null
): Promise<number> {
  const detectionId = `e2e-verdict-${Date.now()}`;
  try {
    // --- 섹션 C: 인증 + 시드 ---
    const session = await signInDev(origin, 'admin@acme.local');
    record('local-dev 로그인(admin@acme.local)', true);

    const seedResp = await fetchJson(
      `${origin}/api/persist/events`,
      {
        method: 'POST',
        headers: authHeaders(session.cookie, JSON_HEADERS),
        body: JSON.stringify({ events: [{ id: detectionId, payload: makeSsrfEventPayload(detectionId) }] }),
      },
      10_000
    );
    record('이벤트 시드(persistStore)', seedResp.status === 200, `HTTP ${seedResp.status}`);
    if (seedResp.status !== 200) return printSummary();

    // --- 섹션 D: 계약 API 1차 조회(휴리스틱) ---
    const contract1Resp = await fetchJson(
      `${origin}/api/v1/detections/${detectionId}`,
      { headers: authHeaders(session.cookie) },
      10_000
    );
    let heuristicVerdict = '';
    if (contract1Resp.status === 200) {
      const body = (await contract1Resp.json()) as ContractBody;
      heuristicVerdict = body.xai?.llm_verdict ?? '';
    }
    record('계약 API 조회(1차) — 휴리스틱 llm_verdict 존재', contract1Resp.status === 200 && heuristicVerdict.length > 0,
      `HTTP ${contract1Resp.status}`);

    // --- 섹션 E: verdict 폴링 — heuristic → worker 전이 ---
    const firstResp = await fetchJson(
      `${origin}/api/v1/detections/${detectionId}/verdict`,
      { headers: authHeaders(session.cookie) },
      10_000
    );
    const first = (await firstResp.json()) as VerdictBody;
    const workerPending = first.source === 'heuristic' && first.worker_pending === true;
    record('verdict 1차 — source=heuristic + worker_pending=true', workerPending,
      workerPending ? '' : `source=${first.source} pending=${String(first.worker_pending)} — 서버가 LLM_VERDICT env 없이 기동됐을 수 있음`);
    if (!workerPending) {
      if (server !== null) console.error(`--- 서버 로그 ---\n${server.logs}`);
      return printSummary();
    }

    const startedAt = Date.now();
    let workerBody: VerdictBody | null = null;
    while (Date.now() - startedAt < opts.pollTimeoutMs) {
      const resp = await fetchJson(
        `${origin}/api/v1/detections/${detectionId}/verdict`,
        { headers: authHeaders(session.cookie) },
        10_000
      );
      if (resp.status === 200) {
        const body = (await resp.json()) as VerdictBody;
        if (body.source === 'worker') {
          workerBody = body;
          break;
        }
      }
      await sleep(500);
    }
    const latencyMs = Date.now() - startedAt;
    record('워커 판정 캐시 도착(source=worker)', workerBody !== null,
      workerBody !== null ? `지연 ${latencyMs}ms` : `${opts.pollTimeoutMs}ms 초과 — 모델 생성 실패/타임아웃 의심`);
    if (workerBody === null) {
      if (server !== null) console.error(`--- 서버 로그 ---\n${server.logs}`);
      return printSummary();
    }

    // --- 섹션 F: 산출물 품질 ---
    const verdict = workerBody.verdict ?? '';
    record('판정 문장 품질 — 길이 ≤600 + 코드펜스 없음', verdict.length > 0 && verdict.length <= 601 && !verdict.includes('```'),
      `${verdict.length}자`);
    if (mock !== null) {
      record('mock 판정 내용 일치(SSRF 마커)', verdict.includes('SSRF'), mock.requests > 0 ? `${mock.requests}회 요청` : '요청 0회');
    } else {
      record('실모델 판정 내용 — 비어있지 않은 한국어 문장', /[가-힣]/.test(verdict), verdict.slice(0, 80));
    }
    console.log(`\n  판정 문장: ${verdict}\n`);

    // --- 섹션 G: 계약 재조회 — LLM 산출물 대체 확인 ---
    const contract2Resp = await fetchJson(
      `${origin}/api/v1/detections/${detectionId}`,
      { headers: authHeaders(session.cookie) },
      10_000
    );
    let replaced = false;
    if (contract2Resp.status === 200) {
      const body = (await contract2Resp.json()) as ContractBody;
      replaced = body.xai?.llm_verdict === verdict && body.labeling?.verdict === verdict;
    }
    record('계약 API 재조회 — xai/labeling 판정이 LLM 산출물로 대체', replaced, `HTTP ${contract2Resp.status}`);

    return printSummary();
  } catch (err) {
    record('시나리오 예외', false, (err as Error).message);
    if (server !== null) console.error(`--- 서버 로그 ---\n${server.logs}`);
    return printSummary();
  }
}

main()
  .then((code) => process.exit(code))
  .catch((err) => {
    console.error(`[e2e] 예상치 못한 오류: ${(err as Error).stack ?? String(err)}`);
    process.exit(1);
  });
