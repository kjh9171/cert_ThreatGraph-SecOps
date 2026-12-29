/**
 * 정답셋(ground truth) 평가 하네스 — 휴리스틱+Sigma 분류기의 오탐률/미탐률 측정.
 *
 * 실행: `npm run eval`
 *
 * 옵션:
 *   --ground-truth <path>  정답셋 JSONL 경로(기본 eval/ground-truth.jsonl)
 *   --base-url <url>       이미 떠 있는 dev 서버 사용(주의: .env의 DATABASE_URL로
 *                          better-auth 모드면 로그인이 실패할 수 있음 — spawn 모드 권장)
 *   --port <n>             서버 spawn 전용 포트(기본 3212 — dev 서버 3210/e2e 3211과 분리)
 *   --out <path>           리포트 출력 경로(기본 reports/eval/eval-<UTC>.json)
 *   --timeout-ms <ms>      엔트리당 analyze-logs 호출 타임아웃(기본 15000)
 *
 * 원리:
 *   - 정답셋의 각 엔트리를 1콜 POST /api/analyze-logs 로 분석한다(배치 한도/flatten
 *     매핑 회피 — clf/cef/syslog/kv 포맷은 라인 단위 그대로 통과한다).
 *   - 응답 이벤트의 resolved attackId 를 기대값과 비교한다:
 *       attack 엔트리  → TP(기대 기법) / wrong-technique(다른 기법으로 탐지) /
 *                        FN('', 'BENIGN', 'UNKNOWN' — 미탐)
 *       benign 엔트리  → TN('', 'BENIGN', 'UNKNOWN') / FP(공격으로 분류)
 *   - Gemini 키가 없는 고립 spawn 서버이므로 결정론적 휴리스틱+Sigma 경로로만 측정한다.
 *
 * 지표:
 *   detectionRecall   = (TP + wrong) / attacks      — 공격 중 "어떤 공격이라도" 탐지한 비율
 *   techniqueAccuracy = TP / attacks                 — 기대 기법까지 정확히 맞춘 비율
 *   missRate          = FN / (FN + TP + wrong)       — 미탐률
 *   falsePositiveRate = FP / (FP + TN)               — 오탐률
 *   precision         = TP / (TP + wrong + FP)       — 공격 판정 중 정확 판정 비율
 *   strictAccuracy    = (TP + TN) / total            — 오분류(wrong 포함)를 전부 오답으로 보는 정확도
 */
import { spawn, type ChildProcess } from 'node:child_process';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const REPO_ROOT = resolve(import.meta.dirname, '..');

// ---------------------------------------------------------------------------
// 옵션 파싱
// ---------------------------------------------------------------------------

interface Options {
  groundTruthPath: string;
  baseUrl: string | null;
  port: number;
  outPath: string | null;
  timeoutMs: number;
}

function parseArgs(argv: string[]): Options {
  const opts: Options = {
    groundTruthPath: join(REPO_ROOT, 'eval', 'ground-truth.jsonl'),
    baseUrl: null,
    port: 3212,
    outPath: null,
    timeoutMs: 15_000,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--ground-truth') {
      opts.groundTruthPath = resolve(argv[i + 1] ?? '');
      i += 1;
    } else if (arg === '--base-url') {
      opts.baseUrl = argv[i + 1] ?? null;
      i += 1;
    } else if (arg === '--port') {
      opts.port = Number(argv[i + 1]);
      i += 1;
    } else if (arg === '--out') {
      opts.outPath = resolve(argv[i + 1] ?? '');
      i += 1;
    } else if (arg === '--timeout-ms') {
      opts.timeoutMs = Number(argv[i + 1]);
      i += 1;
    }
  }
  if (!Number.isFinite(opts.port) || opts.port <= 0 || opts.port > 65_535) {
    throw new Error(`--port는 1~65535 정수여야 합니다(받음: ${argv.join(' ')})`);
  }
  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs < 1_000) {
    throw new Error(`--timeout-ms는 1000 이상 정수(ms)여야 합니다`);
  }
  return opts;
}

// ---------------------------------------------------------------------------
// 정답셋 스키마
// ---------------------------------------------------------------------------

type EntryLabel = 'attack' | 'benign';

interface GroundTruthEntry {
  id: string;
  format: string;
  rawLog: string;
  label: EntryLabel;
  expectedAttackId: string;
  acceptableAttackIds: string[];
  sigmaRuleId?: string;
  note?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function parseGroundTruthEntry(value: unknown, lineNo: number): GroundTruthEntry {
  if (!isRecord(value)) {
    throw new Error(`정답셋 ${lineNo}번째 줄: 객체가 아닙니다`);
  }
  const id = value.id;
  const format = value.format;
  const rawLog = value.rawLog;
  const label = value.label;
  const expectedAttackId = value.expectedAttackId;
  const acceptableAttackIds = value.acceptableAttackIds;
  if (typeof id !== 'string' || id.length === 0) throw new Error(`${lineNo}번째 줄: id가 올바르지 않습니다`);
  if (typeof format !== 'string' || format.length === 0) throw new Error(`${id}: format이 올바르지 않습니다`);
  if (typeof rawLog !== 'string' || rawLog.trim().length === 0) throw new Error(`${id}: rawLog가 비어 있습니다`);
  if (label !== 'attack' && label !== 'benign') throw new Error(`${id}: label은 attack|benign 이어야 합니다(받음: ${String(label)})`);
  if (typeof expectedAttackId !== 'string') throw new Error(`${id}: expectedAttackId가 문자열이 아닙니다`);
  if (!isStringArray(acceptableAttackIds)) throw new Error(`${id}: acceptableAttackIds가 문자열 배열이 아닙니다`);
  const sigmaRuleId = typeof value.sigmaRuleId === 'string' ? value.sigmaRuleId : undefined;
  const note = typeof value.note === 'string' ? value.note : undefined;
  if (label === 'attack' && expectedAttackId.length === 0) {
    throw new Error(`${id}: attack 엔트리는 expectedAttackId가 비어 있을 수 없습니다`);
  }
  return { id, format, rawLog, label, expectedAttackId, acceptableAttackIds, sigmaRuleId, note };
}

function loadGroundTruth(path: string): GroundTruthEntry[] {
  const content = readFileSync(path, 'utf8');
  const entries: GroundTruthEntry[] = [];
  const seen = new Set<string>();
  content
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .forEach((line, index) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        throw new Error(`정답셋 ${index + 1}번째 줄: JSON 파싱 실패`);
      }
      const entry = parseGroundTruthEntry(parsed, index + 1);
      if (seen.has(entry.id)) throw new Error(`정답셋 ${index + 1}번째 줄: 중복 id ${entry.id}`);
      seen.add(entry.id);
      entries.push(entry);
    });
  if (entries.length === 0) throw new Error('정답셋이 비어 있습니다');
  return entries;
}

// ---------------------------------------------------------------------------
// 판정 결과 모델
// ---------------------------------------------------------------------------

type Outcome = 'TP' | 'wrong-technique' | 'FN' | 'FP' | 'TN' | 'error';

interface EntryResult {
  id: string;
  label: EntryLabel;
  format: string;
  expectedAttackId: string;
  resolvedAttackId: string;
  matchedBy?: string;
  sigmaRuleIdExpected?: string;
  sigmaRuleIdMatched?: string;
  outcome: Outcome;
  rawLogDrift: boolean;
  note?: string;
  error?: string;
}

const BENIGN_RESOLUTIONS = new Set<string>(['', 'BENIGN', 'UNKNOWN']);

function classifyOutcome(entry: GroundTruthEntry, resolved: string): Outcome {
  if (entry.label === 'attack') {
    if (entry.acceptableAttackIds.includes(resolved)) return 'TP';
    if (BENIGN_RESOLUTIONS.has(resolved)) return 'FN';
    return 'wrong-technique';
  }
  if (entry.acceptableAttackIds.includes(resolved) || BENIGN_RESOLUTIONS.has(resolved)) return 'TN';
  return 'FP';
}

// ---------------------------------------------------------------------------
// dev 서버 spawn(e2e_verdict_worker.ts와 동일한 고립 패턴)
// ---------------------------------------------------------------------------

interface SpawnedServer {
  child: ChildProcess;
  origin: string;
  stop: () => Promise<void>;
}

const EVAL_DEV_PASSWORD = 'ThreatGraph!Dev'; // auth.ts local-dev 기본값과 동일
const EVAL_AUTH_SECRET = 'eval-ground-truth-secret-do-not-use-in-prod';

async function fetchWithTimeout(url: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  return fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
}

async function startDevServer(port: number): Promise<SpawnedServer> {
  const dataDir = mkdtempSync(join(tmpdir(), 'tg-eval-gt-'));
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NODE_ENV: 'development',
    PORT: String(port),
    LOCAL_DEV_PASSWORD: EVAL_DEV_PASSWORD,
    DEV_DATA_DIR: dataDir,
    // server.ts의 dotenv/config가 .env의 DATABASE_URL을 복원한다 — 키를 '존재하되
    // 빈 값'으로 선점해야 dotenv가 덮어쓰지 않고, local-dev 모드+파일 스토어로 강제된다.
    DATABASE_URL: '',
    AUTH_SECRET: EVAL_AUTH_SECRET,
    TELEGRAM_BOT_TOKEN: '',
    TELEGRAM_CHAT_ID: '',
    DISABLE_HMR: 'true', // vite HMR ws 포트(24678) 충돌 방지 + 파일 감시 비활성
  };
  delete env.GEMINI_API_KEY; // 결정론적 실행 — Gemini 키가 있으면 휴리스틱 경로가 바뀐다
  const child = spawn('npx', ['tsx', 'server.ts'], {
    cwd: REPO_ROOT,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  child.stdout?.on('data', (chunk: Buffer) => {
    if (logs.length < 100_000) logs += chunk.toString('utf8');
  });
  child.stderr?.on('data', (chunk: Buffer) => {
    if (logs.length < 100_000) logs += chunk.toString('utf8');
  });

  const origin = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 60_000;
  let healthy = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) break;
    try {
      const resp = await fetchWithTimeout(`${origin}/api/health`, { method: 'GET' }, 2_000);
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
    await stopChild(child);
    rmSync(dataDir, { recursive: true, force: true });
    throw new Error(`dev 서버 기동 실패(60초 타임아웃, 포트 ${port})\n--- 서버 로그 ---\n${logs}`);
  }
  return {
    child,
    origin,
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
// 인증(local-dev)
// ---------------------------------------------------------------------------

async function signInDev(origin: string, timeoutMs: number): Promise<string> {
  const resp = await fetchWithTimeout(
    `${origin}/api/auth/sign-in/email`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'admin@acme.local', password: EVAL_DEV_PASSWORD }),
    },
    Math.min(timeoutMs, 10_000)
  );
  if (resp.status !== 200) {
    const hint =
      resp.status === 403 || resp.status === 401
        ? ' — 서버가 .env의 DATABASE_URL로 better-auth(운영) 모드로 떠 있을 수 있음. spawn 모드(기본)를 사용'
        : '';
    throw new Error(`local-dev 로그인 실패(admin@acme.local): HTTP ${resp.status}${hint}`);
  }
  const setCookies = typeof resp.headers.getSetCookie === 'function' ? resp.headers.getSetCookie() : [];
  const cookie = setCookies.find((c) => c.startsWith('tg_session='));
  if (!cookie) throw new Error('세션 쿠키 미설정(admin@acme.local)');
  return cookie.slice('tg_session='.length).split(';')[0];
}

// ---------------------------------------------------------------------------
// analyze-logs 호출 + 이벤트 추출
// ---------------------------------------------------------------------------

interface AnalyzeResponse {
  attackId: string;
  matchedBy?: string;
  sigmaRuleId?: string;
  rawLog?: string;
}

async function analyzeOneLine(
  origin: string,
  cookie: string,
  entry: GroundTruthEntry,
  timeoutMs: number
): Promise<AnalyzeResponse> {
  const resp = await fetchWithTimeout(
    `${origin}/api/analyze-logs`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: `tg_session=${cookie}` },
      body: JSON.stringify({
        rawLogs: entry.rawLog,
        fileFormat: entry.format,
        collectionMode: 'batch-upload',
      }),
    },
    timeoutMs
  );
  if (!resp.ok) {
    const body = await resp.text().catch(() => '');
    throw new Error(`analyze-logs HTTP ${resp.status}: ${body.slice(0, 200)}`);
  }
  const payload: unknown = await resp.json();
  if (!isRecord(payload) || !Array.isArray(payload.events)) {
    throw new Error('analyze-logs 응답에 events 배열이 없습니다');
  }
  if (payload.events.length !== 1) {
    throw new Error(`단일 라인 분석인데 events ${payload.events.length}건 반환됨`);
  }
  const event = payload.events[0];
  if (!isRecord(event) || typeof event.attackId !== 'string') {
    throw new Error('이벤트에 attackId 문자열 필드가 없습니다');
  }
  return {
    attackId: event.attackId,
    matchedBy: typeof event.matchedBy === 'string' ? event.matchedBy : undefined,
    sigmaRuleId: typeof event.sigmaRuleId === 'string' ? event.sigmaRuleId : undefined,
    rawLog: typeof event.rawLog === 'string' ? event.rawLog : undefined,
  };
}

// ---------------------------------------------------------------------------
// 집계 + 리포트
// ---------------------------------------------------------------------------

interface RateSummary {
  detectionRecall: number;
  techniqueAccuracy: number;
  missRate: number;
  falsePositiveRate: number;
  precision: number;
  strictAccuracy: number;
}

interface SigmaRuleStats {
  sigmaRuleId: string;
  total: number;
  tp: number;
  wrong: number;
  fn: number;
}

interface EvalReport {
  generatedAt: string;
  groundTruthPath: string;
  serverMode: string;
  totals: {
    entries: number;
    attacks: number;
    benigns: number;
    tp: number;
    wrongTechnique: number;
    fn: number;
    fp: number;
    tn: number;
    errors: number;
  };
  rates: RateSummary;
  bySigmaRule: SigmaRuleStats[];
  deviations: Array<{ id: string; outcome: Outcome; expected: string; resolved: string }>;
  results: EntryResult[];
}

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

function safeDiv(numerator: number, denominator: number): number {
  return denominator === 0 ? 0 : round4(numerator / denominator);
}

function buildReport(
  groundTruthPath: string,
  serverMode: string,
  results: EntryResult[]
): EvalReport {
  const attacks = results.filter((r) => r.label === 'attack');
  const benigns = results.filter((r) => r.label === 'benign');
  const tp = attacks.filter((r) => r.outcome === 'TP').length;
  const wrong = attacks.filter((r) => r.outcome === 'wrong-technique').length;
  const fn = attacks.filter((r) => r.outcome === 'FN').length;
  const fp = benigns.filter((r) => r.outcome === 'FP').length;
  const tn = benigns.filter((r) => r.outcome === 'TN').length;
  const errors = results.filter((r) => r.outcome === 'error').length;

  const rates: RateSummary = {
    detectionRecall: safeDiv(tp + wrong, attacks.length),
    techniqueAccuracy: safeDiv(tp, attacks.length),
    missRate: safeDiv(fn, fn + tp + wrong),
    falsePositiveRate: safeDiv(fp, fp + tn),
    precision: safeDiv(tp, tp + wrong + fp),
    strictAccuracy: safeDiv(tp + tn, results.length),
  };

  const sigmaMap = new Map<string, SigmaRuleStats>();
  for (const entry of results) {
    if (!entry.sigmaRuleIdExpected) continue;
    const stats = sigmaMap.get(entry.sigmaRuleIdExpected) ?? {
      sigmaRuleId: entry.sigmaRuleIdExpected,
      total: 0,
      tp: 0,
      wrong: 0,
      fn: 0,
    };
    stats.total += 1;
    if (entry.outcome === 'TP') stats.tp += 1;
    else if (entry.outcome === 'wrong-technique') stats.wrong += 1;
    else if (entry.outcome === 'FN') stats.fn += 1;
    sigmaMap.set(entry.sigmaRuleIdExpected, stats);
  }

  const deviations = results
    .filter((r) => r.outcome !== 'TP' && r.outcome !== 'TN')
    .map((r) => ({ id: r.id, outcome: r.outcome, expected: r.expectedAttackId, resolved: r.resolvedAttackId }));

  return {
    generatedAt: new Date().toISOString(),
    groundTruthPath,
    serverMode,
    totals: {
      entries: results.length,
      attacks: attacks.length,
      benigns: benigns.length,
      tp,
      wrongTechnique: wrong,
      fn,
      fp,
      tn,
      errors,
    },
    rates,
    bySigmaRule: [...sigmaMap.values()],
    deviations,
    results,
  };
}

function printSummary(report: EvalReport): void {
  const t = report.totals;
  console.log('\n=== 정답셋 평가 결과 ===');
  console.log(`엔트리 ${t.entries}건(공격 ${t.attacks} / 정상 ${t.benigns}) · 하네스 오류 ${t.errors}건`);
  console.log(`공격: TP ${t.tp} · 기법오답 ${t.wrongTechnique} · 미탐 ${t.fn}`);
  console.log(`정상: TN ${t.tn} · 오탐 ${t.fp}`);
  console.log(`탐지 재현율 ${report.rates.detectionRecall} · 기법 정확도 ${report.rates.techniqueAccuracy}`);
  console.log(`미탐률 ${report.rates.missRate} · 오탐률 ${report.rates.falsePositiveRate} · 정밀도 ${report.rates.precision}`);
  console.log(`엄격 정확도 ${report.rates.strictAccuracy}`);
  if (report.deviations.length > 0) {
    console.log('\n--- 편차 항목(트리아지 필요) ---');
    for (const d of report.deviations) {
      console.log(`  ${d.id}: 기대 ${d.expected || '(benign)'} → 실제 ${d.resolved || '(빈 문자열=BENIGN)'} [${d.outcome}]`);
    }
  }
  const sigmaRows = report.bySigmaRule.filter((s) => s.wrong > 0 || s.fn > 0);
  if (sigmaRows.length > 0) {
    console.log('\n--- Sigma 룰별 편차 ---');
    for (const s of sigmaRows) {
      console.log(`  ${s.sigmaRuleId}: total ${s.total} · TP ${s.tp} · wrong ${s.wrong} · FN ${s.fn}`);
    }
  }
}

// ---------------------------------------------------------------------------
// 메인
// ---------------------------------------------------------------------------

async function main(): Promise<number> {
  const opts = parseArgs(process.argv.slice(2));
  const entries = loadGroundTruth(opts.groundTruthPath);
  console.log(`정답셋 로드: ${opts.groundTruthPath} — ${entries.length}엔트리`);

  let server: SpawnedServer | null = null;
  let origin: string;
  if (opts.baseUrl) {
    origin = opts.baseUrl.replace(/\/$/, '');
    console.log(`기존 dev 서버 사용: ${origin}`);
  } else {
    server = await startDevServer(opts.port);
    origin = server.origin;
    console.log(`고립 dev 서버 spawn 완료: ${origin} (포트 ${opts.port})`);
  }

  let cookie: string;
  try {
    cookie = await signInDev(origin, opts.timeoutMs);
    console.log('local-dev 로그인 성공(admin@acme.local)');
  } catch (err) {
    if (server) await server.stop();
    throw err;
  }

  const results: EntryResult[] = [];
  try {
    for (const entry of entries) {
      try {
        const analyzed = await analyzeOneLine(origin, cookie, entry, opts.timeoutMs);
        const rawLogDrift =
          analyzed.rawLog !== undefined && analyzed.rawLog !== entry.rawLog.trim();
        results.push({
          id: entry.id,
          label: entry.label,
          format: entry.format,
          expectedAttackId: entry.expectedAttackId,
          resolvedAttackId: analyzed.attackId,
          matchedBy: analyzed.matchedBy,
          sigmaRuleIdExpected: entry.sigmaRuleId,
          sigmaRuleIdMatched: analyzed.sigmaRuleId,
          outcome: classifyOutcome(entry, analyzed.attackId),
          rawLogDrift,
          note: entry.note,
        });
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        console.error(`  ✗ ${entry.id} — 분석 실패: ${message}`);
        results.push({
          id: entry.id,
          label: entry.label,
          format: entry.format,
          expectedAttackId: entry.expectedAttackId,
          resolvedAttackId: '',
          outcome: 'error',
          rawLogDrift: false,
          note: entry.note,
          error: message,
        });
      }
      const last = results[results.length - 1];
      if (last && last.outcome !== 'error') {
        const mark = last.outcome === 'TP' || last.outcome === 'TN' ? '✓' : '✗';
        console.log(
          `  ${mark} ${entry.id} [${last.outcome}] 기대=${last.expectedAttackId || '(benign)'} 실제=${last.resolvedAttackId || '(빈 문자열)'}` +
            (last.rawLogDrift ? ' (rawLog 변형 감지)' : '')
        );
      }
    }
  } finally {
    if (server) await server.stop();
  }

  const report = buildReport(opts.groundTruthPath, opts.baseUrl ? `base-url:${opts.baseUrl}` : `spawn:${opts.port}`, results);
  const outPath = opts.outPath ?? join(REPO_ROOT, 'reports', 'eval', `eval-${Date.now()}.json`);
  mkdirSync(join(outPath, '..'), { recursive: true });
  writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  console.log(`\n리포트 저장: ${outPath}`);
  printSummary(report);

  if (report.totals.errors > 0) {
    console.error(`\n하네스 오류 ${report.totals.errors}건 발생 — exit 1`);
    return 1;
  }
  return 0;
}

main()
  .then((code) => process.exit(code))
  .catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
