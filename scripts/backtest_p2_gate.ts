/**
 * [P2 진입 게이트 ①] 백테스트 리플레이 하네스 — 정답셋으로 자동 실행 오탐률(FP) 오프라인 측정.
 *
 * 실행: `npm run backtest:p2` (또는 `tsx scripts/backtest_p2_gate.ts`)
 *
 * 옵션:
 *   --ground-truth <path>  정답셋 JSONL 경로(기본 eval/ground-truth.jsonl)
 *   --out <path>           리포트 출력 경로(기본 reports/eval/p2-backtest-<UTC>.json)
 *   --trigger <mode>       P2 자동 실행 트리거 — 'score'(순수 combinedScore) |
 *                          'composite'(복합: 결정론 규칙 적중 ≥1 + combinedScore).
 *                          기본값 composite — 2026-12-30 재보정 결정(첫 측정에서
 *                          score@0.8은 공격 커버리지 0%=vacuous pass, sweep 근거로
 *                          복합@0.5가 공격 33.2%·FP 0%). 원기록 재생:
 *                          `--trigger score --auto-threshold 0.8`
 *   --auto-threshold <n>   combinedScore 임계(기본: 트리거별 — score 0.8, composite 0.5)
 *   --fp-gate <n>          오탐률 게이트 임계(기본 0.05)
 *
 * 원리:
 *   - 서버 미기동·DB 미연결. pipeline.buildPayload(normalizeLine →
 *     evaluateDeterministic → assessAnomaly → scoreHybrid)를 그대로 재사용해
 *     측정 대상과 프로덕션 로직 간 드리프트가 없다(웹훅 인제스트 경로 = P2 자동
 *     실행의 트리거 표면).
 *   - LLM_ANOMALY_ENABLED=false 강제 → 이상도 점수는 순수 통계적이며 llmReview는
 *     null. 컨테이너 프로덕션(LLM 루프백 불가 → null)과 동일한 결정론 경로다.
 *   - 파일 순서 재생. 엔트리별 nowMs는 로그 자체 타임스탬프(파싱 불가 시 고정
 *     폴백 에포크)를 쓴다 — 슬라이딩 윈도우(60s 무차단/포트스캔)와 Z-score
 *     베이스라인이 프로덕션과 같은 방식으로 동작한다. RFC3164 syslog(연도 없음)는
 *     노멀라이저가 실행 연도로 보정한다.
 *   - 신규 프로세스라 엔진 상태(윈도우/Z 베이스라인/블랙리스트)는 비어 있다 —
 *     리셋 함수 호출 불필요. .env를 로드하지 않으므로 환경 의존도 없다.
 *
 * 게이트(P2 제한적 자율 진입 조건 ① — 오탐률 < 5%):
 *   autoWorthy = 선택 트리거 성립 — score: combinedScore ≥ auto-threshold /
 *     composite: 결정론 규칙 적중 ≥1 이고 combinedScore ≥ auto-threshold
 *   benignAutoExecutionRate = autoWorthy benign / 전체 benign < fp-gate
 *   → 통과 exit 0, 실패(또는 엔트리 처리/파싱 오류) exit 1.
 *
 * 보고 전용 지표:
 *   attackAutoCoverage = autoWorthy attack / 전체 attack (P2 자동 대응의 실효성 —
 *     오탐률이 낮아도 공격 커버리지가 0에 가까우면 임계값 재검토 신호)
 *   benign/attack 위협 등급 분포, 상위 benign 점수+근거(게이트 실패 시 트리아지 자료)
 *   임계값 스윕(순수 combinedScore vs 복합 트리거: 규칙 적중 ≥1 + combinedScore) —
 *     P2 자동 실행 트리거 보정 자료. 게이트를 통과해도 커버리지가 0이면 리포트
 *     gate.notes에 "재보정 필요"를 명시한다(vacuous pass 방지).
 *
 * `npm run eval`과의 상호보완: eval은 공격 분류기(attackId) FP를, 본 스크립트는
 * 하이브리드 위협 등급(combinedScore/threatLevel) FP를 측정한다 — P2 진입은 두
 * 게이트를 모두 통과해야 한다.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

// ---------------------------------------------------------------------------
// 타입
// ---------------------------------------------------------------------------

interface GroundTruthEntry {
  id: string;
  format?: string;
  rawLog: string;
  label: 'attack' | 'benign';
  note?: string;
}

interface EntryResult {
  id: string;
  label: 'attack' | 'benign';
  format: string;
  note?: string;
  ruleScore: number;
  anomalyScore: number;
  combinedScore: number;
  score: number;
  threatLevel: string;
  matchedRuleIds: string[];
  anomalyMetrics: string[];
  autoWorthy: boolean;
}

interface Options {
  groundTruth: string;
  out: string | null;
  trigger: TriggerMode;
  autoThreshold: number;
  fpGate: number;
}

/** P2 자동 실행 트리거 모드 — score: 순수 combinedScore, composite: 규칙 적중 ≥1 + combinedScore. */
type TriggerMode = 'score' | 'composite';

/** 트리거별 기본 combinedScore 임계 — composite 0.5는 2026-12-30 재보정 결정(sweep 근거). */
const DEFAULT_THRESHOLDS: Readonly<Record<TriggerMode, number>> = { score: 0.8, composite: 0.5 };

// ---------------------------------------------------------------------------
// 인자 파싱
// ---------------------------------------------------------------------------

function parseArgs(argv: string[]): Options {
  let groundTruth = 'eval/ground-truth.jsonl';
  let out: string | null = null;
  let trigger: TriggerMode = 'composite';
  let autoThreshold: number | null = null; // null = 트리거별 기본값 사용
  let fpGate = 0.05;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--ground-truth' || arg === '--out') {
      const value = argv[i + 1];
      if (!value) {
        console.error(`[backtest:p2] ${arg}에는 경로 값이 필요합니다.`);
        process.exit(1);
      }
      if (arg === '--ground-truth') groundTruth = value;
      else out = value;
      i += 1;
    } else if (arg === '--trigger') {
      const value = argv[i + 1];
      if (value !== 'score' && value !== 'composite') {
        console.error(`[backtest:p2] --trigger는 'score' 또는 'composite'여야 합니다(입력: ${value ?? '(없음)'}).`);
        process.exit(1);
      }
      trigger = value;
      i += 1;
    } else if (arg === '--auto-threshold' || arg === '--fp-gate') {
      const value = Number(argv[i + 1]);
      if (!Number.isFinite(value) || value <= 0 || value > 1) {
        console.error(`[backtest:p2] ${arg}는 0 초과 1 이하 값이어야 합니다.`);
        process.exit(1);
      }
      if (arg === '--auto-threshold') autoThreshold = value;
      else fpGate = value;
      i += 1;
    } else {
      console.error(`[backtest:p2] 알 수 없는 인자: ${arg}`);
      process.exit(1);
    }
  }
  return { groundTruth, out, trigger, autoThreshold: autoThreshold ?? DEFAULT_THRESHOLDS[trigger], fpGate };
}

/** P2 자동 실행 트리거 판정 — score: 순수 combinedScore, composite: 규칙 적중 ≥1 + combinedScore. */
function isAutoWorthy(
  entry: { combinedScore: number; matchedRuleCount: number },
  trigger: TriggerMode,
  threshold: number
): boolean {
  if (entry.combinedScore < threshold) return false;
  return trigger === 'score' || entry.matchedRuleCount > 0;
}

// ---------------------------------------------------------------------------
// 정답셋 로딩
// ---------------------------------------------------------------------------

interface LoadResult {
  entries: GroundTruthEntry[];
  parseErrors: Array<{ line: number; message: string }>;
}

function loadGroundTruth(path: string): LoadResult {
  const raw = readFileSync(resolve(path), 'utf8');
  const entries: GroundTruthEntry[] = [];
  const parseErrors: Array<{ line: number; message: string }> = [];
  raw.split('\n').forEach((line, index) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed) as GroundTruthEntry;
      if (!parsed.id || typeof parsed.rawLog !== 'string' || (parsed.label !== 'attack' && parsed.label !== 'benign')) {
        parseErrors.push({ line: index + 1, message: 'id/rawLog/label 필드 누락 또는 오류' });
        return;
      }
      entries.push(parsed);
    } catch (err) {
      parseErrors.push({ line: index + 1, message: err instanceof Error ? err.message : String(err) });
    }
  });
  return { entries, parseErrors };
}

// ---------------------------------------------------------------------------
// 지표 계산
// ---------------------------------------------------------------------------

function levelDistribution(rows: EntryResult[]): Record<string, number> {
  const dist: Record<string, number> = { SAFE: 0, CAUTION: 0, WARNING: 0, CRITICAL: 0 };
  for (const row of rows) dist[row.threatLevel] = (dist[row.threatLevel] ?? 0) + 1;
  return dist;
}

function topByScore(rows: EntryResult[], limit: number): EntryResult[] {
  return [...rows].sort((a, b) => b.combinedScore - a.combinedScore).slice(0, limit);
}

// ---------------------------------------------------------------------------
// 임계값 스윕 — P2 자동 실행 트리거 보정 자료
// ---------------------------------------------------------------------------

const SWEEP_THRESHOLDS: readonly number[] = [0.3, 0.4, 0.5, 0.55, 0.6, 0.7, 0.8];

interface SweepRow {
  threshold: number;
  /** 순수 combinedScore 트리거 — 공격 커버리지 / benign FP */
  pureAttackCoverage: number;
  pureBenignFp: number;
  /** 복합 트리거(결정론 규칙 적중 ≥1 + combinedScore) — 공격 커버리지 / benign FP */
  compositeAttackCoverage: number;
  compositeBenignFp: number;
  /** 복합 트리거의 규칙 무장(armed) 공격 내 커버리지 — 결정론 엔진이 보는 공격의 실효성 */
  compositeArmedAttackCoverage: number;
}

function round4(value: number): number {
  return Math.round(value * 10_000) / 10_000;
}

function buildSweep(attacks: EntryResult[], benigns: EntryResult[]): SweepRow[] {
  const armedAttacks = attacks.filter((row) => row.matchedRuleIds.length > 0);
  return SWEEP_THRESHOLDS.map((threshold) => {
    const pureAttack = attacks.filter((row) => row.combinedScore >= threshold).length;
    const pureBenign = benigns.filter((row) => row.combinedScore >= threshold).length;
    const compositeAttack = attacks.filter(
      (row) => row.matchedRuleIds.length > 0 && row.combinedScore >= threshold
    ).length;
    const compositeBenign = benigns.filter(
      (row) => row.matchedRuleIds.length > 0 && row.combinedScore >= threshold
    ).length;
    const compositeArmed = armedAttacks.filter(
      (row) => row.matchedRuleIds.length > 0 && row.combinedScore >= threshold
    ).length;
    return {
      threshold,
      pureAttackCoverage: attacks.length > 0 ? round4(pureAttack / attacks.length) : 0,
      pureBenignFp: benigns.length > 0 ? round4(pureBenign / benigns.length) : 1,
      compositeAttackCoverage: attacks.length > 0 ? round4(compositeAttack / attacks.length) : 0,
      compositeBenignFp: benigns.length > 0 ? round4(compositeBenign / benigns.length) : 1,
      compositeArmedAttackCoverage: armedAttacks.length > 0 ? round4(compositeArmed / armedAttacks.length) : 0,
    };
  });
}

// ---------------------------------------------------------------------------
// 메인
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  const opts = parseArgs(process.argv.slice(2));

  // 탐지 엔진 임포트 전에 결정론 경로 강제 — 컨테이너 프로덕션(LLM null)과 동일.
  process.env.LLM_ANOMALY_ENABLED = 'false';

  const { entries, parseErrors } = loadGroundTruth(opts.groundTruth);
  if (entries.length === 0) {
    console.error(`[backtest:p2] 정답셋이 비어 있습니다: ${opts.groundTruth}`);
    process.exit(1);
  }

  // 프로덕션과 동일한 조립 체계를 재사용한다(드리프트 제로).
  const { buildPayload } = await import('../server/ingestion/pipeline.ts');
  const { normalizeLine } = await import('../server/parser/normalizer.ts');

  const TENANT_ID = 'backtest'; // 전용 테넌트 ID — 실 테넌트 상태와 격리
  const FALLBACK_NOW = '2026-12-30T00:00:00.000Z'; // 로그 타임스탬프 파싱 불가 시 고정 에포크

  const results: EntryResult[] = [];
  const processErrors: Array<{ id: string; message: string }> = [];

  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    try {
      const event = normalizeLine(entry.rawLog, {
        format: 'auto', // 웹훅 프로덕션과 동일 — 포맷 힌트 없이 콘텐츠로 감지
        now: FALLBACK_NOW,
        sequence: index,
      });
      const logMs = Date.parse(event.timestamp);
      const refMs = Number.isFinite(logMs) ? logMs : Date.parse(FALLBACK_NOW);
      const payload = await buildPayload(event, TENANT_ID, refMs);
      results.push({
        id: entry.id,
        label: entry.label,
        format: entry.format ?? event.format,
        note: entry.note,
        ruleScore: payload.ruleScore,
        anomalyScore: payload.anomalyScore,
        combinedScore: payload.combinedScore,
        score: Math.round(payload.combinedScore * 100),
        threatLevel: payload.threatLevel,
        matchedRuleIds: payload.matchedRules.map((rule) => rule.ruleId),
        anomalyMetrics: payload.anomalyReasons.map((reason) => reason.metric),
        autoWorthy: isAutoWorthy(
          { combinedScore: payload.combinedScore, matchedRuleCount: payload.matchedRules.length },
          opts.trigger,
          opts.autoThreshold
        ),
      });
    } catch (err) {
      processErrors.push({ id: entry.id, message: err instanceof Error ? err.message : String(err) });
    }
  }

  const attacks = results.filter((row) => row.label === 'attack');
  const benigns = results.filter((row) => row.label === 'benign');
  const benignAuto = benigns.filter((row) => row.autoWorthy);
  const attackAuto = attacks.filter((row) => row.autoWorthy);
  const benignAutoRate = benigns.length > 0 ? benignAuto.length / benigns.length : 1; // benign 표본 없음 = 게이트 실패(보수적)
  const attackAutoCoverage = attacks.length > 0 ? attackAuto.length / attacks.length : 0;
  const gatePassed = parseErrors.length === 0 && processErrors.length === 0 && benignAutoRate < opts.fpGate;
  const sweep = buildSweep(attacks, benigns);
  // 게이트는 통과했지만 현재 임계값이 공격을 0건도 자동 실행 못 하면 트리거 재보정 필요 —
  // vacuous pass를 리포트에 명시한다(2026-12-30 첫 측정에서 실제 발현: ≥0.8 커버리지 0%).
  const gateNotes: string[] = [];
  if (gatePassed && attackAutoCoverage === 0) {
    gateNotes.push(
      `현재 트리거(${opts.trigger} ≥${opts.autoThreshold})에서 공격 자동 실행 커버리지 0% — 임계값/트리거 재보정 필요(sweep 참고).`
    );
  }

  const report = {
    generatedAt: new Date().toISOString(),
    groundTruthPath: opts.groundTruth,
    mode: `offline-hybrid-pipeline (LLM_ANOMALY_ENABLED=false, 파일 순서 재생, 트리거 ${opts.trigger} ≥${opts.autoThreshold})`,
    gate: {
      metric: 'benignAutoExecutionRate',
      triggerMode: opts.trigger,
      autoThreshold: opts.autoThreshold,
      fpGate: opts.fpGate,
      value: round4(benignAutoRate),
      attackAutoCoverage: round4(attackAutoCoverage),
      passed: gatePassed,
      notes: gateNotes,
    },
    totals: {
      entries: results.length,
      attacks: attacks.length,
      benigns: benigns.length,
      parseErrors: parseErrors.length,
      processErrors: processErrors.length,
      benignAutoWorthy: benignAuto.length,
      attackAutoWorthy: attackAuto.length,
    },
    rates: {
      benignAutoExecutionRate: round4(benignAutoRate),
      attackAutoCoverage: round4(attackAutoCoverage),
    },
    benignLevelDistribution: levelDistribution(benigns),
    attackLevelDistribution: levelDistribution(attacks),
    sweep,
    topBenignScores: topByScore(benigns, 10),
    topAttackScores: topByScore(attacks, 5),
    parseErrors,
    processErrors,
    results,
  };

  const utcStamp = new Date().toISOString().slice(0, 19).replace(/:/g, '');
  const outPath = opts.out ? resolve(opts.out) : resolve(`reports/eval/p2-backtest-${utcStamp}.json`);
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');

  // ---- 콘솔 요약 ----
  console.log(`[backtest:p2] 정답셋 ${results.length}건 재생 (attack ${attacks.length} / benign ${benigns.length})`);
  console.log(`[backtest:p2] 처리 오류 ${processErrors.length}건 · 파싱 오류 ${parseErrors.length}건`);
  console.log(`[backtest:p2] LLM 리뷰: 비활성화 — 결정론 경로(컨테이너 프로덕션과 동일)`);
  const triggerLabel =
    opts.trigger === 'composite'
      ? `복합(규칙 적중 ≥1 + combinedScore ≥${opts.autoThreshold})`
      : `순수 combinedScore ≥${opts.autoThreshold}`;
  console.log(`[backtest:p2] P2 자동 실행 트리거: ${triggerLabel}`);
  console.log('');
  console.log(`label  | total | autoWorthy | rate`);
  console.log(`-------+-------+-----------|--------`);
  const pct = (n: number, d: number) => `${((d > 0 ? n / d : 1) * 100).toFixed(1)}%`;
  console.log(`benign | ${String(benigns.length).padStart(5)} | ${String(benignAuto.length).padStart(9)} | ${pct(benignAuto.length, benigns.length).padStart(6)}`);
  console.log(`attack | ${String(attacks.length).padStart(5)} | ${String(attackAuto.length).padStart(9)} | ${pct(attackAuto.length, attacks.length).padStart(6)}`);
  console.log('');
  console.log(`benign 등급 분포: ${JSON.stringify(report.benignLevelDistribution)}`);
  console.log(`attack 등급 분포: ${JSON.stringify(report.attackLevelDistribution)}`);
  console.log('');
  console.log('임계값 스윕 — 순수 combinedScore vs 복합 트리거(규칙 적중 ≥1 + combinedScore):');
  console.log('  thr  | 순수: 공격 커버 / benign FP | 복합: 공격 커버 / benign FP / 규칙 무장 공격 커버');
  for (const row of sweep) {
    const f = (v: number) => `${(v * 100).toFixed(1).padStart(5)}%`;
    console.log(
      `  ${row.threshold.toFixed(2)} | ${f(row.pureAttackCoverage)} / ${f(row.pureBenignFp)}      | ${f(row.compositeAttackCoverage)} / ${f(row.compositeBenignFp)} / ${f(row.compositeArmedAttackCoverage)}`
    );
  }
  for (const note of gateNotes) {
    console.log(`[backtest:p2] 참고: ${note}`);
  }
  if (benignAuto.length > 0) {
    console.log('');
    console.log('[backtest:p2] 자동 실행 대상 benign 엔트리(트리아지 자료):');
    for (const row of benignAuto.slice(0, 20)) {
      console.log(`  - ${row.id}: combined=${row.combinedScore} rule=${row.ruleScore} anomaly=${row.anomalyScore} rules=[${row.matchedRuleIds.join(',')}] anomalyMetrics=[${row.anomalyMetrics.join(',')}] ${row.note ?? ''}`);
    }
  }
  console.log('');
  if (gatePassed) {
    console.log(`[backtest:p2] 게이트 ① 통과 — benign 자동 실행률 ${(benignAutoRate * 100).toFixed(2)}% < ${(opts.fpGate * 100).toFixed(0)}%`);
  } else {
    const reasons: string[] = [];
    if (parseErrors.length > 0) reasons.push(`파싱 오류 ${parseErrors.length}건`);
    if (processErrors.length > 0) reasons.push(`처리 오류 ${processErrors.length}건`);
    if (benignAutoRate >= opts.fpGate) {
      reasons.push(`benign 자동 실행률 ${(benignAutoRate * 100).toFixed(2)}% >= ${(opts.fpGate * 100).toFixed(0)}%`);
    }
    console.error(`[backtest:p2] 게이트 ① 실패 — ${reasons.join(', ')}`);
  }
  console.log(`[backtest:p2] 리포트: ${outPath}`);
  if (!gatePassed) process.exit(1);
}

main().catch((err: unknown) => {
  console.error('[backtest:p2] 치명 오류:', err instanceof Error ? err.message : err);
  process.exit(1);
});