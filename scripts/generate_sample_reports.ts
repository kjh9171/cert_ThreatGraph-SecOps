/**
 * 샘플로그 분석 리포트 생성 스크립트 — 오프라인(네트워크 불필요).
 *
 * 실행: npx tsx scripts/generate_sample_reports.ts
 * 입력: reports/sample_ingestion/api_responses/{analyze_devices,analyze_mixed,persisted_labels}.json
 *       (scripts/ingest_sample_logs.ts 가 저장한 운영 API 실제 분석 응답)
 * 출력: reports/sample_ingestion/
 *   - secops-summary.csv   ReportsView "요약 CSV 다운로드"와 동일한 스키마·인코딩(BOM+전 필드 인용)
 *   - risk_report.md       RiskReportView(인쇄/PDF 리포트)의 7개 섹션을 미러한 마크다운 리포트
 *   - analysis_report.md   장비별 분석 상세 리포트(수집 개요·라인별 결과·킬체인·위험도)
 *   - raw_events.json      분석 이벤트 전체 + 배치 요약
 *   - kill_chains.json     상관분석 엔진이 산출한 킬체인 인시던트 전체
 *
 * 파이프라인 충실도: visibleAssets 도출(App.tsx) → enrichEvents → applyOverrides →
 * specOrgRiskScore(24h/168h) / computeKillChains / computeEventRisk / buildRiskExplanation —
 * 운영 UI와 동일한 엔진 코드(src/lib, src/data)를 그대로 사용한다.
 *
 * 기준(Baseline) 2종:
 *   - "실제 현재" : now=new Date() — 운영 UI가 지금 리포트를 열면 보이는 충실한 값.
 *                   샘플 이벤트(2026-12-08)는 168h 윈도우 밖이라 0건이 된다.
 *   - "샘플 집합 기준" : now=최대 이벤트 시각+1h — 샘플 데이터에 대한 실질적 위험 분석 기준.
 *     CSV의 event_score는 시간 감쇠가 의미 있는 샘플 집합 기준을 사용한다(리포트에 명시).
 */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type {
  AnalyzedEvent,
  AssetConfig,
  EnrichedSecurityEvent,
  LabelStatus,
  LogCollectionBatch,
  RiskEngineConfig,
} from '../src/types/security.ts';
import { DEFAULT_RISK_ENGINE_CONFIG } from '../src/types/security.ts';
import { enrichEvents } from '../src/lib/eventEnrichment.ts';
import {
  applyOverrides,
  specEventRisk,
  specOrgRiskScore,
  type RiskEngineContext,
} from '../src/lib/risk-engine.ts';
import {
  computeEventRisk,
  computeOrgRiskScore,
  RISK_LEVEL_META,
  type EventRiskOptions,
  type OrgRiskScoreResult,
} from '../src/lib/riskScore.ts';
import { buildRiskExplanation, type RiskExplanation } from '../src/lib/riskExplainer.ts';
import {
  computeKillChains,
  SIGMA_RULES,
  ATTACK_TACTICS,
  ATTACK_TECHNIQUES,
} from '../src/data/knowledgeBase.ts';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const API_DIR = join(REPO_ROOT, 'reports', 'sample_ingestion', 'api_responses');
const OUT_DIR = join(REPO_ROOT, 'reports', 'sample_ingestion');

interface AnalyzeResponse {
  events: AnalyzedEvent[];
  batchSummary: LogCollectionBatch;
  isBatchKillChain: boolean;
  usedFallback: boolean;
  llmFallbackReason: 'disabled' | 'daily-limit' | null;
  excludedLineCount: number;
  lineLimitNotice?: string;
}

function loadJson<T>(path: string, label: string): T {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    throw new Error(
      `${label} 을(를) 읽을 수 없습니다: ${path}\n먼저 'npx tsx scripts/ingest_sample_logs.ts' 로 수집을 실행하세요.`
    );
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(`${label} JSON 파싱 실패: ${path}`);
  }
}

// ---------------------------------------------------------------------------
// 입력 로드
// ---------------------------------------------------------------------------
const devicesBody = loadJson<AnalyzeResponse>(join(API_DIR, 'analyze_devices.json'), 'analyze_devices.json');
const mixedBody = loadJson<AnalyzeResponse>(join(API_DIR, 'analyze_mixed.json'), 'analyze_mixed.json');
const labelsBody = loadJson<{ labels?: Record<string, string> }>(join(API_DIR, 'persisted_labels.json'), 'persisted_labels.json');

const events: AnalyzedEvent[] = [...devicesBody.events, ...mixedBody.events];
const batches: LogCollectionBatch[] = [devicesBody.batchSummary, mixedBody.batchSummary];

const VALID_LABEL_STATUSES: readonly LabelStatus[] = ['GOLD', 'AI_PRELABELED', 'BENIGN', 'PENDING', 'UNKNOWN'];
const labelOverrides: Record<string, LabelStatus> = {};
for (const [eventId, status] of Object.entries(labelsBody.labels ?? {})) {
  if ((VALID_LABEL_STATUSES as readonly string[]).includes(status)) {
    labelOverrides[eventId] = status as LabelStatus;
  }
}

// ---------------------------------------------------------------------------
// 클라이언트 파이프라인 재현 (App.tsx와 동일 로직)
// ---------------------------------------------------------------------------
const inferAssetTier = (port: number): AssetConfig['tier'] => {
  if ([1433, 3306, 5432, 27017].includes(port)) return 'Crown Jewel';
  if ([22, 389, 636, 8443].includes(port)) return 'Production Edge';
  if ([80, 443, 8080, 6443].includes(port)) return 'Production Edge';
  return 'Internal Service';
};

const clampAssetWeight = (weight: number): number =>
  Math.max(1, Math.min(2, Number(weight.toFixed(2))));

// visibleAssets — App.tsx의 이벤트 기반 자산 도출과 동일(운영 모드: 데모 시드 없음, 가중치 기본 1).
const visibleAssets: AssetConfig[] = (() => {
  const byId = new Map<string, AssetConfig>();
  for (const event of events) {
    if (!event.assetId || event.assetId === 'asset-unknown') continue;
    const existing = byId.get(event.assetId);
    const port = event.dstPort ?? existing?.ports[0] ?? 0;
    const ports = new Set<number>(existing?.ports ?? []);
    if (port) ports.add(port);
    byId.set(event.assetId, {
      assetId: event.assetId,
      name: event.targetAssetName || existing?.name || event.dstIp || event.assetId,
      tier: existing?.tier ?? inferAssetTier(port),
      criticalityWeight: clampAssetWeight(existing?.criticalityWeight ?? 1),
      ports: Array.from(ports).sort((a, b) => a - b),
      techStack: existing?.techStack ?? [],
      ownerTeam: existing?.ownerTeam ?? '로그에서 도출',
    });
  }
  return Array.from(byId.values()).sort(
    (a, b) => b.criticalityWeight - a.criticalityWeight || a.name.localeCompare(b.name)
  );
})();

const enriched: EnrichedSecurityEvent[] = applyOverrides(
  enrichEvents(events, visibleAssets, labelOverrides),
  {}
);

const riskConfig: RiskEngineConfig = DEFAULT_RISK_ENGINE_CONFIG;
const riskCtx: RiskEngineContext = { config: riskConfig, assetCriticality: {}, overrides: {} };
const specOptions: EventRiskOptions = {
  halfLifeHours: riskConfig.halfLifeHours,
  baseScores: riskConfig.baseScores,
  assetClampMin: 0.8,
  assetClampMax: 1.5,
  assetCriticality: {},
};

const killChains = computeKillChains(events, {
  windowMinutes: riskConfig.killChainWindowMinutes,
});

// ---------------------------------------------------------------------------
// 조직 위험도 — 실제 현재 / 샘플 집합 기준
// ---------------------------------------------------------------------------
const nowReal = new Date();
const maxEventMs = events.reduce((acc, event) => {
  const time = Date.parse(event.timestamp);
  return Number.isNaN(time) ? acc : Math.max(acc, time);
}, 0);
const asOf = new Date(maxEventMs + 3_600_000);
const asOfLabel = `${asOf.toISOString().slice(0, 16).replace('T', ' ')} UTC`;

const org24Real = specOrgRiskScore(enriched, { ...riskCtx, windowHours: 24 });
const org168Real = specOrgRiskScore(enriched, { ...riskCtx, windowHours: 168 });
const orgAllReal = specOrgRiskScore(enriched, { ...riskCtx, windowHours: null });
const org24AsOf = specOrgRiskScore(enriched, { ...riskCtx, now: asOf, windowHours: 24 });
const org168AsOf = specOrgRiskScore(enriched, { ...riskCtx, now: asOf, windowHours: 168 });

// ---------------------------------------------------------------------------
// RiskReportView 미러 (7개 섹션 집계)
// ---------------------------------------------------------------------------
interface RiskReportSnapshot {
  now: Date;
  risk: OrgRiskScoreResult;
  inWindowCount: number;
  types: Array<{ type: string; count: number; score: number }>;
  ips: Array<{ ip: string; count: number; score: number; asset: string }>;
  assets: Array<{ name: string; tier: string; weight: number; count: number; score: number }>;
  topEvents: Array<{ event: EnrichedSecurityEvent; score: number; explanation: RiskExplanation }>;
}

const REPORT_WINDOW_HOURS = 168;

const buildRiskReport = (now: Date): RiskReportSnapshot => {
  const risk = computeOrgRiskScore(enriched, {
    now,
    windowHours: REPORT_WINDOW_HOURS,
    saturationK: riskConfig.saturationK,
    halfLifeHours: riskConfig.halfLifeHours,
    baseScores: riskConfig.baseScores,
    assetClampMin: specOptions.assetClampMin,
    assetClampMax: specOptions.assetClampMax,
    assetCriticality: specOptions.assetCriticality,
  });

  const inWindow = enriched.filter((event) => {
    const time = new Date(event.timestamp).getTime();
    if (Number.isNaN(time)) return false;
    return now.getTime() - time <= REPORT_WINDOW_HOURS * 3_600_000;
  });

  const typeAgg = new Map<string, { count: number; score: number }>();
  const ipAgg = new Map<string, { count: number; score: number; asset: string }>();
  const assetAgg = new Map<string, { name: string; tier: string; weight: number; count: number; score: number }>();
  const scored: Array<{ event: EnrichedSecurityEvent; score: number }> = [];

  for (const event of inWindow) {
    const score = computeEventRisk(event, now, specOptions).eventScore;
    scored.push({ event, score });

    const type = event.attackType || '미분류';
    const typeBucket = typeAgg.get(type) ?? { count: 0, score: 0 };
    typeBucket.count += 1;
    typeBucket.score += score;
    typeAgg.set(type, typeBucket);

    const ipBucket = ipAgg.get(event.srcIp) ?? { count: 0, score: 0, asset: event.dstAsset.name };
    ipBucket.count += 1;
    ipBucket.score += score;
    ipAgg.set(event.srcIp, ipBucket);

    const assetKey = event.dstAsset.assetId;
    const assetBucket = assetAgg.get(assetKey) ?? {
      name: event.dstAsset.name,
      tier: event.dstAsset.tier,
      weight: event.assetWeight,
      count: 0,
      score: 0,
    };
    assetBucket.count += 1;
    assetBucket.score += score;
    assetAgg.set(assetKey, assetBucket);
  }

  const topEvents = scored
    .sort((a, b) => b.score - a.score)
    .slice(0, 5)
    .map(({ event, score }) => ({ event, score, explanation: buildRiskExplanation(event, now, specOptions) }));

  return {
    now,
    risk,
    inWindowCount: inWindow.length,
    types: Array.from(typeAgg.entries())
      .map(([type, bucket]) => ({ type, ...bucket }))
      .sort((a, b) => b.score - a.score)
      .slice(0, 6),
    ips: Array.from(ipAgg.entries())
      .map(([ip, bucket]) => ({ ip, ...bucket }))
      .sort((a, b) => b.score - a.score)
      .slice(0, 5),
    assets: Array.from(assetAgg.values())
      .sort((a, b) => b.score - a.score)
      .slice(0, 5),
    topEvents,
  };
};

const reportReal = buildRiskReport(nowReal);
const reportAsOf = buildRiskReport(asOf);

const usedSigmaIds = new Set(
  events.map((event) => event.sigmaRuleId).filter((id): id is string => Boolean(id))
);
const usedSigmaRules = SIGMA_RULES.filter((rule) => usedSigmaIds.has(rule.id));

const tacticNameKo = (id: string): string =>
  ATTACK_TACTICS.find((tactic) => tactic.id === id)?.nameKo ?? id;
const techniqueName = (id: string): string =>
  ATTACK_TECHNIQUES.find((technique) => technique.id === id)?.name ?? id;

// ---------------------------------------------------------------------------
// 산출물 1) secops-summary.csv — ReportsView 스키마·인코딩 그대로
// ---------------------------------------------------------------------------
const escCsv = (value: string): string => `"${value.replace(/"/g, '""')}"`;
const csvRows: string[][] = [
  ['detection_id', 'timestamp', 'attack_type', 'attack_id', 'src_ip', 'asset', 'confidence', 'event_score', 'label'],
  ...enriched.map((event) => [
    event.id,
    event.timestamp,
    event.attackType,
    event.attackId,
    event.srcIp,
    event.dstAsset.name,
    String(event.confidence),
    specEventRisk(event, { ...riskCtx, now: asOf }).eventScore.toFixed(1),
    event.labelStatus,
  ]),
];
const csvBody = csvRows.map((row) => row.map(escCsv).join(',')).join('\n');

// ---------------------------------------------------------------------------
// 마크다운 헬퍼
// ---------------------------------------------------------------------------
const f1 = (n: number): string => n.toFixed(1);
const f2 = (n: number): string => n.toFixed(2);
const mdCell = (value: string): string => value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
const mdTable = (headers: string[], rows: string[][]): string =>
  [
    `| ${headers.map(mdCell).join(' | ')} |`,
    `| ${headers.map(() => '---').join(' | ')} |`,
    ...rows.map((row) => `| ${row.map(mdCell).join(' | ')} |`),
  ].join('\n');

const levelLine = (result: OrgRiskScoreResult): string => {
  const meta = RISK_LEVEL_META[result.level];
  return `${f1(result.score)} · ${meta.labelKo} (${meta.rangeKo})`;
};

// ---------------------------------------------------------------------------
// 산출물 2) risk_report.md — RiskReportView 7개 섹션 미러
// ---------------------------------------------------------------------------
const buildRiskReportMd = (): string => {
  const lines: string[] = [];
  const generatedLabel = `${nowReal.toISOString().slice(0, 10)} ${nowReal.toISOString().slice(11, 16)} UTC`;

  lines.push('# 조직 보안 위험 평가 리포트 — 샘플로그 수집분 (2026-12-08)');
  lines.push('');
  lines.push(`- 리포트 생성 시각: ${generatedLabel}`);
  lines.push('- 이벤트 출처: 운영(prod) `/api/analyze-logs` 실제 분석 결과 (Sigma 규칙 + 로컬 휴리스틱 폴백 — `GEMINI_API_KEY` 미설정)');
  lines.push(`- 엔진: 명세 위험도 엔진(specOrgRiskScore/computeEventRisk) — K=${riskConfig.saturationK}, 반감기 ${riskConfig.halfLifeHours}h, 자산 가중치 클램프 0.8~1.5`);
  lines.push('- 구조: 운영 UI의 인쇄 리포트(RiskReportView)와 동일한 7개 섹션');
  lines.push('');
  lines.push('## 기준(Baseline) 안내');
  lines.push('');
  lines.push(mdTable(
    ['기준', 'now', '168h 반영', '설명'],
    [
      ['실제 현재', nowReal.toISOString(), `${reportReal.risk.eventCount}건 / 전체 ${events.length}건`,
        '운영 UI가 지금 리포트를 열면 보이는 충실한 값 — 샘플 이벤트(2026-12-08)가 168h 윈도우 밖'],
      [`샘플 집합 기준`, asOf.toISOString(), `${reportAsOf.risk.eventCount}건 / 전체 ${events.length}건`,
        '이벤트 최대 시각+1h 기준 — 샘플 데이터에 대한 실질적 위험 분석 기준(이하 섹션 2~5는 이 기준)'],
    ]
  ));
  lines.push('');

  // 1. Executive Summary
  lines.push('## 1. Executive Summary');
  lines.push('');
  lines.push('### 실제 현재 기준 (UI 미러)');
  lines.push('');
  lines.push(`- **Risk Score: ${levelLine(reportReal.risk)}** — ${reportReal.risk.eventCount}건 반영 / 전체 ${reportReal.risk.totalEventCount}건`);
  lines.push(`- 조치 권고: ${RISK_LEVEL_META[reportReal.risk.level].actionKo}`);
  lines.push(
    `- 참고: 윈도우 밖 이벤트 최경과 ${reportReal.risk.oldestEventHours === null ? '없음' : `${f1(reportReal.risk.oldestEventHours)}시간`} — ` +
      '샘플 로그 시각(2026-12-08)이 7일 윈도우를 초과하여 0건이 된 상태가 현재 시점의 충실한 결과임'
  );
  lines.push('');
  lines.push(`### 샘플 집합 기준 (${asOfLabel})`);
  lines.push('');
  const asOfMeta = RISK_LEVEL_META[reportAsOf.risk.level];
  lines.push(`- **Risk Score: ${levelLine(reportAsOf.risk)}** — ${reportAsOf.risk.eventCount}건 반영`);
  lines.push(`- Raw 합계 ${f2(reportAsOf.risk.rawScore)} → 집중도 보정 ${f2(reportAsOf.risk.adjustedRawScore)} (K=${riskConfig.saturationK}, burst ×${f2(reportAsOf.risk.burstMultiplier)})`);
  if (reportAsOf.risk.burstReasons.length > 0) {
    lines.push(`- 집중도(burst) 사유: ${reportAsOf.risk.burstReasons.join(', ')}`);
  }
  lines.push(`- 주요 공격 유형: ${reportAsOf.risk.topAttackType ?? '없음'} (기여 ${f2(reportAsOf.risk.topAttackScore)})`);
  lines.push(`- 등급 판정: ${asOfMeta.labelKo} — ${asOfMeta.actionKo}`);
  lines.push('');

  // 2~5 섹션 (샘플 집합 기준)
  lines.push('## 2. 공격 유형 분포 (기여도 기준 상위)');
  lines.push('');
  if (reportAsOf.types.length === 0) {
    lines.push('_해당 기간 내 이벤트 없음_');
  } else {
    lines.push(mdTable(
      ['공격 유형', '이벤트 수', '기여 점수 합계'],
      reportAsOf.types.map((row) => [row.type, String(row.count), f2(row.score)])
    ));
  }
  lines.push('');

  lines.push('## 3. 주요 공격원 (Top 5)');
  lines.push('');
  if (reportAsOf.ips.length === 0) {
    lines.push('_해당 기간 내 이벤트 없음_');
  } else {
    lines.push(mdTable(
      ['공격자 IP', '이벤트 수', '기여 점수 합계', '표적 자산'],
      reportAsOf.ips.map((row) => [row.ip, String(row.count), f2(row.score), row.asset])
    ));
  }
  lines.push('');

  lines.push('## 4. 영향 자산 (Top 5)');
  lines.push('');
  if (reportAsOf.assets.length === 0) {
    lines.push('_해당 기간 내 이벤트 없음_');
  } else {
    lines.push(mdTable(
      ['자산', 'Tier', '가중치', '이벤트 수', '기여 점수 합계'],
      reportAsOf.assets.map((row) => [row.name, row.tier, f2(row.weight), String(row.count), f2(row.score)])
    ));
  }
  lines.push('');

  lines.push('## 5. 주요 이벤트 상세 (위험도 기여도 Top 5, XAI 요약)');
  lines.push('');
  if (reportAsOf.topEvents.length === 0) {
    lines.push('_해당 기간 내 이벤트 없음_');
  }
  reportAsOf.topEvents.forEach(({ event, score, explanation }, index) => {
    lines.push(`### 5.${index + 1} ${event.attackType || '미분류'} — \`${event.id}\``);
    lines.push('');
    lines.push(mdTable(
      ['항목', '값'],
      [
        ['시각', event.timestamp],
        ['공격자 → 자산', `${event.srcIp} → ${event.dstAsset.name} (:${event.dstPort})`],
        ['ATT&CK / 전술', `${event.attackId} / ${event.tacticId} (${tacticNameKo(event.tacticId)})`],
        ['CAPEC / CWE', `${event.capecId} / ${event.cweId}`],
        ['신뢰도 / 라벨', `${event.confidence} / ${event.labelStatus}`],
        ['기여 점수(eventScore)', f2(score)],
      ]
    ));
    lines.push('');
    lines.push('기여 점수 분해:');
    lines.push('');
    lines.push(mdTable(
      ['S_attack(baseScore)', 'C_model(confidence)', '응답코드 가중', 'M_asset', '경과(시간)', '시간 감쇠', 'eventScore'],
      [[
        f2(explanation.breakdown.baseScore),
        f2(explanation.breakdown.confidence),
        `${explanation.breakdown.statusCode ?? '미검출'} (×${f2(explanation.breakdown.statusMultiplier)})`,
        f2(explanation.breakdown.assetMultiplier),
        f1(explanation.breakdown.hoursElapsed),
        f2(explanation.breakdown.timeDecay),
        f2(explanation.breakdown.eventScore),
      ]]
    ));
    lines.push('');
    lines.push(`XAI 요약: ${explanation.summaryText}`);
    lines.push('');
    if (explanation.highlights.length > 0) {
      lines.push(
        `상위 키워드: ${explanation.highlights
          .slice(0, 5)
          .map((keyword) => `\`${keyword.token}\`(${keyword.score.toFixed(1)}, ${keyword.family})`)
          .join(', ')}`
      );
      lines.push('');
    }
    lines.push('권장 조치:');
    lines.push('');
    for (const action of explanation.recommendedActions) {
      lines.push(`- ${action}`);
    }
    lines.push('');
  });

  // 6. 킬체인 (now 무관 — 이벤트 시간 창 기반)
  lines.push('## 6. 킬체인 인시던트 요약 (Top 3)');
  lines.push('');
  if (killChains.length === 0) {
    lines.push('_성립된 킬체인 인시던트 없음 (조건: 동일 공격자+자산 흐름에서 서로 다른 전술 2단계 이상, 30분 창)_');
  }
  killChains.slice(0, 3).forEach((incident, index) => {
    lines.push(`### 6.${index + 1} ${incident.titleKo} — \`${incident.id}\``);
    lines.push('');
    lines.push(mdTable(
      ['종합 점수', '심각도', '상태', '공격자 IP', '영향 자산'],
      [[String(incident.compositeScore), incident.severity, incident.status, incident.sourceIp, incident.assetName ?? incident.assetId]]
    ));
    lines.push('');
    lines.push(mdTable(
      ['단계', '전술', 'ATT&CK', 'CAPEC', '이벤트', '시각'],
      incident.stages.map((stage, stageIndex) => [
        String(stageIndex + 1),
        `${stage.tacticId} ${stage.tacticNameKo}`,
        stage.attackId,
        stage.capecId,
        stage.eventId,
        stage.timestamp,
      ])
    ));
    lines.push('');
    lines.push(`권장 조치: ${incident.recommendedActionKo}`);
    lines.push('');
  });

  // 7. Sigma 규칙 출처
  lines.push('## 7. 탐지 규칙 출처 (Sigma)');
  lines.push('');
  if (usedSigmaRules.length === 0) {
    lines.push('_매칭된 Sigma 규칙 없음 — 전체가 로컬 휴리스틱 분류됨_');
  } else {
    lines.push(mdTable(
      ['규칙 ID', '제목', '저작자', '라이선스', '출처', '레벨'],
      usedSigmaRules.map((rule) => [rule.id, rule.title, rule.author, rule.license, rule.source, rule.level])
    ));
  }
  lines.push('');
  return lines.join('\n');
};

// ---------------------------------------------------------------------------
// 산출물 3) analysis_report.md — 장비별 분석 상세
// ---------------------------------------------------------------------------
const SOURCE_GROUPS: Array<{ key: string; file: string; title: string; format: string }> = [
  { key: 'COL-SMP-WAF-01', file: 'sample_logs/waf_sample.cef', title: 'WAF (CEF) — 단일 보안장비', format: 'cef' },
  { key: 'COL-SMP-APIGW-02', file: 'sample_logs/api_gateway.jsonl', title: 'API Gateway WAF (JSON) — 단일 보안장비', format: 'json' },
  { key: 'COL-SMP-NGINX-03', file: 'sample_logs/nginx_access.clf', title: 'Nginx (CLF) — 서버/클라우드', format: 'clf' },
  { key: 'COL-SMP-DB-04', file: 'sample_logs/pgaudit_sample.csv', title: 'PostgreSQL pgaudit (CSV) — 데이터베이스', format: 'csv' },
  { key: '__MIXED__', file: 'sample_logs/mixed_security.txt', title: '이기종 혼합 스트림 (auto-heterogeneous 라인별 라우팅)', format: 'auto' },
];

const groupOf = (event: AnalyzedEvent): string => event.connectorId ?? '__MIXED__';

const eventTableMd = (groupEvents: AnalyzedEvent[]): string =>
  mdTable(
    ['이벤트 ID', '시각', '소스/벤더', '공격', 'ATT&CK', '전술', 'CAPEC', 'CWE', '신뢰도', '심각도', '자산위험', '매칭근거', '억제', '공격자 IP', '표적 자산'],
    groupEvents.map((event) => [
      event.id,
      event.timestamp,
      `${event.sourceType}${event.deviceVendor ? ` / ${event.deviceVendor}` : ''}`,
      event.attackId === 'UNKNOWN' ? 'UNKNOWN' : event.attackId,
      techniqueName(event.attackId),
      event.tacticId ? `${event.tacticId} ${tacticNameKo(event.tacticId)}` : '-',
      event.capecId,
      event.cweId,
      String(event.confidence),
      f1(event.baseSeverityScore),
      f1(event.assetRiskScore),
      event.matchedBy,
      event.suppressedAsNoise ? '억제됨' : '노출',
      event.sourceIp || '(미상)',
      event.targetAssetName ?? event.dstIp ?? event.assetId,
    ])
  );

const buildAnalysisReportMd = (): string => {
  const lines: string[] = [];
  const suppressed = events.filter((event) => event.suppressedAsNoise).length;
  const active = events.length - suppressed;
  const sigmaCount = events.filter((event) => event.matchedBy === 'Sigma Rule' || event.matchedBy === 'Sigma + LLM').length;
  const heuristicCount = events.filter((event) => event.matchedBy === 'Local Heuristic').length;
  const usedFallback = devicesBody.usedFallback || mixedBody.usedFallback;

  lines.push('# 샘플로그 장비별 수집·분석 리포트');
  lines.push('');
  lines.push(`- 생성 시각: ${nowReal.toISOString()}`);
  lines.push('- 분석 실행: 운영(prod) `/api/analyze-logs` 실제 파이프라인 (세션: admin@certlab.work / tenant: certlab)');
  lines.push(`- 분석 엔진: ${usedFallback ? 'Sigma 규칙 + 로컬 휴리스틱 폴백 (GEMINI_API_KEY 미설정 — F09/design-by-intent)' : 'Gemini LLM 분류기'}`);
  lines.push('- 영속화: `/api/persist/events` 저장 완료(검증 포함) — 운영 UI 대시보드/리포트에서 동일 이벤트 조회 가능');
  lines.push('');

  lines.push('## 0. 요약 (결론)');
  lines.push('');
  lines.push(`- **5개 샘플 파일 24줄 → 이벤트 ${events.length}건 생성·영속화** (배치 2개: 장비별 커넥터 ${devicesBody.events.length}건 + 이기종 혼합 ${mixedBody.events.length}건)`);
  lines.push(`- 활성 ${active}건 / 오탐·노이즈 억제 ${suppressed}건`);
  lines.push(`- 탐지 근거: Sigma 규칙 매칭 ${sigmaCount}건, 로컬 휴리스틱 ${heuristicCount}건`);
  lines.push(`- 킬체인 인시던트 ${killChains.length}건${killChains.length > 0 ? ` (최고 종합 점수 ${killChains[0].compositeScore})` : ''}`);
  lines.push(`- 조직 Risk Score (샘플 집합 기준 ${asOfLabel}): **${levelLine(org168AsOf)}**, 24h: ${levelLine(org24AsOf)}`);
  lines.push(`- 조직 Risk Score (실제 현재 기준): 24h ${f1(org24Real.score)} · 168h ${f1(org168Real.score)} · 전체 ${f1(orgAllReal.score)} — 168h 윈도우는 샘플 시각 초과로 0건 반영`);
  lines.push('');

  lines.push('## 1. 수집 개요 (파일 → 장비 커넥터)');
  lines.push('');
  lines.push(mdTable(
    ['샘플 파일', '커넥터', '소스 타입', '장비 카테고리', '포맷', '이벤트 수', '억제'],
    SOURCE_GROUPS.map((group) => {
      const groupEvents = events.filter((event) => groupOf(event) === group.key);
      const sourceTypes = Array.from(new Set(groupEvents.map((event) => event.sourceType))).join(', ') || '-';
      const categories = Array.from(new Set(groupEvents.map((event) => event.deviceCategory))).join(', ') || '-';
      return [
        group.file.replace('sample_logs/', ''),
        group.key === '__MIXED__' ? '(rawLogs 직접 업로드)' : group.key,
        sourceTypes,
        categories,
        group.format,
        String(groupEvents.length),
        String(groupEvents.filter((event) => event.suppressedAsNoise).length),
      ];
    })
  ));
  lines.push('');
  lines.push('> 이기종 혼합 파일은 connectorEntries의 `forcedDeviceCategory`가 라인별 장비 분류를 덮어쓰는 서버 동작(app.ts) 때문에, 제품의 원본 이기종 업로드 경로(rawLogs + `auto-heterogeneous`)로 수집했다. 따라서 라인별 소스 타입/장비 카테고리가 정확히 분류된다.');
  lines.push('');

  lines.push('## 2. 장비별 분석 상세');
  lines.push('');
  SOURCE_GROUPS.forEach((group, groupIndex) => {
    const groupEvents = events.filter((event) => groupOf(event) === group.key);
    lines.push(`### 2.${groupIndex + 1} ${group.title}`);
    lines.push('');
    if (groupEvents.length === 0) {
      lines.push('_이벤트 없음_');
      lines.push('');
      return;
    }
    lines.push(`- 파일: \`${group.file}\` · 이벤트 ${groupEvents.length}건`);
    const categoryMix = new Map<string, number>();
    for (const event of groupEvents) {
      categoryMix.set(event.deviceCategory, (categoryMix.get(event.deviceCategory) ?? 0) + 1);
    }
    lines.push(`- 라인별 장비 분류: ${Array.from(categoryMix.entries()).map(([category, count]) => `${category} ${count}건`).join(', ')}`);
    lines.push('');
    lines.push(eventTableMd(groupEvents));
    lines.push('');
    lines.push('이벤트별 근거(마스크드 원문 + 분석 사유):');
    lines.push('');
    for (const event of groupEvents) {
      lines.push(`- **${event.id}** (${event.timestamp})${event.suppressedAsNoise ? ` — 억제: ${event.suppressionReason ?? '노이즈'}` : ''}`);
      lines.push('  ```');
      lines.push(`  ${event.rawLog}`);
      lines.push('  ```');
      lines.push(`  사유: ${event.reasoningKo}`);
    }
    lines.push('');
  });

  lines.push('## 3. 킬체인 인시던트 (전체)');
  lines.push('');
  if (killChains.length === 0) {
    lines.push('_성립된 킬체인 인시던트 없음 — 성립 조건: (공격자 IP + 대상 자산) 흐름에서 서로 다른 전술 2단계 이상, 30분 시간 창 내 공존_');
  }
  killChains.forEach((incident, index) => {
    lines.push(`### 3.${index + 1} ${incident.titleKo} — \`${incident.id}\``);
    lines.push('');
    lines.push(mdTable(
      ['종합 점수', '심각도', '상태', '공격자 IP', '영향 자산', '전술 단계 수'],
      [[String(incident.compositeScore), incident.severity, incident.status, incident.sourceIp, incident.assetName ?? incident.assetId, String(incident.stages.length)]]
    ));
    lines.push('');
    lines.push(mdTable(
      ['단계', '전술', 'ATT&CK', 'CAPEC', '이벤트', '시각'],
      incident.stages.map((stage, stageIndex) => [
        String(stageIndex + 1),
        `${stage.tacticId} ${stage.tacticNameKo}`,
        stage.attackId,
        stage.capecId,
        stage.eventId,
        stage.timestamp,
      ])
    ));
    lines.push('');
    lines.push(`권장 조치: ${incident.recommendedActionKo}`);
    lines.push('');
  });

  lines.push('## 4. 조직 위험도 점수');
  lines.push('');
  lines.push(mdTable(
    ['기준', 'now', '구간', 'Risk Score', '등급', '반영/전체', '조치'],
    [
      ['실제 현재 · 24h', nowReal.toISOString(), '24', f1(org24Real.score), RISK_LEVEL_META[org24Real.level].labelKo, `${org24Real.eventCount}/${org24Real.totalEventCount}`, RISK_LEVEL_META[org24Real.level].actionKo],
      ['실제 현재 · 168h', nowReal.toISOString(), '168', f1(org168Real.score), RISK_LEVEL_META[org168Real.level].labelKo, `${org168Real.eventCount}/${org168Real.totalEventCount}`, RISK_LEVEL_META[org168Real.level].actionKo],
      ['실제 현재 · 전체', nowReal.toISOString(), '전체', f1(orgAllReal.score), RISK_LEVEL_META[orgAllReal.level].labelKo, `${orgAllReal.eventCount}/${orgAllReal.totalEventCount}`, RISK_LEVEL_META[orgAllReal.level].actionKo],
      [`샘플 기준 · 24h`, asOf.toISOString(), '24', f1(org24AsOf.score), RISK_LEVEL_META[org24AsOf.level].labelKo, `${org24AsOf.eventCount}/${org24AsOf.totalEventCount}`, RISK_LEVEL_META[org24AsOf.level].actionKo],
      [`샘플 기준 · 168h`, asOf.toISOString(), '168', f1(org168AsOf.score), RISK_LEVEL_META[org168AsOf.level].labelKo, `${org168AsOf.eventCount}/${org168AsOf.totalEventCount}`, RISK_LEVEL_META[org168AsOf.level].actionKo],
    ]
  ));
  lines.push('');
  lines.push(`- 등급 체계: SAFE 0~29(안전) · CAUTION 30~59(주의) · WARNING 60~79(경계) · CRITICAL 80~100(위험)`);
  lines.push(`- 샘플 집합 기준 = 이벤트 최대 시각+1h(${asOfLabel}). 실제 현재 기준 168h 결과가 0건인 이유: 샘플 시각(2026-12-08)이 168시간(7일)을 초과 — 엔진의 시간 창 필터가 정상 동작한 결과임`);
  lines.push('');

  lines.push('## 5. 탐지 규칙 출처 (Sigma)');
  lines.push('');
  if (usedSigmaRules.length === 0) {
    lines.push('_매칭된 Sigma 규칙 없음_');
  } else {
    lines.push(mdTable(
      ['규칙 ID', '제목', '저작자', '라이선스', '출처', '레벨'],
      usedSigmaRules.map((rule) => [rule.id, rule.title, rule.author, rule.license, rule.source, rule.level])
    ));
  }
  lines.push('');

  lines.push('## 6. 산출물 목록 및 재현 방법');
  lines.push('');
  lines.push(mdTable(
    ['파일', '내용'],
    [
      ['reports/sample_ingestion/secops-summary.csv', `요약 CSV (${enriched.length}건) — ReportsView 스키마·인코딩 동일, event_score는 샘플 집합 기준`],
      ['reports/sample_ingestion/risk_report.md', '조직 보안 위험 평가 리포트 (RiskReportView 7개 섹션 미러)'],
      ['reports/sample_ingestion/analysis_report.md', '이 문서 — 장비별 수집·분석 상세'],
      ['reports/sample_ingestion/raw_events.json', '분석 이벤트 전체 + 배치 요약 (영속화된 payload와 동일)'],
      ['reports/sample_ingestion/kill_chains.json', '킬체인 인시던트 전체 (상관분석 엔진 산출)'],
      ['reports/sample_ingestion/api_responses/*.json', '운영 API 실제 응답 원본 (analyze_devices / analyze_mixed / persisted_labels)'],
    ]
  ));
  lines.push('');
  lines.push('재현:');
  lines.push('');
  lines.push('```bash');
  lines.push('PROD_ADMIN_EMAIL=... PROD_ADMIN_PASSWORD=... npx tsx scripts/ingest_sample_logs.ts');
  lines.push('npx tsx scripts/generate_sample_reports.ts');
  lines.push('```');
  lines.push('');
  return lines.join('\n');
};

// ---------------------------------------------------------------------------
// 산출물 4) raw_events.json / 5) kill_chains.json
// ---------------------------------------------------------------------------
const rawEventsJson = {
  generatedAt: nowReal.toISOString(),
  pipeline: 'prod /api/analyze-logs (Sigma + Local Heuristic fallback, usedFallback=' + String(devicesBody.usedFallback || mixedBody.usedFallback) + ')',
  batches,
  events,
};

const killChainsJson = {
  generatedAt: nowReal.toISOString(),
  windowMinutes: riskConfig.killChainWindowMinutes,
  incidents: killChains,
};

// ---------------------------------------------------------------------------
// 쓰기 + stdout 요약
// ---------------------------------------------------------------------------
mkdirSync(OUT_DIR, { recursive: true });
writeFileSync(join(OUT_DIR, 'secops-summary.csv'), `\uFEFF${csvBody}`, 'utf8');
writeFileSync(join(OUT_DIR, 'risk_report.md'), buildRiskReportMd(), 'utf8');
writeFileSync(join(OUT_DIR, 'analysis_report.md'), buildAnalysisReportMd(), 'utf8');
writeFileSync(join(OUT_DIR, 'raw_events.json'), JSON.stringify(rawEventsJson, null, 2), 'utf8');
writeFileSync(join(OUT_DIR, 'kill_chains.json'), JSON.stringify(killChainsJson, null, 2), 'utf8');

console.log('[reports] 산출물 저장 완료:');
for (const name of ['secops-summary.csv', 'risk_report.md', 'analysis_report.md', 'raw_events.json', 'kill_chains.json']) {
  console.log(`  - ${join('reports', 'sample_ingestion', name)}`);
}
console.log('');
console.log('[요약]');
console.log(`  이벤트 ${events.length}건 (활성 ${activeCount()} / 억제 ${suppressedCount()}) — Sigma ${sigmaMatchCount()}건, 휴리스틱 ${heuristicMatchCount()}건`);
console.log(`  킬체인 ${killChains.length}건${killChains.length > 0 ? ` — 최고: ${killChains[0].id} (${killChains[0].compositeScore}점, ${killChains[0].titleKo})` : ''}`);
console.log(`  조직 Risk (실제 현재): 24h=${f1(org24Real.score)} SAFE 윈도우밖=${org24Real.eventCount}건 / 168h=${f1(org168Real.score)} (${org168Real.eventCount}건) / 전체=${f1(orgAllReal.score)} (${orgAllReal.eventCount}건)`);
console.log(`  조직 Risk (샘플 기준 ${asOfLabel}): 24h=${levelLine(org24AsOf)} / 168h=${levelLine(org168AsOf)}`);

function activeCount(): number {
  return events.filter((event) => !event.suppressedAsNoise).length;
}
function suppressedCount(): number {
  return events.filter((event) => event.suppressedAsNoise).length;
}
function sigmaMatchCount(): number {
  return events.filter((event) => event.matchedBy === 'Sigma Rule' || event.matchedBy === 'Sigma + LLM').length;
}
function heuristicMatchCount(): number {
  return events.filter((event) => event.matchedBy === 'Local Heuristic').length;
}