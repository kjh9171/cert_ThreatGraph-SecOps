/**
 * [Phase 1] AI Copilot 결정론적 규칙 엔진 검증 테스트 (src/lib 순수 TS).
 *
 * 실행: `npm test` (node --import tsx --test tests/*.test.ts)
 *
 * 검증 항목:
 * 1. isActiveThreatEvent — 대시보드 Active 집계와 동일 기준(BENIGN/UNKNOWN 제외).
 * 2. deriveCopilotRecommendations — 규칙 1~4 파생, 최대 4건 캡, 실행 이력 중복 제거.
 * 3. answerCopilotQuestion — 7단계 키워드 규칙, 미매칭 시 null(환각 금지).
 * 4. synthesizePipelineStatus — DEMO_MODE 합성의 서버 등가 shape + 24h 집계.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type {
  AnalyzedEvent,
  EnrichedSecurityEvent,
  SoarExecutionRecord,
} from '../src/types/security.ts';
import type { OrgRiskScoreResult } from '../src/lib/riskScore.ts';
import {
  answerCopilotQuestion,
  deriveCopilotRecommendations,
  isActiveThreatEvent,
  synthesizePipelineStatus,
} from '../src/lib/copilot.ts';

// ---------------------------------------------------------------------------
// 픽스처
// ---------------------------------------------------------------------------

function makeEvent(
  overrides: Partial<EnrichedSecurityEvent> & { id: string }
): EnrichedSecurityEvent {
  return {
    timestamp: new Date().toISOString(),
    sourceType: 'WAF',
    srcIp: '203.0.113.10',
    dstAsset: {
      assetId: 'asset-web-01',
      name: '주문 API 게이트웨이',
      tier: 'Internal Service',
      criticalityWeight: 1,
      ports: [443],
      techStack: [],
      ownerTeam: '테스트',
    },
    dstPort: 443,
    attackType: 'SQL Injection',
    attackId: 'T1190',
    tacticId: 'TA0001',
    capecId: 'CAPEC-66',
    cweId: 'CWE-89',
    labelStatus: 'GOLD',
    confidence: 90,
    baseSeverity: 8,
    assetWeight: 1,
    riskScore: 40,
    rawLogMasked: 'masked log line',
    reasoningKo: '테스트 근거',
    ...overrides,
  };
}

function makeOrg(overrides: Partial<OrgRiskScoreResult> = {}): OrgRiskScoreResult {
  return {
    score: 70,
    level: 'WARNING',
    rawScore: 100,
    adjustedRawScore: 120,
    eventCount: 4,
    totalEventCount: 4,
    windowHours: null,
    topAttackType: 'SQL Injection',
    topAttackScore: 75,
    burstMultiplier: 1,
    burstReasons: [],
    saturationK: 1,
    oldestEventHours: 1,
    calculatedAt: new Date().toISOString(),
    ...overrides,
  };
}

function makeExecution(
  overrides: Partial<SoarExecutionRecord> = {}
): SoarExecutionRecord {
  return {
    executionId: 'soar-test-1',
    action: 'block_ip',
    target: '203.0.113.10',
    detectionId: 'ev-1',
    note: '',
    status: 'executed',
    connectorStatus: 'pending',
    approvedBy: 'admin@acme.local',
    executedAt: new Date().toISOString(),
    ...overrides,
  };
}

/** 기본 시나리오 이벤트 4건 — IP별 2건(차단 후보 1개) + 자격증명 공격 1건 + 단일 이벤트 1건. */
function baseEvents(): EnrichedSecurityEvent[] {
  return [
    makeEvent({ id: 'ev-1', srcIp: '203.0.113.10', riskScore: 40 }),
    makeEvent({ id: 'ev-2', srcIp: '203.0.113.10', riskScore: 35 }),
    makeEvent({
      id: 'ev-3',
      srcIp: '198.51.100.20',
      dstAsset: {
        assetId: 'asset-db-01',
        name: '운영 DB',
        tier: 'Crown Jewel',
        criticalityWeight: 1.5,
        ports: [5432],
        techStack: [],
        ownerTeam: 'DB팀',
      },
      attackType: 'Brute Force',
      attackId: 'T1110',
      capecId: 'CAPEC-49',
      cweId: 'CWE-307',
      labelStatus: 'AI_PRELABELED',
      riskScore: 55,
    }),
    makeEvent({
      id: 'ev-4',
      srcIp: '192.0.2.5',
      dstAsset: {
        assetId: 'asset-batch-01',
        name: '배치 서버',
        tier: 'Dev/Staging',
        criticalityWeight: 0.8,
        ports: [],
        techStack: [],
        ownerTeam: '운영팀',
      },
      attackType: 'Scripting',
      attackId: 'T1059',
      capecId: 'CAPEC-7',
      cweId: 'CWE-94',
      labelStatus: 'PENDING',
      riskScore: 20,
    }),
  ];
}

// ---------------------------------------------------------------------------
// 1)isActiveThreatEvent
// ---------------------------------------------------------------------------

test('isActiveThreatEvent — 대시보드 Active 집계와 동일 기준', () => {
  assert.equal(isActiveThreatEvent(makeEvent({ id: 'e1', labelStatus: 'GOLD' })), true);
  assert.equal(isActiveThreatEvent(makeEvent({ id: 'e2', labelStatus: 'AI_PRELABELED' })), true);
  assert.equal(isActiveThreatEvent(makeEvent({ id: 'e3', labelStatus: 'PENDING' })), true);
  assert.equal(isActiveThreatEvent(makeEvent({ id: 'e4', labelStatus: 'BENIGN' })), false);
  assert.equal(isActiveThreatEvent(makeEvent({ id: 'e5', labelStatus: 'UNKNOWN' })), false);
  assert.equal(
    isActiveThreatEvent(makeEvent({ id: 'e6', labelStatus: 'GOLD', attackId: 'UNKNOWN' })),
    false
  );
});

// ---------------------------------------------------------------------------
// 2)deriveCopilotRecommendations
// ---------------------------------------------------------------------------

test('deriveCopilotRecommendations — 규칙 1~4 파생(기본 시나리오 4건)', () => {
  const recs = deriveCopilotRecommendations({
    events: baseEvents(),
    org: makeOrg(),
    recentExecutions: [],
  });
  // 정확히 4건 — block(1) + revoke(1) + ticket(1) + notify(1).
  assert.equal(recs.length, 4);

  // 규칙 1: 점수된 이벤트 ≥2건인 IP만 차단 추천 — 203.0.113.10(2건, 합산 75점).
  const blocks = recs.filter((r) => r.action === 'block_ip');
  assert.equal(blocks.length, 1, '단일 이벤트 IP(198.51.100.20/192.0.2.5)는 차단 추천 없음');
  assert.equal(blocks[0]?.target, '203.0.113.10');
  assert.deepEqual(blocks[0]?.evidenceEventIds, ['ev-1', 'ev-2']);
  assert.equal(blocks[0]?.severity, 'high');
  assert.match(blocks[0]?.rationaleKo ?? '', /203\.0\.113\.10/);

  // 규칙 2: 자격 증명 공격(T1110/CAPEC-49) → 타깃=대상 자산명.
  const revoke = recs.find((r) => r.action === 'revoke_credentials');
  assert.ok(revoke);
  assert.equal(revoke.target, '운영 DB');
  assert.deepEqual(revoke.evidenceEventIds, ['ev-3']);
  assert.equal(revoke.severity, 'high');

  // 규칙 3: 최고 위험 이벤트(ev-3, 55점 ≥ 50 → high) → 티켓.
  const ticket = recs.find((r) => r.action === 'create_ticket');
  assert.ok(ticket);
  assert.equal(ticket.target, '[SecOps] Brute Force 대응 — 운영 DB');
  assert.deepEqual(ticket.evidenceEventIds, ['ev-3']);
  assert.equal(ticket.severity, 'high');

  // 규칙 4: org 70점 ≥ 60 → telegram(70 < 80 → medium).
  const notify = recs.find((r) => r.action === 'notify_telegram');
  assert.ok(notify);
  assert.equal(notify.severity, 'medium');
  assert.match(notify.rationaleKo, /70점/);
});

test('deriveCopilotRecommendations — 최대 4건 캡 + 합산 위험도 내림차순 상위 2 IP', () => {
  // 후보 5건: IP 3개×2건(차단) + 자격증명 1건(폐기) + 티켓 + notify → 캡 4.
  const events: EnrichedSecurityEvent[] = [
    makeEvent({ id: 'a1', srcIp: '10.1.1.1', riskScore: 30 }),
    makeEvent({ id: 'a2', srcIp: '10.1.1.1', riskScore: 30 }),
    makeEvent({ id: 'b1', srcIp: '10.2.2.2', riskScore: 25 }),
    makeEvent({ id: 'b2', srcIp: '10.2.2.2', riskScore: 25 }),
    makeEvent({ id: 'c1', srcIp: '10.3.3.3', riskScore: 20 }),
    makeEvent({ id: 'c2', srcIp: '10.3.3.3', riskScore: 20 }),
    makeEvent({
      id: 'd1',
      srcIp: '10.4.4.4',
      attackId: 'T1078',
      capecId: 'CAPEC-115',
      riskScore: 45,
    }),
  ];
  const recs = deriveCopilotRecommendations({
    events,
    org: makeOrg({ score: 70 }),
    recentExecutions: [],
  });
  assert.equal(recs.length, 4, 'MAX_RECOMMENDATIONS=4 캡');
  const blockedTargets = recs
    .filter((r) => r.action === 'block_ip')
    .map((r) => r.target);
  // 합산 60 > 50 > 40 — 상위 2개(10.1.1.1, 10.2.2.2)만.
  assert.deepEqual(blockedTargets, ['10.1.1.1', '10.2.2.2']);
  // 5번째 후보(notify_telegram)는 캡으로 잘려나간다.
  assert.equal(recs.some((r) => r.action === 'notify_telegram'), false);
});

test('deriveCopilotRecommendations — 최근 실행 이력과 (action,target) 중복 제거', () => {
  const recs = deriveCopilotRecommendations({
    events: baseEvents(),
    org: makeOrg(),
    recentExecutions: [makeExecution({ action: 'block_ip', target: '203.0.113.10' })],
  });
  // 이미 차단 실행된 IP는 추천에서 제외 → revoke/ticket/notify 3건만 남는다.
  assert.equal(recs.some((r) => r.action === 'block_ip'), false);
  assert.equal(recs.length, 3);
});

test('deriveCopilotRecommendations — 활성 이벤트 없으면 빈 배열', () => {
  const recs = deriveCopilotRecommendations({
    events: [
      makeEvent({ id: 'x1', labelStatus: 'BENIGN' }),
      makeEvent({ id: 'x2', labelStatus: 'UNKNOWN', attackId: 'T1190' }),
    ],
    org: makeOrg({ score: 10 }),
    recentExecutions: [],
  });
  assert.deepEqual(recs, []);
});
// ---------------------------------------------------------------------------
// 3)answerCopilotQuestion — 7단계 키워드 규칙 + null 폴백(환각 금지)
// ---------------------------------------------------------------------------

test('answerCopilotQuestion — 규칙 1: 조직 위험도 요약', () => {
  const answer = answerCopilotQuestion('현재 위험도는?', {
    events: baseEvents(),
    org: makeOrg({ score: 70, level: 'WARNING', eventCount: 4, topAttackType: 'SQL Injection' }),
    recentExecutions: [],
  });
  assert.ok(answer);
  assert.equal(answer.question, '현재 위험도는?');
  assert.match(answer.answerKo, /70점\(경계\)/);
  assert.match(answer.answerKo, /이벤트 4건/);
  assert.match(answer.answerKo, /SQL Injection/);
});

test('answerCopilotQuestion — 규칙 2: 최고 위험 IP(합산 점수 내림차순)', () => {
  const answer = answerCopilotQuestion('가장 위험한 IP는?', {
    events: baseEvents(),
    org: makeOrg(),
    recentExecutions: [],
  });
  assert.ok(answer);
  // 203.0.113.10: ev-1(40)+ev-2(35)=75점이 최상위.
  assert.match(answer.answerKo, /203\.0\.113\.10/);
  assert.match(answer.answerKo, /합산 위험도 75점/);
});

test('answerCopilotQuestion — 규칙 3: 공격 유형 TOP3(점수 내림차순)', () => {
  const answer = answerCopilotQuestion('공격 유형 TOP은?', {
    events: baseEvents(),
    org: makeOrg(),
    recentExecutions: [],
  });
  assert.ok(answer);
  assert.match(answer.answerKo, /SQL Injection 2건\(75점\)/);
  assert.match(answer.answerKo, /Brute Force 1건\(55점\)/);
});

test('answerCopilotQuestion — 규칙 4: 권장 조치 요약 + 근거 이벤트 ID', () => {
  const answer = answerCopilotQuestion('먼저 무엇을 해야 하나?', {
    events: baseEvents(),
    org: makeOrg({ score: 70 }),
    recentExecutions: [],
  });
  assert.ok(answer);
  assert.match(answer.answerKo, /추천 대응 조치 4건/);
  // 차단/폐기/티켓의 근거 이벤트 ID가 인용된다.
  assert.ok(answer.eventIds.includes('ev-1'));
  assert.ok(answer.eventIds.includes('ev-3'));
});

test('answerCopilotQuestion — 규칙 5: SOAR 실행 이력(빈 이력/존재)', () => {
  const empty = answerCopilotQuestion('SOAR 실행 이력 알려줘', {
    events: baseEvents(),
    org: makeOrg(),
    recentExecutions: [],
  });
  assert.ok(empty);
  assert.match(empty.answerKo, /이력이 없습니다/);

  const withHistory = answerCopilotQuestion('soar 이력', {
    events: baseEvents(),
    org: makeOrg(),
    recentExecutions: [
      makeExecution({ action: 'block_ip', target: '203.0.113.99', status: 'executed' }),
    ],
  });
  assert.ok(withHistory);
  assert.match(withHistory.answerKo, /최근 SOAR 실행 1건/);
  assert.match(withHistory.answerKo, /203\.0\.113\.99/);
});

test('answerCopilotQuestion — 규칙 6: 수집/이벤트 통계(24h 창)', () => {
  const now = Date.now();
  const events = [
    makeEvent({ id: 's1', timestamp: new Date(now - 60 * 60_000).toISOString() }),
    makeEvent({ id: 's2', timestamp: new Date(now - 48 * 3_600_000).toISOString() }),
  ];
  const answer = answerCopilotQuestion('수집된 이벤트 건수는?', {
    events,
    org: makeOrg(),
    recentExecutions: [],
  });
  assert.ok(answer);
  assert.match(answer.answerKo, /총 2건/);
  assert.match(answer.answerKo, /최근 24시간에는 1건/);
});

test('answerCopilotQuestion — 규칙 7: 기능 소개', () => {
  const answer = answerCopilotQuestion('너는 무엇을 할 수 있어?', {
    events: [],
    org: makeOrg(),
    recentExecutions: [],
  });
  assert.ok(answer);
  assert.match(answer.answerKo, /Phase 2/);
});

test('answerCopilotQuestion — 미매칭 질문은 null(데이터 외 추측 금지)', () => {
  const answer = answerCopilotQuestion('내일 날씨 어때?', {
    events: baseEvents(),
    org: makeOrg(),
    recentExecutions: [],
  });
  assert.equal(answer, null);
});

test('answerCopilotQuestion — 빈 질문/활성 데이터 없음 폴백', () => {
  assert.equal(
    answerCopilotQuestion('   ', { events: [], org: makeOrg(), recentExecutions: [] }),
    null
  );
  const empty = answerCopilotQuestion('현재 위험도는?', {
    events: [],
    org: makeOrg({ score: 0, level: 'SAFE', eventCount: 0 }),
    recentExecutions: [],
  });
  assert.ok(empty);
  assert.match(empty.answerKo, /답변할 데이터가 없습니다/);
});

// ---------------------------------------------------------------------------
// 4)synthesizePipelineStatus — DEMO_MODE 합성(서버 응답 등가 shape)
// ---------------------------------------------------------------------------

function makeAnalyzed(
  overrides: Partial<AnalyzedEvent> & { id: string }
): AnalyzedEvent {
  return {
    timestamp: new Date().toISOString(),
    sourceType: 'WAF',
    deviceCategory: '단일 보안장비',
    assetId: 'asset-web-01',
    sourceIp: '203.0.113.10',
    rawLog: 'test log line',
    attackId: 'T1190',
    tacticId: 'TA0001',
    capecId: 'CAPEC-66',
    cweId: 'CWE-89',
    matchedBy: 'Sigma + LLM',
    confidence: 90,
    baseSeverityScore: 8,
    assetRiskScore: 12,
    suppressedAsNoise: false,
    reasoningKo: '테스트',
    ...overrides,
  };
}

test('synthesizePipelineStatus — 6 스테이지 shape + 24h 집계 + (데모) 표기', () => {
  const now = Date.now();
  const status = synthesizePipelineStatus({
    events: [
      makeAnalyzed({ id: 'p1', timestamp: new Date(now - 30 * 60_000).toISOString() }),
      makeAnalyzed({
        id: 'p2',
        timestamp: new Date(now - 48 * 3_600_000).toISOString(),
      }),
      makeAnalyzed({ id: 'p3', attackId: 'UNKNOWN' }),
    ],
    executions: [makeExecution({ executedAt: new Date(now - 60_000).toISOString() })],
    generatedAt: '2026-01-01T00:00:00.000Z',
  });

  assert.equal(status.generatedAt, '2026-01-01T00:00:00.000Z');
  assert.equal(status.stages.length, 6);
  assert.deepEqual(
    status.stages.map((s) => s.id),
    ['ingest', 'api', 'storage', 'visualize', 'insight', 'response']
  );
  // p1(30분 전, T1190) + p3(현재, UNKNOWN) → 24h 내 2건, 파생 유형 1종(T1190).
  assert.equal(status.events.total, 3);
  assert.equal(status.events.last24h, 2);
  assert.equal(status.soar.total, 1);
  assert.equal(status.soar.last24h, 1);
  const ingest = status.stages.find((s) => s.id === 'ingest');
  assert.equal(ingest?.health, 'ok');
  assert.match(ingest?.detail ?? '', /\(데모\)/);
  const insight = status.stages.find((s) => s.id === 'insight');
  assert.equal(insight?.metric, 1);
  const response = status.stages.find((s) => s.id === 'response');
  assert.equal(response?.health, 'ok');
  assert.equal(status.storageKind, 'file');
});

test('synthesizePipelineStatus — 빈 입력은 전부 idle(관찰 대기)', () => {
  const status = synthesizePipelineStatus({ events: [], executions: [] });
  for (const stage of status.stages) {
    if (stage.id === 'api' || stage.id === 'storage' || stage.id === 'visualize') continue;
    assert.equal(stage.health, 'idle', `${stage.id}는 idle이어야 함`);
  }
  assert.equal(status.events.last24h, 0);
  assert.equal(status.soar.last24h, 0);
});
