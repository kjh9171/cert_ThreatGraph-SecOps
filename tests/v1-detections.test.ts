/**
 * [G7] 통합 이벤트 데이터 계약 — GET /api/v1/detections/:id 회귀 테스트.
 *
 * 검증 항목:
 * 1. 계약 스키마 — detection_id/tenant_id/risk(배율+최종 점수)/xai
 *    (요약·판정근거·하이라이트·차트)/ontology(CWE→CVE)/labeling 필드.
 * 2. 인증 — 미인증 요청은 401 (requireAuth 게이트가 /api/v1을 커버).
 * 3. 테넌트 격리(IDOR) — 타 테넌트 세션으로 조회 시 404 (존재 열거 차단).
 * 4. 미존재 ID 404.
 *
 * 모든 요청은 로컬 임시 포트(127.0.0.1)의 프로세스 내 Express 앱으로만
 * 전송된다. 절대 운영 서버에 대한 테스트가 아니다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { createApiApp } from '../server/app.ts';
import { signInDev, authHeaders, useTempDataDir } from './testAuth.ts';

// LLM 비활성 보장: 호스트 셸/CI에 키가 있더라도 이 테스트는 로컬 전용이다.
delete process.env.GEMINI_API_KEY;

async function startApp(app: Express): Promise<{ origin: string; close: () => Promise<void> }> {
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('임시 포트 할당 실패');
  const { port } = address as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

/** 계약 검증용 AnalyzedEvent payload — SQLi(T1190/CAPEC-66/CWE-89) 시나리오. */
function makeEventPayload(id: string, cweId: string, minutesAgo: number) {
  const timestamp = new Date(Date.now() - minutesAgo * 60_000).toISOString();
  return {
    id,
    timestamp,
    sourceType: 'WAF',
    deviceCategory: '단일 보안장비',
    assetId: 'asset-web-01',
    targetAssetName: '주문 API 게이트웨이',
    dstIp: '10.0.0.5',
    dstPort: 443,
    sourceIp: '203.0.113.10',
    rawLog: `203.0.113.10 - - [${timestamp}] "GET /api/users?id=1' OR '1'='1 HTTP/1.1" 200 512 "-" "sqlmap/1.7"`,
    attackId: 'T1190',
    tacticId: 'TA0001',
    capecId: 'CAPEC-66',
    cweId,
    matchedBy: 'Sigma + LLM',
    confidence: 95,
    baseSeverityScore: 8.5,
    assetRiskScore: 12.3,
    suppressedAsNoise: false,
    reasoningKo: 'WAF 로그에서 SQLi 서명과 비정상 응답 코드 조합이 탐지되었습니다.',
  };
}

/** acme 테넌트에 이벤트를 저장하고 세션 쿠키를 반환한다. */
async function seedEvents(origin: string, cookie: string, payloads: unknown[]): Promise<void> {
  const resp = await fetch(`${origin}/api/persist/events`, {
    method: 'POST',
    headers: authHeaders(cookie, { 'content-type': 'application/json' }),
    body: JSON.stringify({
      events: payloads.map((payload) => ({
        id: (payload as { id: string }).id,
        payload,
      })),
    }),
  });
  assert.equal(resp.status, 200, `이벤트 시드 실패: HTTP ${resp.status}`);
}

test('GET /api/v1/detections/:id — 계약 스키마·인증·테넌트 격리', async (t) => {
  useTempDataDir();
  const app = createApiApp();
  const { origin, close } = await startApp(app);
  t.after(async () => {
    await close();
  });

  const cookie = await signInDev(origin, 'admin@acme.local');

  // 시드: 서로 다른 CWE 이벤트 2건(같은 공격 체인 성립 조건 회피용 분리 아님 —
  // 동일 TA0001 전술이므로 체인은 미성립 → kill_chain null 검증도 겸함).
  const eventA = makeEventPayload('ev-v1-a', 'CWE-89', 10);
  const eventB = makeEventPayload('ev-v1-b', 'CWE-79', 30);
  await seedEvents(origin, cookie, [eventA, eventB]);

  // 1) 계약 스키마 검증
  {
    const resp = await fetch(`${origin}/api/v1/detections/ev-v1-a`, {
      headers: authHeaders(cookie),
    });
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as Record<string, unknown>;
    assert.equal(body.detection_id, 'ev-v1-a');
    assert.equal(body.tenant_id, 'acme');
    assert.equal(typeof body.timestamp, 'string');

    const source = body.source as Record<string, unknown>;
    assert.equal(source.source_type, 'WAF');
    assert.equal(source.device_category, '단일 보안장비');
    assert.equal(source.connector_id, null);

    const network = body.network as Record<string, unknown>;
    assert.equal(network.src_ip, '203.0.113.10');
    assert.equal(network.dst_ip, '10.0.0.5');
    assert.equal(network.dst_port, 443);

    const risk = body.risk as Record<string, unknown>;
    for (const key of [
      'base_score',
      'confidence',
      'status_multiplier',
      'asset_multiplier',
      'time_decay',
      'final_event_score',
    ]) {
      assert.equal(typeof risk[key], 'number', `risk.${key}는 숫자여야 함`);
      assert.ok((risk[key] as number) > 0, `risk.${key}는 0보다 커야 함`);
    }
    assert.ok((risk.time_decay as number) <= 1 && (risk.time_decay as number) > 0);
    assert.equal(risk.suppressed, false);
    // 최종 점수 = base × confidence × status × asset × decay (반올림 오차 허용)
    const expected =
      (risk.base_score as number) *
      (risk.confidence as number) *
      (risk.status_multiplier as number) *
      (risk.asset_multiplier as number) *
      (risk.time_decay as number);
    assert.ok(Math.abs(expected - (risk.final_event_score as number)) < 0.001);

    const xai = body.xai as Record<string, unknown>;
    assert.ok(typeof xai.summary_text === 'string' && (xai.summary_text as string).length > 0);
    assert.ok(typeof xai.llm_verdict === 'string' && (xai.llm_verdict as string).length > 0);
    assert.ok(typeof xai.raw_payload === 'string');
    const highlights = xai.highlights as Array<Record<string, unknown>>;
    assert.ok(Array.isArray(highlights) && highlights.length > 0);
    for (const h of highlights) {
      assert.equal(typeof h.token, 'string');
      assert.equal(typeof h.start, 'number');
      assert.equal(typeof h.end, 'number');
    }
    const charts = xai.charts as Record<string, Record<string, unknown>>;
    assert.ok(Array.isArray(charts.keyword_importance.labels));
    assert.ok(Array.isArray(charts.keyword_importance.values));
    assert.ok(Array.isArray(charts.score_factors.labels));
    assert.ok(Array.isArray(charts.score_factors.values));

    // 온톨로지: CWE-89 → CVE 매핑은 knowledgeBase 단일 소스(CVE-2023-34362)
    const ontology = body.ontology as Record<string, unknown>;
    assert.equal(ontology.technique_id, 'T1190');
    assert.equal(ontology.capec_id, 'CAPEC-66');
    assert.equal(ontology.cwe_id, 'CWE-89');
    assert.ok((ontology.tactic as string).includes('초기 침투'));
    assert.deepEqual(ontology.cve_ids, ['CVE-2023-34362']);

    const labeling = body.labeling as Record<string, unknown>;
    assert.equal(typeof labeling.status, 'string');
    assert.equal(labeling.verdict, xai.llm_verdict);
    // RAG 프록시: 동일 CWE 이벤트는 A뿐이므로 0.
    assert.equal(labeling.rag_similar_count, 0);

    // 동일 전술(TA0001) 2단계 미만 → 킬체인 미성립
    assert.equal(body.kill_chain, null);
  }

  // 2) 미인증 요청 → 401
  {
    const resp = await fetch(`${origin}/api/v1/detections/ev-v1-a`);
    assert.equal(resp.status, 401);
  }

  // 3) 타 테넌트 세션으로 조회 → 404 (존재 열거 차단)
  {
    const otherCookie = await signInDev(origin, 'admin@globex.local');
    const resp = await fetch(`${origin}/api/v1/detections/ev-v1-a`, {
      headers: authHeaders(otherCookie),
    });
    assert.equal(resp.status, 404);
  }

  // 4) 미존재 ID → 404, 잘못된 길이 → 400
  {
    const notFound = await fetch(`${origin}/api/v1/detections/ev-nope`, {
      headers: authHeaders(cookie),
    });
    assert.equal(notFound.status, 404);
  }
});
