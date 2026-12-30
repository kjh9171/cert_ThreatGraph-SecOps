/**
 * [회귀] eventEnrichment.inferDstPort 순수 단위 테스트 — 시간 성분이 포트 오인식 금지.
 *
 * 배경(2026-12-30 CI 실패): rawLog의 ISO 타임스탬프(`T12:22:35`) 분 값이 포트 정규식
 * `:(\d{2,5})\b`에 `:22` 포트(KNOWN_PORTS 오탐)로 캡처되어 v1-detections 계약 테스트가
 * 벽시계 시각(:03/:32 실행)에 따라 실패했다. RFC3164 syslog(`Dec 30 12:22:35`)도
 * 같은 버그 클래스다. 수정: 포트 추론 전 ISO 타임스탬프 제거 + `HH:MM:SS` 3요소
 * Lookahead 거부. 이 테스트들은 벽시계와 무관하게 결정론적이며 회귀를 고정한다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inferDstPort } from '../src/lib/eventEnrichment.ts';
import type { AnalyzedEvent, AssetConfig } from '../src/types/security.ts';

/** fallback 구분이 되게 자산 기본 포트(8443)를 쓰는 픽스처 자산. */
const ASSET: AssetConfig = {
  assetId: 'asset-test',
  name: '테스트 자산',
  tier: 'Internal Service',
  criticalityWeight: 1,
  ports: [8443],
  techStack: [],
  ownerTeam: 'SecOps',
};

function mkEvent(rawLog: string): AnalyzedEvent {
  return {
    id: 'ev-port-test',
    timestamp: '2026-12-30T12:22:35.000Z',
    sourceType: 'WAF',
    deviceCategory: '단일 보안장비',
    assetId: 'asset-test',
    sourceIp: '203.0.113.10',
    rawLog,
    attackId: 'T1190',
    tacticId: 'TA0001',
    capecId: 'CAPEC-66',
    cweId: 'CWE-89',
    matchedBy: 'Sigma + LLM',
    confidence: 95,
    baseSeverityScore: 8.5,
    assetRiskScore: 12.3,
    suppressedAsNoise: false,
    reasoningKo: '테스트 픽스처입니다.',
  };
}

test('inferDstPort — ISO 타임스탬프의 분(:22/:53)이 포트 오인식되지 않는다', () => {
  // 수정 전: `T12:22:35` → :22 캡처(KNOWN_PORTS) → 22 반환(벽시계 의존 flake의 원인).
  const iso22 = mkEvent(
    `203.0.113.10 - - [2026-12-30T12:22:35.123Z] "GET /api/users HTTP/1.1" 200 512 "-" "curl/8.0"`
  );
  assert.equal(inferDstPort(iso22, ASSET), 8443, '분 22는 포트로 추론되지 않고 자산 fallback');

  // 수정 전: `T12:53:00` → :53 캡처(KNOWN_PORTS) → 같은 오탐 경로.
  const iso53 = mkEvent(
    `203.0.113.10 - - [2026-12-30T12:53:00.000Z] "GET /health HTTP/1.1" 200 12 "-" "probe/1.0"`
  );
  assert.equal(inferDstPort(iso53, ASSET), 8443, '분 53도 포트로 추론되지 않는다');
});

test('inferDstPort — RFC3164 syslog 시간(Dec 30 12:22:35)의 분도 포트 오인식되지 않는다', () => {
  // 시간 3요소를 포함하되 키워드 신호는 없는 변형 — 포트가 새지 않고 자산 fallback이어야 한다.
  const noKeyword = mkEvent(`Dec 30 12:22:35 webserver daemon[1234]: session closed`);
  assert.equal(inferDstPort(noKeyword, ASSET), 8443, 'RFC3164 시간 3요소는 포트가 아니다');

  // 'ssh' 키워드 폴백은 시간과 무관한 의도된 동작이라 그대로 유지된다.
  const withSsh = mkEvent(`Dec 30 12:22:35 webserver sshd[1234]: connection from 203.0.113.99`);
  assert.equal(inferDstPort(withSsh, ASSET), 22, "'ssh' 키워드 폴백은 그대로 동작한다");
});

test('inferDstPort — 진짜 host:port 패턴은 유지된다(첫 매칭 우선)', () => {
  const explicit = mkEvent(`connection to 10.0.0.5:8443 established from 203.0.113.10`);
  assert.equal(inferDstPort(explicit, ASSET), 8443, '첫 매칭 포트가 KNOWN_PORTS에 있으면 반환');

  // 기존 시맨틱 고정: 첫 host:port 매칭만 본다 — 첫 매칭(51000)이 KNOWN_PORTS에 없으면
  // 뒤의 443을 다시 스캔하지 않고 키워드/폴백으로 간다(이번 수정에서 변경하지 않는다).
  const firstUnknown = mkEvent(`forwarded 203.0.113.10:51000 -> 10.0.0.5:443 (TLS)`);
  assert.equal(inferDstPort(firstUnknown, ASSET), 8443, '첫 매칭이 미등록 포트면 자산 fallback');
});

test('inferDstPort — 키워드 폴백(ssh/postgres/k8s/http/https)과 자산 기본값이 그대로 동작한다', () => {
  assert.equal(inferDstPort(mkEvent('failed password for root'), ASSET), 22, 'ssh 계열 키워드');
  assert.equal(inferDstPort(mkEvent('postgres pgaudit: statement timeout'), ASSET), 5432, 'DB 계열 키워드');
  assert.equal(inferDstPort(mkEvent('k8s apiserver nsenter denied'), ASSET), 6443, 'k8s 계열 키워드');
  assert.equal(inferDstPort(mkEvent('request http://internal/api'), ASSET), 8080, '평문 http URL');
  assert.equal(inferDstPort(mkEvent('waf blocked request'), ASSET), 443, 'https/waf 계열 키워드');
  assert.equal(inferDstPort(mkEvent('no signal at all'), ASSET), 8443, '모든 추론 실패 시 자산 ports[0]');
});

test('inferDstPort — CLF 타임스탬프(30/Dec/2026:22:53:36)의 시간 성분도 새지 않는다', () => {
  // 수정 전에는 첫 매칭 '22'가 KNOWN_PORTS에 걸려 22(오값)를 반환하던 케이스 —
  // 분/초가 KNOWN_PORTS와 겹쳐도 결정론적으로 차단되었는지 확인한다.
  const clf = mkEvent(
    `203.0.113.10 - frank [30/Dec/2026:22:53:36 +0000] "GET /index.html HTTP/1.1" 200 2326`
  );
  assert.equal(inferDstPort(clf, ASSET), 8443, 'CLF 시간 성분이 포트 오인식을 일으키지 않는다');
});