/**
 * [회귀] deterministicEngine 페이로드 규칙 — SQLi 스택 쿼리 오탐 근절 (P2 백테스트 발견 2026-12-30).
 *
 * 배경: TG-SQLI-001의 스택 쿼리 절(`;\s*(drop|delete|...)`)이 정상 트랜잭션 감사 로그
 * (`BEGIN; DELETE FROM tmp_imports; COMMIT;`)에 매칭됐다 — P2 진입 게이트 백테스트가
 * benign ben-dbx-07의 FP(combined 0.54 CAUTION)로 적출. 수정: 절을 따옴표 앵커
 * (`['"]\s*;`)로 강제 — 따옴표 escape 스택 인젝션(`'; DROP TABLE`)만 적중한다.
 * 이 테스트는 오탐 근절과 탐지 유지를 동시에 고정한다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalizeLine } from '../server/parser/normalizer.ts';
import { evaluateDeterministic } from '../server/detection/deterministicEngine.ts';

const NOW_ISO = '2026-12-30T00:00:00.000Z';

function runRules(rawLog: string): ReturnType<typeof evaluateDeterministic> {
  const event = normalizeLine(rawLog, { format: 'auto', now: NOW_ISO, sequence: 0 });
  return evaluateDeterministic(event, { tenantId: 'unit-sqli-test', nowMs: Date.parse(NOW_ISO) });
}

function hasSqli(det: ReturnType<typeof evaluateDeterministic>): boolean {
  return det.matchedRules.some((rule) => rule.ruleId === 'TG-SQLI-001');
}

test('TG-SQLI-001 — 정상 트랜잭션 감사 로그(BEGIN; DELETE; COMMIT)는 오탐되지 않는다', () => {
  const det = runRules('db-audit: BEGIN; DELETE FROM tmp_imports; COMMIT; duration=14ms');
  assert.ok(!hasSqli(det), '따옴표 없는 `; DELETE`는 매칭 금지 — ben-dbx-07 FP 수정');
  assert.equal(det.ruleScore, 0, '적중 규칙 없음 → ruleScore 0');
});

test('TG-SQLI-001 — 따옴표 escape 스택 쿼리는 계속 탐지한다', () => {
  const single = runRules(`blocked request: id=1'; DROP TABLE users--`);
  assert.ok(hasSqli(single), "따옴표 앵커 스택 인젝션(' ; DROP)은 매칭 유지");

  const double = runRules(`blocked request: q=admin"; DELETE FROM sessions WHERE 1=1--`);
  assert.ok(hasSqli(double), '더블 쿼터 변형도 매칭 유지');
});

test('TG-SQLI-001 — UNION SELECT / OR 1=1 고전 패턴은 탐지 유지', () => {
  const union = runRules('GET /search?q=1 UNION SELECT username FROM users-- HTTP/1.1');
  assert.ok(hasSqli(union), 'UNION SELECT는 계속 매칭');

  const or11 = runRules('GET /product?id=4 OR 1=1-- HTTP/1.1');
  assert.ok(hasSqli(or11), 'OR 1=1은 계속 매칭');
});