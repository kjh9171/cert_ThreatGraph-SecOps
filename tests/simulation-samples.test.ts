/**
 * [운영 시뮬레이션] 포맷별 샘플 로그 라이브러리 검증.
 *
 * 검증 항목:
 * 1. 라이브러리 무결성 — 9종 이상 포맷 세트, 세트당 3줄, 네트워크 패킷 라인 포함.
 * 2. 엔진 판정 대조 — 모든 라인이 선언한 기대 기법으로 분류된다
 *    (tests/ground-truth.test.ts와 동일한 결정론적 미러 판정).
 *    benign 기대 라인은 BENIGN_RESOLUTIONS로 분류되어야 한다.
 * 3. interleaveSampleEvents — 라운드로빈 순서 + 배치 요약 1회 첨부 규칙.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  SAMPLE_LOG_SETS,
  interleaveSampleEvents,
} from '../src/lib/sampleLogLibrary.ts';
import type { LogFormat } from '../src/types/security.ts';
import { SIGMA_RULES } from '../src/data/knowledgeBase.ts';
import { HEURISTIC_ATTACK_RULES } from '../server/app.ts';
import { maskPIIStrict } from '../server/utils/piiMasker.ts';

const VALID_FORMATS: ReadonlySet<string> = new Set([
  'auto',
  'syslog',
  'cef',
  'json',
  'csv',
  'leef',
  'clf',
  'welf',
  'gelf',
  'kv',
]);

const BENIGN_RESOLUTIONS = new Set<string>(['', 'BENIGN', 'UNKNOWN']);

/** 엔진과 동일한 결정론적 판정 (마스킹 → Sigma 순서 → 휴리스틱 순서). */
function predict(rawLog: string): string {
  const masked = maskPIIStrict(rawLog);
  for (const rule of SIGMA_RULES) {
    for (const pat of rule.patterns) {
      if (new RegExp(pat, 'i').test(masked)) return rule.attackId;
    }
  }
  for (const heuristic of HEURISTIC_ATTACK_RULES) {
    if (heuristic.pattern.test(masked)) return heuristic.attackId;
  }
  return 'UNKNOWN';
}

test('[simulation-samples] 라이브러리 무결성 — 전 포맷 커버', () => {
  assert.ok(SAMPLE_LOG_SETS.length >= 9, `포맷 세트 ${SAMPLE_LOG_SETS.length}종 — 9종 미만`);
  const ids = new Set<string>();
  for (const set of SAMPLE_LOG_SETS) {
    assert.ok(!ids.has(set.id), `중복 세트 id: ${set.id}`);
    ids.add(set.id);
    assert.ok(VALID_FORMATS.has(set.format), `${set.id} 알 수 없는 포맷: ${set.format as LogFormat}`);
    assert.ok(set.lines.length >= 3, `${set.id} 라인이 ${set.lines.length}개 — 공격/정상 혼합 최소 3줄 필요`);
    for (const line of set.lines) {
      assert.ok(line.text.trim().length > 0, `${set.id} 빈 라인`);
      assert.ok(line.text.length <= 500, `${set.id} 과대 라인(${line.text.length}자)`);
    }
  }
  const network = SAMPLE_LOG_SETS.find((set) => set.id === 'network-flow');
  assert.ok(network, 'network-flow 세트 없음');
  const packetLines = network.lines.filter((line) => line.text.includes('packets') && line.text.includes('bytes_out='));
  assert.ok(packetLines.length >= 2, '네트워크 패킷 라인(packets/bytes_out) 최소 2건 필요');
});

test('[simulation-samples] 전 라인이 선언한 기대 기법으로 엔진 판정된다', () => {
  const mismatches: string[] = [];
  for (const set of SAMPLE_LOG_SETS) {
    for (const line of set.lines) {
      const prediction = predict(line.text);
      if (line.expectedAttackId === null) {
        if (!BENIGN_RESOLUTIONS.has(prediction)) {
          mismatches.push(`${set.id}: 정상 기대인데 ${prediction}로 분류됨 :: ${line.text.slice(0, 60)}`);
        }
      } else if (prediction !== line.expectedAttackId) {
        mismatches.push(`${set.id}: 기대 ${line.expectedAttackId} ≠ 예측 ${prediction} :: ${line.text.slice(0, 60)}`);
      }
    }
  }
  assert.deepEqual(mismatches, [], `판정 불일치 ${mismatches.length}건`);
});

test('[simulation-samples] interleaveSampleEvents — 라운드로빈 + 배치 1회 첨부', () => {
  const queue = interleaveSampleEvents<string, string>(
    [['a1', 'a2'], ['b1'], [], ['c1', 'c2', 'c3']],
    ['batch-a', 'batch-b', null, 'batch-c']
  );
  assert.deepEqual(
    queue.map((item) => item.event),
    ['a1', 'b1', 'c1', 'a2', 'c2', 'c3']
  );
  const withBatch = queue.filter((item) => item.batchSummary !== null);
  assert.deepEqual(
    withBatch.map((item) => `${item.event}:${item.batchSummary}`),
    ['b1:batch-b', 'a2:batch-a', 'c3:batch-c'],
    '배치 요약은 세트 마지막 이벤트에만 첨부된다'
  );
  assert.deepEqual(interleaveSampleEvents([], []), []);
});
