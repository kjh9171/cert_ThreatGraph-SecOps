/**
 * 정답셋(ground truth) 무결성 테스트 — scripts/generate_ground_truth.ts가
 * 생성한 eval/ground-truth.jsonl의 스키마·판정 일관성을 검증한다.
 *
 * 검증 항목:
 * 1. 스키마 — 모든 줄이 JSON 객체이고 필수 필드(id/format/rawLog/label/
 *    expectedAttackId/acceptableAttackIds) 타입이 맞다.
 * 2. 건수 — 공격 200건 이상, 정상 200건 이상(백로그 #2 목표).
 * 3. id/rawLog 전역 중복 없음.
 * 4. maskPIIStrict 통과 — 모든 원문이 PII/시크릿 마스킹을 통과한다(원문 그대로 전송 보장).
 * 5. 엔진 자기일관성 — 생성기 미러와 동일하게_sigmaRules+heuristics로 판정했을 때
 *    attack은 기대 기법으로, benign은 TN('', 'BENIGN', 'UNKNOWN')으로 분류된다.
 *    (eval 하네스와 동일 기준 — LLM 없이 결정론적으로 검증한다.)
 *
 * 이 테스트는 서버를 띄우지 않는다 — 정답셋 파일과 패턴 테이블만 사용한다.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { SIGMA_RULES } from '../src/data/knowledgeBase.ts';
import { HEURISTIC_ATTACK_RULES } from '../server/app.ts';
import { maskPIIStrict, PIIMaskingError } from '../server/utils/piiMasker.ts';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const GT_PATH = join(REPO_ROOT, 'eval', 'ground-truth.jsonl');
const BENIGN_RESOLUTIONS = new Set<string>(['', 'BENIGN', 'UNKNOWN']);

interface GroundTruthEntry {
  id: string;
  format: string;
  rawLog: string;
  label: 'attack' | 'benign';
  expectedAttackId: string;
  acceptableAttackIds: string[];
  sigmaRuleId?: string;
  note?: string;
}

function loadEntries(): GroundTruthEntry[] {
  const content = readFileSync(GT_PATH, 'utf8');
  const entries: GroundTruthEntry[] = [];
  content
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .forEach((line, index) => {
      const value = JSON.parse(line) as Record<string, unknown>;
      if (typeof value.id !== 'string' || value.id.length === 0) {
        throw new Error(`${index + 1}번째 줄: id가 올바르지 않습니다`);
      }
      if (typeof value.format !== 'string' || value.format.length === 0) {
        throw new Error(`${value.id}: format이 올바르지 않습니다`);
      }
      if (typeof value.rawLog !== 'string' || value.rawLog.trim().length === 0) {
        throw new Error(`${value.id}: rawLog가 비어 있습니다`);
      }
      if (value.label !== 'attack' && value.label !== 'benign') {
        throw new Error(`${value.id}: label이 attack|benign이 아닙니다`);
      }
      if (typeof value.expectedAttackId !== 'string') {
        throw new Error(`${value.id}: expectedAttackId가 문자열이 아닙니다`);
      }
      if (!Array.isArray(value.acceptableAttackIds) || !value.acceptableAttackIds.every((x) => typeof x === 'string')) {
        throw new Error(`${value.id}: acceptableAttackIds가 문자열 배열이 아닙니다`);
      }
      entries.push(value as unknown as GroundTruthEntry);
    });
  return entries;
}

/** 엔진과 동일한 결정론적 판정(마스킹 → sigma 순서 → 휴리스틱 순서 → BENIGN/UNKNOWN). */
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
  if (!masked.includes('?') && /GET\s+\/(healthz|health|readyz|livez|metrics|static\/|favicon\.ico|robots\.txt)\b/i.test(masked)) {
    return 'BENIGN';
  }
  return 'UNKNOWN';
}

test('정답셋: 스키마 + 건수(공격·정상 각 200 이상)', () => {
  const entries = loadEntries();
  assert.ok(entries.length >= 400, `총 엔트리 ${entries.length}건 — 400건 미만`);
  const attacks = entries.filter((e) => e.label === 'attack');
  const benigns = entries.filter((e) => e.label === 'benign');
  assert.ok(attacks.length >= 200, `공격 엔트리 ${attacks.length}건 — 200건 미만`);
  assert.ok(benigns.length >= 200, `정상 엔트리 ${benigns.length}건 — 200건 미만`);
});

test('정답셋: id·rawLog 전역 중복 없음', () => {
  const entries = loadEntries();
  const ids = new Set<string>();
  const rawLogs = new Set<string>();
  for (const entry of entries) {
    assert.ok(!ids.has(entry.id), `중복 id: ${entry.id}`);
    ids.add(entry.id);
    const key = `${entry.format}|${entry.rawLog}`;
    assert.ok(!rawLogs.has(key), `중복 format+rawLog: ${entry.id}`);
    rawLogs.add(key);
  }
});

test('정답셋: 모든 원문이 maskPIIStrict를 통과한다(원문 그대로 전송 보장)', () => {
  const entries = loadEntries();
  const failures: string[] = [];
  for (const entry of entries) {
    try {
      maskPIIStrict(entry.rawLog);
    } catch (err) {
      if (err instanceof PIIMaskingError) {
        failures.push(`${entry.id}: ${err.message.slice(0, 80)}`);
      } else {
        throw err;
      }
    }
  }
  assert.deepEqual(failures, [], `maskPIIStrict 실패 엔트리 ${failures.length}건`);
});

test('정답셋: attack은 기대 기법으로, benign은 TN으로 결정론적으로 분류된다', () => {
  const entries = loadEntries();
  const wrong: string[] = [];
  for (const entry of entries) {
    const prediction = predict(entry.rawLog);
    if (entry.label === 'attack') {
      if (!entry.acceptableAttackIds.includes(prediction)) {
        wrong.push(`${entry.id}: 기대 ${entry.expectedAttackId}(${entry.acceptableAttackIds.join('/')}) ≠ 예측 ${prediction}`);
      }
    } else if (!BENIGN_RESOLUTIONS.has(prediction)) {
      wrong.push(`${entry.id}: benign인데 ${prediction}로 분류됨`);
    }
  }
  assert.deepEqual(wrong, [], `판정 불일치 ${wrong.length}건`);
});

test('정답셋: sigmaRuleId 메타데이터가 실제 매칭 룰과 일치한다', () => {
  const entries = loadEntries();
  const wrong: string[] = [];
  for (const entry of entries) {
    if (entry.sigmaRuleId === undefined) continue;
    const masked = maskPIIStrict(entry.rawLog);
    let matchedSigma: string | null = null;
    outer: for (const rule of SIGMA_RULES) {
      for (const pat of rule.patterns) {
        if (new RegExp(pat, 'i').test(masked)) {
          matchedSigma = rule.id;
          break outer;
        }
      }
    }
    if (matchedSigma !== entry.sigmaRuleId) {
      wrong.push(`${entry.id}: 선언 ${entry.sigmaRuleId} ≠ 실제 ${matchedSigma ?? 'none'}`);
    }
  }
  assert.deepEqual(wrong, [], `sigma 메타데이터 불일치 ${wrong.length}건`);
});
