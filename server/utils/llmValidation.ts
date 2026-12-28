/**
 * [F09] LLM 응답 검증 및 프롬프트 주입 격리 헬퍼.
 *
 * 원칙:
 * 1. LLM 응답은 스키마(필드 타입·범위)와 허용 ID 목록(ATT&CK 전술/기법, CAPEC, CWE)으로
 *    검증한다. 허용되지 않는 ID·인덱스를 반환하면 해당 항목은 폐기되고 로컬 폴백이
 *    사용된다.
 * 2. 외부 로그/사용자 입력은 "지시문과 분리된 데이터"로 전달한다. 데이터 블록 안에
 *    지시문형 내용이 포함돼도 데이터로만 취급함을 프롬프트에 명시하고, 블록 종료
 *    태그 종료 문자열로 데이터가 지시문 영역으로 새어 나오는(escape) 것을 차단한다.
 * 3. 규칙(Sigma)이 탐지한 이벤트는 LLM이 억제(isBlockedOrSingleScan)하거나
 *    심각도를 낮출 수 없다 — app.ts의 클램프 로직이 이 원칙을 강제한다.
 */
import {
  ATTACK_TACTICS,
  ATTACK_TECHNIQUES,
  CAPEC_PATTERNS,
  CWE_WEAKNESSES,
} from '../../src/data/knowledgeBase.ts';

export interface LineClassificationResult {
  lineIndex: number;
  attackId: string;
  tacticId: string;
  capecId: string;
  cweId: string;
  confidence: number;
  baseSeverityScore: number;
  isBlockedOrSingleScan: boolean;
  reasoningKo: string;
}

export const KNOWN_TACTIC_IDS: ReadonlySet<string> = new Set(ATTACK_TACTICS.map((t) => t.id));
export const KNOWN_ATTACK_IDS: ReadonlySet<string> = new Set(ATTACK_TECHNIQUES.map((t) => t.id));
export const KNOWN_CAPEC_IDS: ReadonlySet<string> = new Set(CAPEC_PATTERNS.map((c) => c.id));
export const KNOWN_CWE_IDS: ReadonlySet<string> = new Set(CWE_WEAKNESSES.map((w) => w.id));

/** BENIGN/UNKNOWN은 카탈로그 외 예약 값이다. */
const RESERVED_IDS = new Set(['BENIGN', 'UNKNOWN']);

function isString(v: unknown): v is string {
  return typeof v === 'string';
}

function clampNumber(v: unknown, min: number, max: number, fallback: number): number {
  const n = typeof v === 'number' && Number.isFinite(v) ? v : Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

/**
 * LLM이 반환한 분류 1건을 검증한다.
 * - lineIndex가 허용 집합에 없으면 폐기(null).
 * - attackId/tacticId/capecId/cweId가 카탈로그(또는 예약 값)에 없으면 폐기(null).
 *   부분 오탐보다 전체 폐기 + 로컬 폴백이 안전하다.
 * - confidence(0~100), baseSeverityScore(0~10)는 범위를 클램프한다.
 */
export function validateLineClassification(
  raw: unknown,
  allowedLineIndexes: ReadonlySet<number>
): LineClassificationResult | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const r = raw as Record<string, unknown>;

  const lineIndex = typeof r.lineIndex === 'number' ? r.lineIndex : Number(r.lineIndex);
  if (!Number.isInteger(lineIndex) || !allowedLineIndexes.has(lineIndex)) return null;

  const attackId = isString(r.attackId) ? r.attackId.trim() : '';
  const tacticId = isString(r.tacticId) ? r.tacticId.trim() : '';
  const capecId = isString(r.capecId) ? r.capecId.trim() : '';
  const cweId = isString(r.cweId) ? r.cweId.trim() : '';

  const known = (id: string, catalog: ReadonlySet<string>): boolean =>
    id.length === 0 || RESERVED_IDS.has(id) || catalog.has(id);

  if (!known(attackId, KNOWN_ATTACK_IDS)) return null;
  if (!known(tacticId, KNOWN_TACTIC_IDS)) return null;
  if (!known(capecId, KNOWN_CAPEC_IDS)) return null;
  if (!known(cweId, KNOWN_CWE_IDS)) return null;

  return {
    lineIndex,
    attackId,
    tacticId,
    capecId,
    cweId,
    confidence: clampNumber(r.confidence, 0, 100, 0),
    baseSeverityScore: clampNumber(r.baseSeverityScore, 0, 10, 0),
    isBlockedOrSingleScan: r.isBlockedOrSingleScan === true,
    reasoningKo: isString(r.reasoningKo) ? r.reasoningKo.slice(0, 2000) : '',
  };
}

/**
 * 프롬프트 주입 격리 — 외부에서 온 데이터를 지시문과 분리된 데이터 블록으로 감싼다.
 * 데이터 블록 내부에 종료 태그 형태 문자열이 있으면 태그가 깨지지 않도록 escape한다.
 */
export function wrapUntrustedData(label: string, content: string): string {
  // 데이터가 블록을 탈출해 지시문으로 가장하는 기법을 차단: 종료 태그 부분 문자열을 무력화.
  const safe = content.replaceAll('</', '<\\/');
  return `<UNTRUSTED_DATA label="${label}">\n${safe}\n</UNTRUSTED_DATA>`;
}

/**
 * 미검증 LLM 응답(threat-model 등 배열 항목)의 ID 필드를 카탈로그로 검증한다.
 * 허용 목록에 없는 ID는 빈 문자열로 강등하며, 호출측은 이를 근거로 폴백을 판단한다.
 */
export function sanitizeCatalogIds(value: unknown, catalog: ReadonlySet<string>): string {
  if (!isString(value)) return '';
  const id = value.trim();
  return catalog.has(id) ? id : '';
}
