import type { CustomKnowledgeRecord } from '../types/security.ts';

const JWT_PATTERN = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const RRN_PATTERN = /(?<!\d)\d{6}[- ]?[1-4]\d{6}(?!\d)/g;
const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_PATTERN = /(?<!\d)(?:\+?\d{1,3}[- ]?)?(?:01[016789]|0\d{1,2})[- ]?\d{3,4}[- ]?\d{4}(?!\d)/g;

/** 브라우저에서 표시·적재 전에 적용하는 PII 마스킹(서버 마스커와 동일한 토큰). */
export function maskSensitive(text: string): string {
  return text
    .replace(JWT_PATTERN, '[JWT_MASKED]')
    .replace(RRN_PATTERN, '[RRN_MASKED]')
    .replace(EMAIL_PATTERN, '[EMAIL_MASKED]')
    .replace(PHONE_PATTERN, '[PHONE_MASKED]');
}

export function detectSensitive(text: string): Record<string, number> {
  const counts: Record<string, number> = {};
  const patterns: Array<[string, RegExp]> = [
    ['jwt', JWT_PATTERN],
    ['rrn', RRN_PATTERN],
    ['email', EMAIL_PATTERN],
    ['phone', PHONE_PATTERN],
  ];
  for (const [kind, pattern] of patterns) {
    const matches = text.match(pattern);
    if (matches) counts[kind] = matches.length;
  }
  return counts;
}

/** SHA-256 (Web Crypto). HTTPS/localhost에서 사용 가능하다. */
export async function sha256Hex(text: string): Promise<string> {
  if (!globalThis.crypto?.subtle) {
    throw new Error('이 브라우저에서는 SHA-256(Web Crypto)을 사용할 수 없습니다.');
  }
  const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * 중복 판별용 정규화 키.
 * BOM 제거 → CRLF/CR을 LF로 통일 → 줄 단위 trim+공백 압축 → 빈 줄 제거 → 소문자화.
 * 원문 해시(payloadHash)와 달리, 포맷 차이만 있는 동일 페이로드를 중복으로 판별한다.
 */
export function normalizeForDedup(text: string): string {
  return text
    .replace(/^\uFEFF/, '')
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .map((line) => line.trim().replace(/\s+/g, ' '))
    .filter((line) => line.length > 0)
    .join('\n')
    .toLowerCase();
}

export interface GoldBatchCandidate {
  eventId: string;
  rawLog: string;
  attackId: string;
  capecId: string;
  cweId: string;
  confidence: number;
}

export interface GoldBatchPromotionPlan {
  /** 지식 DB에 새로 적재할 GOLD 레코드(적재 순서 유지) */
  records: CustomKnowledgeRecord[];
  /** 신규 적재 건수 */
  newCount: number;
  /** 기존 지식 DB 또는 배치 내 중복으로 제거된 건수 */
  duplicateCount: number;
}

/**
 * 검수 큐 이벤트들을 GOLD로 일괄 승격할 때의 적재 플랜을 계산한다(순수 함수, 부수 효과 없음).
 * - PII 마스킹(maskSensitive) 후 정규화 키로 중복을 판별한다.
 * - 기존 레코드와 배치 내 후보 간 중복을 모두 제거한다.
 * - tenant 스코프: 동일 테넌트의 기존 레코드만 중복 비교 대상에 포함한다(테넌트 격리).
 * - payloadHash는 기존 STIX indicator와 일관되게 sha256Hex(masked)를 유지한다.
 */
export async function planGoldBatchPromotion(
  existingRecords: CustomKnowledgeRecord[],
  candidates: GoldBatchCandidate[],
  tenantId = 'default'
): Promise<GoldBatchPromotionPlan> {
  const seen = new Set<string>();
  for (const record of existingRecords) {
    if (record.tenantId !== tenantId) continue;
    const key = normalizeForDedup(record.rawMasked);
    if (key) seen.add(key);
  }
  const records: CustomKnowledgeRecord[] = [];
  let newCount = 0;
  let duplicateCount = 0;
  for (const candidate of candidates) {
    const masked = maskSensitive(candidate.rawLog);
    const key = normalizeForDedup(masked);
    if (!key || seen.has(key)) {
      duplicateCount += 1;
      continue;
    }
    seen.add(key);
    const payloadHash = await sha256Hex(masked);
    records.push({
      recordId: candidate.eventId,
      tenantId,
      payloadHash,
      rawMasked: masked,
      labelStatus: 'GOLD',
      attackId: candidate.attackId,
      capecId: candidate.capecId,
      cweId: candidate.cweId,
      confidence: Math.max(candidate.confidence, 80),
      ingestedAt: new Date().toISOString(),
    });
    newCount += 1;
  }
  return { records, newCount, duplicateCount };
}

export function tokenize(text: string): string[] {
  return text.toLowerCase().match(/[a-zA-Z0-9_./:-]+/g) ?? [];
}

const STOPWORDS = new Set([
  'get', 'post', 'put', 'delete', 'head', 'options', 'http', 'https',
  'http/1.0', 'http/1.1', 'true', 'false', 'null', 'none', 'ok', 'id', 'the', 'and',
]);

export interface KnowledgeMatch {
  record: CustomKnowledgeRecord;
  score: number;
}

/** TF-IDF 코사인 유사도 기반 로컬 RAG. 외부 호출 없음. */
export function searchKnowledge(
  query: string,
  records: CustomKnowledgeRecord[],
  topK = 3
): KnowledgeMatch[] {
  if (!query.trim() || records.length === 0 || topK <= 0) return [];
  const docs = records.map((record) => {
    const counts = new Map<string, number>();
    for (const token of tokenize(record.rawMasked)) {
      counts.set(token, (counts.get(token) ?? 0) + 1);
    }
    return { record, counts };
  });
  const df = new Map<string, number>();
  for (const doc of docs) {
    for (const token of doc.counts.keys()) df.set(token, (df.get(token) ?? 0) + 1);
  }
  const idf = (token: string): number =>
    Math.log((1 + docs.length) / (1 + (df.get(token) ?? 0))) + 1;

  const queryCounts = new Map<string, number>();
  for (const token of tokenize(query)) {
    queryCounts.set(token, (queryCounts.get(token) ?? 0) + 1);
  }
  const queryWeights = new Map<string, number>();
  for (const [token, count] of queryCounts) queryWeights.set(token, count * idf(token));
  const queryNorm = Math.sqrt(
    Array.from(queryWeights.values()).reduce((sum, weight) => sum + weight * weight, 0)
  );
  if (queryNorm === 0) return [];

  const matches: KnowledgeMatch[] = [];
  for (const doc of docs) {
    let dot = 0;
    let docNormSq = 0;
    for (const [token, count] of doc.counts) {
      const weight = count * idf(token);
      docNormSq += weight * weight;
      const queryWeight = queryWeights.get(token);
      if (queryWeight) dot += weight * queryWeight;
    }
    const docNorm = Math.sqrt(docNormSq);
    if (dot <= 0 || docNorm === 0) continue;
    matches.push({ record: doc.record, score: Number((dot / (queryNorm * docNorm)).toFixed(4)) });
  }
  return matches.sort((a, b) => b.score - a.score || a.record.recordId.localeCompare(b.record.recordId)).slice(0, topK);
}

export interface SigmaDraft {
  ruleId: string;
  attackId: string;
  capecId: string;
  cweId: string;
  sampleCount: number;
  keywords: string[];
  yaml: string;
  filename: string;
}

export function generateSigmaDrafts(records: CustomKnowledgeRecord[], minSamples = 2): SigmaDraft[] {
  const groups = new Map<string, CustomKnowledgeRecord[]>();
  for (const record of records) {
    if (record.labelStatus === 'BENIGN' || !record.attackId || !record.capecId) continue;
    const key = `${record.tenantId}|${record.attackId}|${record.capecId}`;
    groups.set(key, [...(groups.get(key) ?? []), record]);
  }
  const drafts: SigmaDraft[] = [];
  for (const grouped of groups.values()) {
    if (grouped.length < minSamples) continue;
    const first = grouped[0];
    const docFrequency = new Map<string, number>();
    const totalFrequency = new Map<string, number>();
    for (const record of grouped) {
      const tokens = tokenize(record.rawMasked);
      const unique = new Set(tokens);
      for (const token of unique) docFrequency.set(token, (docFrequency.get(token) ?? 0) + 1);
      for (const token of tokens) totalFrequency.set(token, (totalFrequency.get(token) ?? 0) + 1);
    }
    const required = Math.max(2, Math.ceil(grouped.length * 0.6));
    const keywords = Array.from(docFrequency.entries())
      .filter(([token, count]) => count >= required && token.length > 2 && /[a-z]/.test(token) && !STOPWORDS.has(token))
      .sort((a, b) => b[1] - a[1] || (totalFrequency.get(b[0]) ?? 0) - (totalFrequency.get(a[0]) ?? 0) || a[0].localeCompare(b[0]))
      .slice(0, 8)
      .map(([token]) => token);
    if (keywords.length === 0) continue;
    const ruleId = deterministicUuid(`${first.tenantId}|${first.attackId}|${first.capecId}`);
    const cweId = grouped.find((record) => record.cweId)?.cweId ?? '';
    const yaml = [
      `title: 'ThreatGraph KB - ${first.attackId} / ${first.capecId} 공격 페이로드 패턴'`,
      `id: ${ruleId}`,
      'status: experimental',
      `description: 'ThreatGraph SecOps Gold 라벨 ${grouped.length}건에서 자동 합성된 Sigma 룰 초안입니다.'`,
      'references:',
      `  - 'https://attack.mitre.org/techniques/${first.attackId.replace('.', '/')}/'`,
      `  - 'https://capec.mitre.org/data/definitions/${first.capecId.replace('CAPEC-', '')}.html'`,
      'author: ThreatGraph SecOps Custom Security KB',
      `date: ${new Date().toISOString().slice(0, 10).replace(/-/g, '/')}`,
      'tags:',
      `  - 'attack.${first.attackId.toLowerCase()}'`,
      `  - 'capec.${first.capecId.replace('CAPEC-', '')}'`,
      ...(cweId ? [`  - 'cwe.${cweId.replace('CWE-', '')}'`] : []),
      'logsource:',
      '  category: webserver',
      '  product: threatgraph',
      'detection:',
      '  keywords:',
      ...keywords.map((keyword) => `    - '${keyword.replace(/'/g, "''")}'`),
      '  condition: keywords',
      'falsepositives:',
      "  - '정상 업무 애플리케이션 입력에 포함된 동일 키워드'",
      'level: high',
    ].join('\n');
    drafts.push({
      ruleId,
      attackId: first.attackId,
      capecId: first.capecId,
      cweId,
      sampleCount: grouped.length,
      keywords,
      yaml,
      filename: `sigma_${first.attackId.replace(/[^A-Za-z0-9]+/g, '-')}_${first.capecId}_${ruleId.slice(0, 8)}.yml`,
    });
  }
  return drafts.sort((a, b) => b.sampleCount - a.sampleCount || a.ruleId.localeCompare(b.ruleId));
}

export interface StixObject {
  type: string;
  spec_version?: string;
  id: string;
  [key: string]: unknown;
}

export interface StixBundle {
  type: 'bundle';
  id: string;
  objects: StixObject[];
}

export function buildStixBundle(records: CustomKnowledgeRecord[], tenantId: string): StixBundle {
  const objects = new Map<string, StixObject>();
  const attackNodes = new Map<string, string>();
  const capecNodes = new Map<string, string>();
  const cweNodes = new Map<string, string>();
  const now = new Date().toISOString();

  for (const record of records) {
    if (record.tenantId !== tenantId || record.labelStatus === 'BENIGN' || !record.attackId) continue;
    if (!attackNodes.has(record.attackId)) {
      const id = `attack-pattern--${deterministicUuid(`attack|${record.attackId}`)}`;
      attackNodes.set(record.attackId, id);
      objects.set(id, {
        type: 'attack-pattern',
        spec_version: '2.1',
        id,
        created: now,
        modified: now,
        name: `ATT&CK ${record.attackId}`,
        external_references: [
          { source_name: 'mitre-attack', external_id: record.attackId },
        ],
        x_threatgraph_layer: 'L2-proprietary',
      });
    }
    if (record.capecId && !capecNodes.has(record.capecId)) {
      const id = `attack-pattern--${deterministicUuid(`capec|${record.capecId}`)}`;
      capecNodes.set(record.capecId, id);
      objects.set(id, {
        type: 'attack-pattern',
        spec_version: '2.1',
        id,
        created: now,
        modified: now,
        name: record.capecId,
        external_references: [{ source_name: 'capec', external_id: record.capecId }],
        x_threatgraph_layer: 'L2-proprietary',
      });
    }
    if (record.cweId && !cweNodes.has(record.cweId)) {
      const id = `weakness--${deterministicUuid(`cwe|${record.cweId}`)}`;
      cweNodes.set(record.cweId, id);
      objects.set(id, {
        type: 'weakness',
        spec_version: '2.1',
        id,
        created: now,
        modified: now,
        name: record.cweId,
        external_references: [{ source_name: 'cwe', external_id: record.cweId }],
        x_threatgraph_layer: 'L2-proprietary',
      });
    }
    const indicatorId = `indicator--${deterministicUuid(`indicator|${record.tenantId}|${record.payloadHash}`)}`;
    objects.set(indicatorId, {
      type: 'indicator',
      spec_version: '2.1',
      id: indicatorId,
      created: now,
      modified: now,
      name: `${record.attackId} / ${record.capecId || 'UNMAPPED'} Gold payload ${record.recordId}`,
      indicator_types: ['malicious-activity'],
      pattern: `[artifact:hashes.'SHA-256' = '${record.payloadHash}']`,
      pattern_type: 'stix',
      pattern_version: '2.1',
      valid_from: now,
      external_references: [
        { source_name: 'mitre-attack', external_id: record.attackId },
        ...(record.capecId ? [{ source_name: 'capec', external_id: record.capecId }] : []),
        ...(record.cweId ? [{ source_name: 'cwe', external_id: record.cweId }] : []),
      ],
      x_threatgraph_payload_hash: record.payloadHash,
      x_threatgraph_tenant_id: record.tenantId,
    });

    const relationships: Array<[string, string, string]> = [];
    const attackId = attackNodes.get(record.attackId);
    const capecId = record.capecId ? capecNodes.get(record.capecId) : undefined;
    const cweId = record.cweId ? cweNodes.get(record.cweId) : undefined;
    if (attackId) relationships.push(['indicates', indicatorId, attackId]);
    if (capecId) relationships.push(['indicates', indicatorId, capecId]);
    if (attackId && capecId) relationships.push(['related-to', attackId, capecId]);
    if (capecId && cweId) relationships.push(['targets', capecId, cweId]);
    for (const [relationshipType, sourceRef, targetRef] of relationships) {
      const id = `relationship--${deterministicUuid(`${relationshipType}|${sourceRef}|${targetRef}`)}`;
      if (!objects.has(id)) {
        objects.set(id, {
          type: 'relationship',
          spec_version: '2.1',
          id,
          created: now,
          modified: now,
          relationship_type: relationshipType,
          source_ref: sourceRef,
          target_ref: targetRef,
        });
      }
    }
  }
  const ordered = Array.from(objects.values()).sort((a, b) => a.id.localeCompare(b.id));
  return {
    type: 'bundle',
    id: `bundle--${deterministicUuid(ordered.map((object) => object.id).join('|') || 'empty')}`,
    objects: ordered,
  };
}

export function toGoldJsonl(records: CustomKnowledgeRecord[]): string {
  return records
    .filter((record) => record.labelStatus === 'GOLD')
    .map((record) =>
      JSON.stringify({
        id: record.recordId,
        tenant_id: record.tenantId,
        status: 'GOLD',
        confidence: record.confidence,
        label: { attack: record.attackId, capec: record.capecId, cwe: record.cweId },
        text: record.rawMasked,
        source: 'threatgraph-data-labeling',
        labeled_at: record.ingestedAt,
      })
    )
    .join('\n');
}

function hash32(seed: string): number {
  let hash = 0x811c9dc5;
  for (let index = 0; index < seed.length; index += 1) {
    hash ^= seed.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

export function deterministicUuid(seed: string): string {
  const parts = [0, 1, 2, 3].map((index) => hash32(`${seed}#${index}`).toString(16).padStart(8, '0'));
  const hex = parts.join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}
