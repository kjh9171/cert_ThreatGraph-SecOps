/**
 * [F10] 큐레이션 카탈로그 ↔ MITRE ATT&CK 공식 카탈로그 정합성 검사 스크립트.
 *
 * 실행: `npm run check:attack` (오프라인 — 네트워크 불필요, CI에서 실행)
 *
 * 검사 항목:
 *  1. 큐레이션 기법(ATTACK_TECHNIQUES) ID가 공식 카탈로그에 존재하는가
 *  2. 큐레이션이 폐기(deprecated)·취소(revoked) 기법을 참조하지 않는가
 *     — 취소 기법은 후속(supersededBy) ID를 함께 출력해 마이그레이션을 안내
 *  3. 큐레이션 tacticId가 공식 전술과 일치하는가 (전술 변경 검출)
 *  4. 큐레이션 전술(ATTACK_TACTICS) ID 존재/폐기 여부
 *  5. Sigma 규칙의 attackId 유효성(오류) · capecId 유효성(경고, CAPEC는 공식 미동기화)
 *  6. 커버리지 분자/분모 출력 (F10 요구: 분자와 분모 표시)
 *
 * 종료 코드: 오류 1건 이상 → 1 (CI 차단), 경고는 통과.
 */
import {
  ATTACK_TACTICS,
  ATTACK_TECHNIQUES,
  SIGMA_RULES,
  CAPEC_PATTERNS,
} from '../src/data/knowledgeBase.ts';
import { OFFICIAL_TACTICS, OFFICIAL_TECHNIQUES } from '../src/data/generated/attackCatalog.ts';
import { ATTACK_CATALOG_META } from '../src/data/generated/attackCatalogMeta.ts';

/** 오류(=CI 차단)와 경고(=통과)를 누적하는 결과 버퍼 */
const errors: string[] = [];
const warnings: string[] = [];

const officialTacticById = new Map(OFFICIAL_TACTICS.map((t) => [t.id, t]));
const officialTechniqueById = new Map(OFFICIAL_TECHNIQUES.map((t) => [t.id, t]));
const curatedCapecIds = new Set(CAPEC_PATTERNS.map((c) => c.id));

console.log('─'.repeat(72));
console.log(
  `ATT&CK 공식 카탈로그: v${ATTACK_CATALOG_META.catalogVersion} (${ATTACK_CATALOG_META.releaseTag}) · ` +
    `STIX ${ATTACK_CATALOG_META.specVersion} · 기법 ${ATTACK_CATALOG_META.techniqueCount} · 전술 ${ATTACK_CATALOG_META.tacticCount}`
);
console.log(`원본 SHA-256: ${ATTACK_CATALOG_META.sourceSha256.slice(0, 16)}… · 변환 시각: ${ATTACK_CATALOG_META.generatedAt}`);
console.log('─'.repeat(72));

// ── 1~3) 큐레이션 기법 검사 ────────────────────────────────────────────────
for (const tech of ATTACK_TECHNIQUES) {
  const official = officialTechniqueById.get(tech.id);
  if (!official) {
    errors.push(`기법 ${tech.id}(${tech.nameKo}): 공식 카탈로그에 없음 — ID 오류 또는 카탈로그 갱신 필요`);
    continue;
  }
  if (official.deprecated) {
    errors.push(`기법 ${tech.id}(${tech.nameKo}): 공식 폐기(deprecated)됨 — 큐레이션에서 제거/교체 필요`);
  }
  if (official.revoked) {
    const hint = official.supersededBy ? ` 후속: ${official.supersededBy}` : '';
    errors.push(`기법 ${tech.id}(${tech.nameKo}): 공식 취소(revoked, 대체됨)${hint} — 마이그레이션 필요`);
  }
  // 전술 변경 검출: 큐레이션 tacticId가 공식 전술 목록에 없으면 경고가 아닌 오류
  if (!official.tacticIds.includes(tech.tacticId)) {
    errors.push(
      `기법 ${tech.id}: 전술 변경 감지 — 큐레이션 ${tech.tacticId}, 공식 [${official.tacticIds.join(', ') || '없음'}]`
    );
  }
}

// ── 4) 큐레이션 전술 검사 ──────────────────────────────────────────────────
for (const tactic of ATTACK_TACTICS) {
  const official = officialTacticById.get(tactic.id);
  if (!official) {
    errors.push(`전술 ${tactic.id}(${tactic.nameKo}): 공식 카탈로그에 없음`);
    continue;
  }
  if (official.deprecated) {
    errors.push(`전술 ${tactic.id}(${tactic.nameKo}): 공식 폐기(deprecated)됨`);
  }
  // shortname 일치도 검증 (전술 슬러그 변경 검출)
  if (official.shortName !== tactic.shortName) {
    errors.push(`전술 ${tactic.id}: shortname 변경 감지 — 큐레이션 '${tactic.shortName}', 공식 '${official.shortName}'`);
  }
}

// ── 5) Sigma 규칙 참조 검사 ────────────────────────────────────────────────
for (const rule of SIGMA_RULES) {
  const attack = rule.attackId ? officialTechniqueById.get(rule.attackId) : undefined;
  if (rule.attackId && rule.attackId !== 'UNKNOWN') {
    if (!attack) {
      errors.push(`Sigma ${rule.id}: attackId ${rule.attackId}가 공식 카탈로그에 없음`);
    } else if (attack.deprecated || attack.revoked) {
      const hint = attack.supersededBy ? ` 후속: ${attack.supersededBy}` : '';
      errors.push(`Sigma ${rule.id}: attackId ${rule.attackId} 폐기/취소됨${hint} — 규칙 갱신 필요`);
    }
  }
  if (rule.capecId && !curatedCapecIds.has(rule.capecId)) {
    warnings.push(`Sigma ${rule.id}: capecId ${rule.capecId}가 로컬 CAPEC 카탈로그에 없음 (공식 CAPEC 미동기화 — 경고만)`);
  }
  // F10: Sigma 규칙 출처 메타데이터(author/license/source) 필수 검사
  if (!rule.author || !rule.license || !rule.source) {
    errors.push(`Sigma ${rule.id}: author/license/source 메타데이터 누락`);
  }
}

// ── 6) 커버리지 분자/분모 ──────────────────────────────────────────────────
const mapped = ATTACK_TECHNIQUES.filter((t) => t.capecIds.length > 0).length;
const total = ATTACK_TECHNIQUES.length;
const pct = total > 0 ? Math.round((mapped / total) * 100) : 0;

console.log(`\n[커버리지] 큐레이션 기법의 CAPEC 매핑: ${mapped}/${total} (${pct}%)`);
console.log(
  `[커버리지] 공식 카탈로그 규모: 기법 ${ATTACK_CATALOG_META.techniqueCount} ` +
    `(폐기 ${ATTACK_CATALOG_META.deprecatedCount} · 취소 ${ATTACK_CATALOG_META.revokedCount})`
);

// ── 결과 출력 ──────────────────────────────────────────────────────────────
if (warnings.length > 0) {
  console.log(`\n⚠ 경고 ${warnings.length}건:`);
  for (const w of warnings) console.log(`  - ${w}`);
}
if (errors.length > 0) {
  console.log(`\n✖ 오류 ${errors.length}건:`);
  for (const e of errors) console.log(`  - ${e}`);
  console.log('\ncheck:attack 실패 — 위 오류를 수정하고 `npm run sync:attack`로 카탈로그를 갱신하세요.');
  process.exit(1);
}
console.log('\n✓ check:attack 통과 — 큐레이션 카탈로그가 공식 ATT&CK와 정합합니다.');
