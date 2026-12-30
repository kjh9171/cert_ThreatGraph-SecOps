/**
 * [F10] MITRE ATT&CK 공식 STIX 번들을 빌드 타임에 변환하는 동기화 스크립트.
 *
 * 실행: `npm run sync:attack`
 *   - 고정된 릴리스 태그 URL(버전 핀)에서 enterprise-attack STIX 번들을 내려받아
 *     전술(x-mitre-tactic)·기법(attack-pattern)만 추려 프로젝트 데이터로 변환한다.
 *   - 산출물:
 *       src/data/generated/attackCatalog.ts       (전술·기법 전체 — 검사 스크립트 전용)
 *       src/data/generated/attackCatalogMeta.ts   (버전 메타 — 화면 버전 표기에 사용)
 *       scripts/attack-source.lock.json           (원본 URL·SHA-256·버전 잠금)
 *
 * 버전 고정 원칙:
 *   - 기본 URL은 GitHub 릴리스 "태그"에 박혀 있으므로 코드에 버전을 하드코딩할 필요가 없다.
 *     (태그가 바뀌려면 이 상수와 lock 파일을 함께 갱신 — 의도적 버저닝)
 *   - 변환 시점의 원본 SHA-256을 lock 파일에 기록해 재현성을 검증한다.
 *
 * 오프라인 변환(네트워크 없이):
 *   `npx tsx scripts/sync-attack-catalog.ts --input <번들경로> --version <예:20.2>`
 *
 * 신규 의존성 없음(Node 26 내장 fetch/node:crypto만 사용).
 */
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** 프로젝트 루트 (scripts/ 의 부모) */
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/**
 * 버전 핀이 걸린 원본 URL — MITRE 공식(cti 저장소) 릴리스 자산.
 * 태그 부분('ATT%26CK-v20.2')이 곧 버전 고시이며, 버전은 이 URL에서 파생한다.
 */
const PINNED_SOURCE_URL =
  'https://github.com/mitre/cti/releases/download/ATT%26CK-v20.2/enterprise-attack.json';

/** 릴리스 태그에서ATT&CK 버전을 추출 (예: 'ATT&CK-v20.2' → '20.2') */
function extractVersionFromTag(url: string): string {
  const match = /ATT(?:%26|&|)CK-v(\d+(?:\.\d+)?)/.exec(url);
  if (!match) throw new Error(`URL에서 ATT&CK 버전을 추출할 수 없다: ${url}`);
  return match[1];
}

/** TS 문자열 리터럴로 안전하게 직렬화 (작은따옴표/역슬래시/개행 이스케이프) */
function ts(str: string): string {
  return JSON.stringify(str);
}

interface StixObject {
  type: string;
  id: string;
  name?: string;
  description?: string;
  revoked?: boolean | string;
  external_references?: Array<{ source_name?: string; external_id?: string }>;
  kill_chain_phases?: Array<{ kill_chain_name?: string; phase_name?: string }>;
  x_mitre_deprecated?: boolean;
  x_mitre_is_subtechnique?: boolean;
  x_mitre_platforms?: string[];
  x_mitre_shortname?: string;
  relationship_type?: string;
  source_ref?: string;
  target_ref?: string;
  [key: string]: unknown;
}

/** mitre-attack 외부참조에서 기법/전술 ID(T####/TA####) 추출 */
function officialId(obj: StixObject): string | null {
  for (const ref of obj.external_references ?? []) {
    if (ref.source_name === 'mitre-attack' && ref.external_id) return ref.external_id;
  }
  return null;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let url = PINNED_SOURCE_URL;
  let localInput: string | null = null;
  let forcedVersion: string | null = null;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--input') localInput = args[++i];
    else if (args[i] === '--version') forcedVersion = args[++i];
    else if (args[i] === '--url') url = args[++i];
  }

  // ── 1) 원본 번들 확보 (다운로드 또는 로컬 파일) ─────────────────────────
  let raw: string;
  if (localInput) {
    raw = readFileSync(localInput, 'utf8');
    forcedVersion = forcedVersion ?? extractVersionFromTag(url);
  } else {
    console.log(`[sync] STIX 번들 다운로드: ${url}`);
    const resp = await fetch(url);
    if (!resp.ok) throw new Error(`다운로드 실패 HTTP ${resp.status}`);
    raw = await resp.text();
  }
  const sha256 = createHash('sha256').update(raw).digest('hex');
  const version = forcedVersion ?? extractVersionFromTag(url);
  console.log(`[sync] 원본 SHA-256: ${sha256} (${(raw.length / 1024 / 1024).toFixed(1)}MB)`);

  // ── 2) STIX 파싱 ────────────────────────────────────────────────────────
  const bundle = JSON.parse(raw) as { spec_version?: string; objects?: StixObject[] };
  const objects = bundle.objects ?? [];
  const specVersion = bundle.spec_version ?? 'unknown';

  // 전술: shortname → TA ID 해석표 + 전술 목록
  const shortnameToTacticId = new Map<string, string>();
  const tactics: Array<{ id: string; shortName: string; name: string; deprecated: boolean }> = [];
  for (const obj of objects) {
    if (obj.type !== 'x-mitre-tactic') continue;
    const id = officialId(obj);
    if (!id) continue;
    const shortName = obj.x_mitre_shortname ?? '';
    shortnameToTacticId.set(shortName, id);
    tactics.push({ id, shortName, name: obj.name ?? '', deprecated: Boolean(obj.x_mitre_deprecated) });
  }
  tactics.sort((a, b) => a.id.localeCompare(b.id));

  // 기법 ID(STIX 내부 id → 외부 T ID) 맵: subtechnique-of/revoked-by 관계 해석용
  const internalIdToExternal = new Map<string, string>();
  for (const obj of objects) {
    if (obj.type !== 'attack-pattern') continue;
    const ext = officialId(obj);
    if (ext) internalIdToExternal.set(obj.id, ext);
  }

  // 관계 해석: subtechnique-of(하위→부모), revoked-by(취소→후속)
  const subOf = new Map<string, string>();
  const supersededBy = new Map<string, string>();
  for (const obj of objects) {
    if (obj.type !== 'relationship') continue;
    const srcExt = obj.source_ref ? internalIdToExternal.get(obj.source_ref) : undefined;
    const tgtExt = obj.target_ref ? internalIdToExternal.get(obj.target_ref) : undefined;
    if (!srcExt) continue;
    if (obj.relationship_type === 'subtechnique-of' && tgtExt) subOf.set(srcExt, tgtExt);
    if (obj.relationship_type === 'revoked-by' && tgtExt) supersededBy.set(srcExt, tgtExt);
  }

  // 기법 변환 (엔터프라이즈 도메인의 attack-pattern 전체, 하위 기법 포함)
  interface TechniqueRow {
    id: string;
    name: string;
    isSubtechnique: boolean;
    subtechniqueOf: string | null;
    deprecated: boolean;
    revoked: boolean;
    supersededBy: string | null;
    tacticIds: string[];
    platforms: string[];
  }
  const techniques: TechniqueRow[] = [];
  for (const obj of objects) {
    if (obj.type !== 'attack-pattern') continue;
    const id = officialId(obj);
    if (!id) continue;
    const tacticIds: string[] = [];
    for (const phase of obj.kill_chain_phases ?? []) {
      if (phase.kill_chain_name !== 'mitre-attack' || !phase.phase_name) continue;
      const tacId = shortnameToTacticId.get(phase.phase_name);
      if (tacId && !tacticIds.includes(tacId)) tacticIds.push(tacId);
    }
    techniques.push({
      id,
      name: obj.name ?? '',
      isSubtechnique: Boolean(obj.x_mitre_is_subtechnique),
      subtechniqueOf: subOf.get(id) ?? null,
      deprecated: Boolean(obj.x_mitre_deprecated),
      revoked: Boolean(obj.revoked),
      supersededBy: supersededBy.get(id) ?? null,
      tacticIds,
      platforms: obj.x_mitre_platforms ?? [],
    });
  }
  techniques.sort((a, b) => a.id.localeCompare(b.id));

  const deprecatedIds = techniques.filter((t) => t.deprecated).map((t) => t.id);
  const revokedIds = techniques.filter((t) => t.revoked).map((t) => t.id);
  const subtechniqueCount = techniques.filter((t) => t.isSubtechnique).length;
  const generatedAt = new Date().toISOString();

  // ── 3) 산출물 기록 ──────────────────────────────────────────────────────
  const generatedDir = path.join(ROOT, 'src/data/generated');
  mkdirSync(generatedDir, { recursive: true });

  // 3-1) 전체 카탈로그 (검사 스크립트 전용 — 프론트엔드 번들에 포함하지 않는다)
  const catalogLines = techniques.map(
    (t) =>
      `  { id: ${ts(t.id)}, name: ${ts(t.name)}, isSubtechnique: ${t.isSubtechnique}, subtechniqueOf: ${
        t.subtechniqueOf === null ? 'null' : ts(t.subtechniqueOf)
      }, deprecated: ${t.deprecated}, revoked: ${t.revoked}, supersededBy: ${
        t.supersededBy === null ? 'null' : ts(t.supersededBy)
      }, tacticIds: [${t.tacticIds.map(ts).join(', ')}], platforms: [${t.platforms.map(ts).join(', ')}] },`
  );
  const tacticLines = tactics.map(
    (t) =>
      `  { id: ${ts(t.id)}, shortName: ${ts(t.shortName)}, name: ${ts(t.name)}, deprecated: ${t.deprecated} },`
  );
  writeFileSync(
    path.join(generatedDir, 'attackCatalog.ts'),
    `/**
 * [자동 생성 파일 — 직접 수정 금지] MITRE ATT&CK Enterprise 공식 STIX 번들 변환 산출물.
 *
 * 생성 명령: \`npm run sync:attack\` (scripts/sync-attack-catalog.ts)
 * 원본: ${url}
 * 버전: ATT&CK v${version} · STIX ${specVersion} · SHA-256 ${sha256}
 * 생성 시각: ${generatedAt}
 *
 * 이 파일은 \`npm run check:attack\`(폐기·대체·전술 변경 ID 검사)이 읽는 전용 데이터다.
 * 프론트엔드 번들에 포함하지 않는다(메타데이터는 attackCatalogMeta.ts 사용).
 * 행 단위 설명은 위 생성 명령·스크립트 헤더 주석을 대신한다(데이터 파일 특성상 행 단위 주석 생략).
 */
import type { OfficialTechnique, OfficialTactic } from '../../types/attackCatalog.ts';

/** 공식 전술 목록 (x-mitre-tactic 변환) */
export const OFFICIAL_TACTICS: OfficialTactic[] = [
${tacticLines.join('\n')}
];

/** 공식 기법 목록 (attack-pattern 변환 — 하위 기법·취소·폐기 포함 전체) */
export const OFFICIAL_TECHNIQUES: OfficialTechnique[] = [
${catalogLines.join('\n')}
];
`,
    'utf8'
  );

  // 3-2) 메타데이터 (화면 버전 표기 — 데이터 버전과 일치해야 하는 단일 진실 공급원)
  writeFileSync(
    path.join(generatedDir, 'attackCatalogMeta.ts'),
    `/**
 * [자동 생성 파일 — 직접 수정 금지] ATT&CK 카탈로그 버전 메타데이터.
 *
 * 생성 명령: \`npm run sync:attack\`. 화면의 "버전 표기"는 이 파일의 값을 그대로
 * 사용하므로 화면 버전과 데이터 versions이 항상 일치한다(F10 완료 조건).
 * 행 단위 설명은 attackCatalog.ts 헤더와 동일하므로 생략한다(데이터 파일 특성상).
 */
import type { AttackCatalogMeta } from '../../types/attackCatalog.ts';

/** 버전 핀이 걸린 카탈로그 메타데이터 */
export const ATTACK_CATALOG_META: AttackCatalogMeta = {
  catalogVersion: ${ts(version)},
  specVersion: ${ts(specVersion)},
  domain: 'enterprise-attack',
  sourceUrl: ${ts(url)},
  sourceSha256: ${ts(sha256)},
  releaseTag: ${ts(`ATT&CK-v${version}`)},
  generatedAt: ${ts(generatedAt)},
  tacticCount: ${tactics.length},
  techniqueCount: ${techniques.length},
  subtechniqueCount: ${subtechniqueCount},
  deprecatedCount: ${deprecatedIds.length},
  revokedCount: ${revokedIds.length},
};

/** 폐기(deprecated)된 공식 기법 ID 목록 — 큐레이션 데이터가 참조하면 안 된다 */
export const DEPRECATED_TECHNIQUE_IDS: readonly string[] = [${deprecatedIds.map(ts).join(', ')}];

/** 취소(revoked, 대체됨)된 공식 기법 ID 목록 — 큐레이션 데이터가 참조하면 안 된다 */
export const REVOKED_TECHNIQUE_IDS: readonly string[] = [${revokedIds.map(ts).join(', ')}];
`,
    'utf8'
  );

  // 3-3) 원본 잠금 파일 (재현성 검증 — CI/감사용)
  writeFileSync(
    path.join(ROOT, 'scripts/attack-source.lock.json'),
    `${JSON.stringify(
      {
        releaseTag: `ATT&CK-v${version}`,
        url,
        specVersion,
        sha256,
        fetchedAt: generatedAt,
        objectCount: objects.length,
        tacticCount: tactics.length,
        techniqueCount: techniques.length,
        subtechniqueCount,
        deprecatedCount: deprecatedIds.length,
        revokedCount: revokedIds.length,
      },
      null,
      2
    )}\n`,
    'utf8'
  );

  console.log(`[sync] 완료: 전술 ${tactics.length} · 기법 ${techniques.length} (하위 ${subtechniqueCount})`);
  console.log(`[sync] 폐기 ${deprecatedIds.length} · 취소 ${revokedIds.length} — check:attack 이 참조 검증한다`);
}

main().catch((err) => {
  console.error('[sync] 실패:', err instanceof Error ? err.message : err);
  process.exit(1);
});
