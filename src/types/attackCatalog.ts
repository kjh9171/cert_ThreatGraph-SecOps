/**
 * [F10] MITRE ATT&CK 공식 카탈로그(빌드 타임 변환 산출물)의 타입 계약.
 *
 * 이 파일은 손으로 유지하는 "안정 계약"이고,
 * `src/data/generated/attackCatalog.ts` · `attackCatalogMeta.ts`는
 * `npm run sync:attack`(scripts/sync-attack-catalog.ts)이 다시 생성한다.
 * 생성물을 직접 수정하지 말고 스크립트를 재실행한다.
 */

/** 공식 전술(TA0001 등) 1건 — x-mitre-tactic 객체에서 변환 */
export interface OfficialTactic {
  /** 전술 식별자 (예: 'TA0001') */
  id: string;
  /** 전술 슬러그 (예: 'initial-access') */
  shortName: string;
  /** 공식 영문 이름 */
  name: string;
  /** MITRE 공식 폐기 여부(x_mitre_deprecated) */
  deprecated: boolean;
}

/** 공식 기법(T1190 등) 1건 — attack-pattern 객체에서 변환 */
export interface OfficialTechnique {
  /** 기법 식별자 (예: 'T1190') */
  id: string;
  /** 공식 영문 이름 */
  name: string;
  /** 하위 기법(sub-technique, 예: T1190.001) 여부 */
  isSubtechnique: boolean;
  /** 하위 기법이면 부모 기법 ID, 아니면 null */
  subtechniqueOf: string | null;
  /** 공식 폐기(deprecated) 여부 — 매핑 금지 대상 */
  deprecated: boolean;
  /** 공식 취소(revoked, 대체됨) 여부 — 매핑 금지 대상 */
  revoked: boolean;
  /** 취소 기법의 후속(대체) 기법 ID — revoked-by 관계에서 추출, 없으면 null */
  supersededBy: string | null;
  /** 공식 전술 ID 목록 (kill_chain_phases → shortname → TA ID 해석 결과) */
  tacticIds: string[];
  /** 지원 플랫폼 목록 (x_mitre_platforms) */
  platforms: string[];
}

/** 카탈로그 메타데이터 — 버전 고정(버전 핀)의 단일 진실 공급원 */
export interface AttackCatalogMeta {
  /** ATT&CK 릴리스 버전 (예: '20.2') — 화면 버전 표기와 데이터 버전 일치에 사용 */
  catalogVersion: string;
  /** STIX 번들 spec_version (예: '2.0') */
  specVersion: string;
  /** 도메인 (엔터프라이즈) */
  domain: string;
  /** 고정 다운로드 URL (태그가 박힌 릴리스 자산) */
  sourceUrl: string;
  /** 다운로드한 원본 번들의 SHA-256 — 재현성 검증용 */
  sourceSha256: string;
  /** GitHub 릴리스 태그 (예: 'ATT&CK-v20.2') */
  releaseTag: string;
  /** 변환 실행 시각 (ISO-8601) */
  generatedAt: string;
  /** 변환된 전술 수 */
  tacticCount: number;
  /** 변환된 기법 수(하위 기법 포함) */
  techniqueCount: number;
  /** 그중 하위 기법 수 */
  subtechniqueCount: number;
  /** 폐기(deprecated) 기법 수 */
  deprecatedCount: number;
  /** 취소(revoked) 기법 수 */
  revokedCount: number;
}
