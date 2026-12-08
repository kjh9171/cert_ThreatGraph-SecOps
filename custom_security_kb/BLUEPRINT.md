# Custom Security KB 구축 블루프린트

> ThreatGraph SecOps의 Gold/Benign 라벨을 **복리로 성장하는 독점 보안 지식**으로 전환하는 설계서

| 항목 | 내용 |
| --- | --- |
| 문서 버전 | 3.0 |
| 대상 시스템 | ThreatGraph SecOps (로그 수집 → 라벨링 → 분석 → 온톨로지 & STIX) |
| 참조 구현 | `custom_security_kb/` (Python 3.10+, 표준 라이브러리만 사용) |
| 적용 범위 | 로그 수집/자산 설정, 이벤트 라벨링, 시계열·공격 흐름·킬체인 분석, L2 독점 지식 DB, 로컬 RAG, Sigma 합성, STIX 2.1 내보내기, 품질/보안 게이트 |
| 상태 | 로컬 엔진 + 분석 파이프라인 구현 완료(48 테스트) · 운영(pgvector/Neo4j) 전환 설계 포함 |

---

## 0. 요약 (Executive Summary)

### 문제

데이터 라벨링 워크벤치에서 확정된 Gold/Benign 라벨이 **일회성 학습 데이터**로 소모된다.
같은 공격 패턴이 다시 들어와도 과거 판단을 재사용하지 못하고, 분석가가 매번 LLM과 수작업에 의존한다.

### 해결: Knowledge Flywheel

```
        ┌──────────────────────────────┐
        │  Gold / Benign 라벨 확정      │
        └──────────────┬───────────────┘
                       ▼
        ┌──────────────────────────────┐
        │  L2 독점 지식 DB 적재         │
        │  (마스킹 · 중복제거 · 품질게이트)│
        └──────────────┬───────────────┘
                       ▼
        ┌──────────────────────────────┐
        │  로컬 RAG 유사도 매칭         │
        │  + Sigma 룰 합성 / STIX 내보내기│
        └──────────────┬───────────────┘
                       ▼
        ┌──────────────────────────────┐
        │  탐지 정확도 향상 · 분석 시간 ↓ │
        │  → 라벨링 처리량 ↑            │
        └──────────────┬───────────────┘
                       └──────────────► 다시 Gold 라벨
```

### 핵심 설계 수치

| 항목 | 기본값 | 근거 |
| --- | --- | --- |
| RAG 검색 | Top-3, TF-IDF 코사인 | 외부 LLM 비용 0, 재현 가능 |
| Sigma 합성 임계치 | 동일 `(tenant, ATT&CK, CAPEC)` 5건 | 우연 일치와 실제 패턴 분리 |
| 스냅샷 | 주 1회 `vYYYY.MM.DD` | 잘못된 라벨의 오탐 전파 차단 |
| PII 검증 | 이메일·전화번호·주민번호·JWT | 개인정보보호법 최소 수집 원칙 |
| 신뢰도 하한 | 70 | 저신뢰 라벨의 지식 오염 방지 |

---

## 1. 목표와 비목표

### 목표

1. Gold/Benign 라벨을 **tenant 단위로 격리**해 축적하고 멱등하게 재사용한다.
2. 신규 이벤트를 **외부 LLM 없이** 과거 사례 Top-K로 자동 태깅한다.
3. 누적 패턴에서 **Sigma 룰 초안**을 결정적으로 합성한다.
4. 완성된 패턴을 **STIX 2.1 번들**로 ThreatGraph SecOps에 즉시 임포트한다.
5. 오염(Poisoning), PII 유출, 버전 회귀를 **게이트와 스냅샷**으로 통제한다.

### 비목표

- L1 공개 온톨로지(ATT&CK/CAPEC/CWE/CVE) 자체의 편집·배포
- 실시간 스트림 수집 커넥터(Kafka 등) 구현
- LLM 파인튜닝 또는 모델 학습
- 인시던트 대응(SOAR) 자동화

---

## 2. 지식 DB 3계층 구조

### 2.1 계층 정의

| 계층 | 저장소 / 포맷 | 데이터 내용 | 갱신 주기 | 접근 권한 | 보존 |
| --- | --- | --- | --- | --- | --- |
| **L1. 공개 표준 온톨로지** | Neo4j / `src/data/knowledgeBase.ts` | MITRE ATT&CK v16, CAPEC v3.9, CWE, CVE, STIX 2.1 | 주 1회 동기화 | 전체 읽기 | 표준 버전별 영구 |
| **L2. 독점 공격 패턴 KB** | pgvector/Qdrant + JSONL (로컬: JSONL + 메모리 인덱스) | Gold 마스킹 페이로드 벡터, ATT&CK·CAPEC·CWE 매핑, BENIGN 오탐 예외 | 라벨 확정 시 실시간 | 테넌트 격리 + RBAC | Gold 원본 24개월, 벡터 12개월 |
| **L3. 파생 탐지 룰셋** | Sigma YAML / STIX 2.1 Custom Bundle | 누적 Gold 패턴에서 추출한 Sigma 룰, OntologyExplorer 임포트용 STIX | 일 1회 / 임계치(5건) 도달 시 | 보안 분석가·KB 관리자 | 룰 생명주기 동안 |

### 2.2 계층 간 관계

- L1은 **공개 사실**만 담는다. 수정 불가, 버전 고정.
- L2는 L1 식별자(`T1190`, `CAPEC-66`, `CWE-89`)를 **외래 키**로 참조한다.
- L3는 L2의 Gold 표본에서 파생되며, Sigma ID·STIX ID는 **결정적 UUIDv5**로 L2 그룹에 고정된다.
- BENIGN 예외는 L2에만 남고 L3(STIX 온톨로지)로 내보내지 않는다.

### 2.3 실행 모드

| 모드 | 구성 | 용도 |
| --- | --- | --- |
| 로컬 레퍼런스 | `kb_engine.py` + JSONL + 메모리 TF-IDF | 개발·검증·단일 분석가·에어갭 환경 |
| 운영 스케일아웃 | pgvector(또는 Qdrant) + BGE-M3 + Neo4j + Sigma 저장소 | 다중 테넌트 SOC SaaS |

두 모드는 동일한 **데이터 계약**(§3)과 **게이트**(§8)를 공유한다. 로컬에서 검증된 JSONL을 그대로 pgvector 적재 배치로 승격할 수 있다.

---

## 3. 데이터 계약

### 3.1 입력: DataLabelingView 내보내기 JSONL

`threatgraph_gold_labels.jsonl`은 한 줄에 JSON 객체 1건이다. 엔진은 아래 별칭을 허용한다.

| 필드 | 타입 | 필수 | 별칭 | 설명 |
| --- | --- | --- | --- | --- |
| `id` | string | ⬜ | `record_id`, `label_id` | 라벨 레코드 ID. 없으면 `KB-<hash12>` |
| `text` | string | ✅ | `payload`, `raw_log`, `raw`, `message` | 마스킹된 이벤트 페이로드 |
| `label` | string \| object | ✅ | - | `"BENIGN"` 또는 `{attack, capec, cwe}` |
| `status` | string | ⬜ | `label_status` | `GOLD`/`CONFIRMED`/`VERIFIED`만 허용 |
| `confidence` | number | ⬜ | `score`, `trust` | 0~100. 미지정 시 100(레거시) |
| `labelers` | array \| string | ⬜ | `labeled_by`, `reviewers` | 다중 라벨러 정책 입력 |
| `tenant_id` | string | ⬜ | `tenantId` | 멀티테넌시 격리 키 (기본 `default`) |
| `labeled_at` | string | ⬜ | `ingested_at` | ISO-8601 확정 시각 |

`label` 객체의 별칭:

| 의미 | 허용 키 |
| --- | --- |
| ATT&CK | `attack`, `attack_id`, `attackId`, `technique`, `technique_id` |
| CAPEC | `capec`, `capec_id`, `capecId`, `pattern`, `pattern_id` |
| CWE | `cwe`, `cwe_id`, `cweId`, `weakness`, `weakness_id` |

### 3.2 식별자 정규화

| 유형 | 입력 예 | 정규화 결과 | 규칙 |
| --- | --- | --- | --- |
| ATT&CK | `1190`, `t1190`, `T1190 - Exploit...` | `T1190` | `T\d{4}(\.\d{3})?` 추출 |
| CAPEC | `66`, `CAPEC-66 SQLi` | `CAPEC-66` | 숫자 추출 후 `CAPEC-` prefix |
| CWE | `89`, `cwe-89` | `CWE-89` | 숫자 추출 후 `CWE-` prefix |

형식이 맞지 않으면 **조용히 버리지 않고 거부**한다(`invalid_attack_id` 등). 잘못된 매핑이 지식 DB에 섞이는 것보다 누락이 안전하다.

### 3.3 L2 저장 레코드

| 필드 | 설명 |
| --- | --- |
| `record_id` | 라벨 레코드 ID (tenant 내 유일) |
| `payload_hash` | 정규화·마스킹된 텍스트의 SHA-256 |
| `raw_masked` | 마스킹된 페이로드 원문 |
| `is_benign` | BENIGN 예외 여부 |
| `attack_id` / `capec_id` / `cwe_id` | L1 온톨로지 참조 키 |
| `confidence` | 라벨 신뢰도 0~100 |
| `status` | `GOLD` 등 확정 상태 |
| `tenant_id` | 테넌트 격리 키 |
| `source` | 유입 경로 (기본 `threatgraph-datalabeling`) |
| `ingested_at` | 적재 시각 |

**멱등 키**: `(tenant_id, payload_hash)`. 같은 페이로드가 다른 `id`로 다시 들어와도 1건만 유지한다.

---

## 4. Knowledge Flywheel 파이프라인

### 4.1 단계별 계약

| 단계 | 입력 | 처리 | 출력 | SLA | 실패 처리 |
| --- | --- | --- | --- | --- | --- |
| **S0 수집·비식별화** | 워크벤치 Gold/Benign | PII 마스킹 확인, payload_hash 중복 제거 | 정규화 JSONL | 실시간 | PII 잔존 시 격리 큐 |
| **S1 품질 게이트** | JSONL | status/confidence/labeler/매핑 검증 | 적재 가능 레코드 + 거부 리포트 | < 1s/건 | 거부 사유 기록, 원문 미보관 |
| **S2 임베딩·인덱싱** | Gold 레코드 | 토큰화 → TF-IDF(로컬) 또는 BGE-M3(운영) | L2 벡터 인덱스 | < 5분 | 재시도, 인덱스 버전 유지 |
| **S3 RAG 유사도 매칭** | 신규 이벤트 | Top-K 조회, 판정 임계치 적용 | 자동 태그 + 근거 Top-3 | p95 < 50ms(로컬) | NOVEL로 폴백 |
| **S4 Sigma 합성** | 동일 그룹 Gold ≥ 5 | 공통 토큰 추출, YAML 생성 | Sigma 초안 | 일 1회 | 초안만 생성, 배포 보류 |
| **S5 STIX 내보내기** | L2 Gold + L3 초안 | 객체·관계 생성, UUIDv5 | STIX 2.1 Bundle | 일 1회/수동 | 번들 검증 실패 시 미배포 |
| **S6 피드백** | 탐지 결과·오탐 | 룰 성능 → 라벨 우선순위 | 다음 라벨링 큐 | 주 1회 | 지표만 기록 |

### 4.2 파이프라인 다이어그램

```mermaid
flowchart LR
  A["DataLabelingView<br/>Gold / Benign"] --> B["S0 수집·비식별화"]
  B --> C["S1 품질 게이트"]
  C -->|통과| D["S2 임베딩·인덱싱<br/>L2 Knowledge DB"]
  C -->|거부| X["격리 큐 + 거부 리포트"]
  E["신규 보안 이벤트"] --> F["S3 RAG 유사도 매칭"]
  D --> F
  F --> G["자동 태그 / Top-3 근거"]
  D --> H["S4 Sigma 합성"]
  H --> I["S5 STIX 2.1 내보내기"]
  I --> J["ThreatGraph SecOps<br/>온톨로지 & STIX 탭"]
  G --> K["S6 피드백"]
  J --> K
  K --> A
```

### 4.3 복리 효과가 발생하는 지점

1. Gold 1건이 늘면 **검색 후보**와 **Sigma 그룹 표본**이 동시에 늘어난다.
2. Sigma 룰이 늘면 분석가의 1차 분류 시간이 줄고, 같은 인력으로 **더 많은 라벨**을 확정할 수 있다.
3. BENIGN 예외가 늘면 오탐이 줄어 **경보 피로**가 감소하고, 라벨 품질이 다시 올라간다.

---

## 5. 로컬 유사도 RAG 설계

### 5.1 왜 외부 LLM을 먼저 호출하지 않는가

| 관점 | 로컬 유사도 RAG | 외부 LLM 호출 |
| --- | --- | --- |
| 비용 | 0 (CPU) | 토큰당 과금 |
| 지연 | p95 수십 ms | 수백 ms~수 초 |
| 재현성 | 동일 입력 → 동일 점수 | 모델·프롬프트에 따라 변동 |
| 데이터 반출 | 없음 | 마스킹돼도 외부 전송 |
| 프롬프트 인젝션 | 표면 없음 | 로그 원문이 프롬프트에 포함될 수 있음 |
| 역할 | 1차 자동 태깅·후보 축소 | 저신뢰·NOVEL 건의 2차 정밀 분석 |

**원칙**: 외부 LLM은 "마지막 10%"에만 사용한다. L2 지식 DB가 먼저 답할 수 있는 질문은 LLM에 보내지 않는다.

### 5.2 로컬 기준 구현

- 토큰화: `[a-zA-Z0-9_./:-]+` (URI 경로·SQL 연산자·파일 경로 보존)
- 가중치: TF-IDF
  - `idf(t) = ln((1 + N) / (1 + df(t))) + 1`
  - `w(t,d) = tf(t,d) × idf(t)`
- 유사도: 코사인 `cos(q,d) = Σ w(q,t)·w(d,t) / (‖q‖·‖d‖)`
- 후보 필터: `tenant_id` 일치 → BENIGN 포함/제외 → 점수 > 0
- 정렬: 점수 내림차순, 동점 시 `record_id` 오름차순(재현성)

### 5.3 자동 태깅 판정 정책

| 조건 | 판정(verdict) | 제안 라벨 |
| --- | --- | --- |
| Top-1이 BENIGN이고 score ≥ 0.55 | `LIKELY_BENIGN` | `BENIGN` |
| Top-1이 공격 Gold이고 score ≥ 0.30 | `KNOWN_ATTACK` | Top-1의 ATT&CK/CAPEC/CWE |
| 그 외(매칭 없음 포함) | `NOVEL` | 없음 → LLM/분석가 검토 |

임계치는 오탐/미탐 비용에 따라 조정한다. BENIGN 임계치를 낮추면 오탐 억제가 강해지지만 미탐 위험이 커진다.

### 5.4 운영 확장 경로

| 단계 | 구성 | 전환 조건 |
| --- | --- | --- |
| 1 | 로컬 TF-IDF (현재) | < 10만 레코드 |
| 2 | BGE-M3 임베딩 + pgvector HNSW | > 10만 레코드, 다국어/의미 유사도 필요 |
| 3 | Hybrid: BM25 + 벡터 + RRF | 키워드 정확도와 의미 유사도 동시 필요 |
| 4 | Cross-encoder Rerank | Top-3 정밀도 < 85% |

권장 pgvector 파라미터: `vector(1024)`, HNSW `m=16`, `ef_construction=64`, 쿼리 시 `ef_search=64` 이상.
ANN 검색 전에 반드시 `WHERE tenant_id = $1`로 테넌트를 먼저 제한한다(후처리 필터 금지).

### 5.5 가드레일

- 임베딩 대상은 **마스킹된 텍스트만**. 원문 PII는 임베딩·로그·캐시에 남기지 않는다.
- 쿼리 최대 길이(예: 8KB)와 최대 Top-K(예: 50) 제한.
- 점수 분포를 주간 모니터링해 임계치 드리프트를 감지한다.
- BENIGN 예외는 공격 Gold와 별도 라벨로 유지해 판정 근거를 설명할 수 있게 한다.

---

## 6. Sigma 룰 자동 합성

### 6.1 그룹핑

- 그룹 키: `(tenant_id, attack_id, capec_id)`
- CWE: 그룹 내 최빈값(없으면 생략)
- BENIGN 레코드는 그룹에서 제외
- 기본 임계치: **5건** (데모/테스트는 2건)

### 6.2 키워드 추출

1. 각 레코드의 토큰 집합을 구한다.
2. 문서 빈도(document frequency) `df`를 계산한다.
3. 후보 조건: `df ≥ max(2, ceil(min_samples × 0.6))`, 길이 > 2, 문자 포함, 정지어 제외.
4. 정렬: `df` 내림차순 → 총 빈도 내림차순 → 토큰 사전순.
5. 최대 8개 키워드.

### 6.3 룰 템플릿

```yaml
title: 'ThreatGraph KB - T1190 / CAPEC-66 공격 페이로드 패턴'
id: e7302b56-2cfd-5982-94e4-daafaa74210f   # uuid5(tenant|attack|capec)
status: experimental
description: 'ThreatGraph SecOps Gold 라벨 2건에서 자동 합성된 Sigma 룰 초안입니다...'
references:
  - 'https://attack.mitre.org/techniques/T1190/'
  - 'https://capec.mitre.org/data/definitions/66.html'
author: ThreatGraph SecOps Custom Security KB
date: 2026/12/08
tags:
  - 'attack.t1190'
  - 'capec.66'
  - 'cwe.89'
logsource:
  category: webserver
  product: threatgraph
detection:
  keywords:
    - 'from'
    - 'select'
    - 'union'
  condition: keywords
falsepositives:
  - '정상 업무 애플리케이션 입력에 포함된 동일 키워드'
level: high
```

### 6.4 룰 생명주기

| 상태 | 의미 | 승격 조건 | 소유자 |
| --- | --- | --- | --- |
| `experimental` | 자동 합성 초안 | - | KB 엔진 |
| `test` | 분석가 검토 완료 | 오탐 표본 검토, BENIGN 대조 | 보안 분석가 |
| `stable` | 운영 배포 | 2주 무오탐 또는 오탐률 < 1% | 탐지 엔지니어 |
| `deprecated` | 폐기 | 오탐률 > 5% 또는 커버리지 중복 | 탐지 엔지니어 |

**오탐 튜닝 규칙**: 동일 그룹의 BENIGN 예외와 키워드가 겹치면 해당 키워드를 제외하거나 `filter` 조건을 추가한다. 그래도 해소되지 않으면 `min_samples`를 올린다.

---

## 7. STIX 2.1 내보내기

### 7.1 매핑

| L2 필드 | STIX 객체/속성 |
| --- | --- |
| `attack_id` | `attack-pattern` + `external_references[source_name=mitre-attack]` |
| `capec_id` | `attack-pattern` + `external_references[source_name=capec]` |
| `cwe_id` | `weakness`(ThreatGraph 확장 타입) + `external_references[source_name=cwe]` |
| `payload_hash` | `indicator.pattern` (`artifact:hashes.'SHA-256'`) |
| `confidence` | `x_threatgraph_confidence` |
| `tenant_id` | `x_threatgraph_tenant_id` |
| `record_id` | `x_threatgraph_record_id` |
| 공격 패턴 관계 | `relationship` (`indicates`, `related-to`, `targets`) |

### 7.2 객체 그래프

```
indicator ──indicates──► attack-pattern (ATT&CK T1190)
indicator ──indicates──► attack-pattern (CAPEC-66)
attack-pattern (T1190) ──related-to──► attack-pattern (CAPEC-66)
attack-pattern (CAPEC-66) ──targets──► weakness (CWE-89)
```

### 7.3 결정적 식별자

- STIX ID: `uuid5(STIX_NAMESPACE, "<type>|<natural key>")`
- Sigma ID: `uuid5(SIGMA_NAMESPACE, "<tenant>|<attack>|<capec>")`
- Bundle ID: 정렬된 객체 ID 목록의 `uuid5`

같은 L2 데이터에서 항상 같은 번들이 나오므로 **중복 임포트·버전 비교**가 가능하다.

### 7.4 ThreatGraph SecOps 임포트 호환

OntologyExplorer의 STIX 파서는 다음을 사용한다.

- `bundle.objects[]`
- 노드: `external_references[0].source_name` / `external_id`, `name`, `id`
- 엣지: `relationship.source_ref` → `target_ref`, `relationship_type`

따라서 각 `attack-pattern`/`weakness`에 `external_references`를 반드시 넣고, 모든 관계의 양 끝 ID가 번들 내에 존재하도록 검증한다(단위 테스트 포함).

### 7.5 절차

1. `python3 -m custom_security_kb stix --db kb.jsonl --out bundle.json`
2. ThreatGraph SecOps → **온톨로지 & STIX** 탭
3. STIX Bundle JSON 입력 영역에 `bundle.json` 내용 붙여넣기
4. 검증 결과(`validationErrors`) 확인 후 적재
5. 노드/엣지 수가 예상치와 일치하는지 확인

---

## 8. 품질·보안 관리

### 8.1 오염 방지 게이트

| 게이트 | 검사 | 실패 시 |
| --- | --- | --- |
| G0 출처 | 워크벤치/테넌트 식별자, 허용 경로 | 거부 |
| G1 스키마 | 필수 필드, 타입, 라벨 구조 | 거부(`malformed`) |
| G2 확정 상태 | `status ∈ {GOLD, CONFIRMED, VERIFIED}` | 거부(`label_status`) |
| G3 신뢰도 | `confidence ≥ 70` | 거부(`low_confidence`) |
| G4 다중 라벨러 | 정책 활성 시 ≥ 2명 | 거부(`single_labeler`) |
| G5 PII | 4종 미마스킹 없음 | 거부 또는 마스킹 |
| G6 중복 | `(tenant, payload_hash)` 미존재 | 무시(`duplicates`) |
| G7 무결성 | 저장/스냅샷 SHA-256 일치 | 로드 실패 |

**Fail closed 원칙**: 알 수 없는 `status`, 형식이 잘못된 confidence, 매핑 누락은 기본적으로 거부한다. 단, `status` 미지정은 레거시 호환을 위해 GOLD로 간주하되 `--strict-gold`로 엄격 모드를 선택할 수 있다.

### 8.2 개인정보보호

| PII | 정규식 개요 | 마스킹 토큰 |
| --- | --- | --- |
| 이메일 | `local@domain.tld` | `[EMAIL_MASKED]` |
| 전화번호 | 한국 휴대/유선, 국제형 | `[PHONE_MASKED]` |
| 주민등록번호 | `6자리-1~4+6자리` | `[RRN_MASKED]` |
| JWT | `eyJ... . ... . ...` | `[JWT_MASKED]` |

원칙:

- 마스킹 **후** 텍스트만 저장·임베딩·검색한다.
- 탐지 결과는 종류별 건수만 기록하고 **원문 값은 로그에 남기지 않는다**.
- 거부 리포트에도 PII 원문을 포함하지 않는다(테스트로 검증).
- 저장 시 AES-256-GCM, 키는 KMS/Vault로 분리 관리한다.
- 삭제 요청은 30일 내 Gold 원본·벡터·파생 룰 참조까지 제거하고 감사 로그를 남긴다.

### 8.3 멀티테넌시와 RBAC

| 역할 | 조회 | 라벨 확정 | KB 설정/스냅샷 | 감사 로그 |
| --- | --- | --- | --- | --- |
| Viewer | 자기 테넌트 | ✗ | ✗ | ✗ |
| Analyst | 자기 테넌트 | ✗ | ✗ | ✗ |
| Labeler | 자기 테넌트 | ✅ | ✗ | ✗ |
| KB Admin | 자기 테넌트 | ✅ | ✅ | ✅ |
| Auditor | 자기 테넌트 | ✗ | ✗ | ✅ |
| Platform Admin | 전체(break-glass) | - | - | ✅ (사유 필수) |

- 모든 쿼리에 `tenant_id`를 강제한다. 검색·Sigma·STIX 내보내기 모두 동일하다.
- 테넌트 간 교차 학습이 필요한 경우 **비식별·집계된 통계만** 별도 승인 하에 공유한다.
- 벡터 인덱스는 테넌트별 파티션 또는 `tenant_id` 선필터로 격리한다.

### 8.4 암호화와 시크릿

| 구간 | 통제 |
| --- | --- |
| 전송 | TLS 1.3 |
| 저장 | AES-256-GCM (DB/오브젝트 스토리지) |
| 키 | KMS/Vault, 90일 회전 |
| 백업 | 암호화 + 오브젝트 락(Immutable) |
| 시크릿 | 환경 변수/시크릿 매니저만, 번들·로그 금지 |

### 8.5 감사 이벤트

`ingest`, `search`(대량/교차 테넌트), `sigma_generate`, `stix_export`, `snapshot_create`, `rollback`, `policy_change`, `pii_reject`를 기록한다. 감사 로그는 1년 보존하며 수정 불가 스토리지에 적재한다.

---

## 9. 버전 관리·백업·롤백

### 9.1 스냅샷

- 파일명: `vYYYY.MM.DD.jsonl`
- 매니페스트: `vYYYY.MM.DD.manifest.json`
  - `tag`, `created_at`, `engine_version`, `store_schema_version`, `records`, `sha256`, `stats`
- 주기: 주 1회(例: 일요일 03:00 UTC)
- 보존: 주간 12개 + 월간 12개 + 분기 4개
- 백업: 오브젝트 스토리지 + 오브젝트 락, 다른 리전 복제

### 9.2 롤백 런북

1. 장애 판단: Sigma/STIX 배포 후 오탐 급증 또는 잘못된 라벨 확인
2. 영향 범위 확인: `stats`와 번들 ID로 변경 전후 비교
3. 스냅샷 검증: manifest `sha256` 확인
4. `rollback --db kb.jsonl --snapshot snapshots/vYYYY.MM.DD.jsonl`
5. 재생성: Sigma/STIX 산출물 폐기 후 이전 버전으로 재합성
6. 사후 분석: 원인 라벨·룰 ID 기록, 재발 방지 게이트 추가

목표 복구 시간(RTO): **15분 이내**, 복구 시점(RPO): **주 1회 스냅샷 + 일일 증분**.

---

## 10. 운영 지표(KPI)와 SLO

| 지표 | 정의 | 목표(SLO) | 경보 |
| --- | --- | --- | --- |
| Gold 인입 성공률 | 통과 건 / 전체 Gold 건 | ≥ 99% | < 95% |
| PII 차단율 | 미마스킹 발견 건 / 전체 인입 | 100% 차단 | 1건이라도 저장 시 Critical |
| RAG Top-3 정밀도 | 표본 검토에서 Top-3 내 정답 | ≥ 85% | < 75% |
| 자동 태깅 커버리지 | KNOWN_ATTACK+BENIGN / 전체 | ≥ 60% | < 40% |
| Sigma 채택률 | stable 전환 / 생성 초안 | ≥ 40% (30일 내) | < 20% |
| 오탐률 | 오탐 / 전체 경보 | 분기 대비 -20% | +10% |
| 라벨→룰 리드타임 | Gold 확정 → stable | ≤ 7일 | > 14일 |
| 검색 지연 | p95 | ≤ 50ms(로컬) / ≤ 150ms(pgvector) | > 500ms |
| 스냅샷 성공률 | 성공 / 계획 | 100% | 1회 실패 |
| 롤백 RTO | 장애 인지 → 복구 | ≤ 15분 | > 30분 |

---

## 11. 구현 매핑

### 11.1 파일

| 파일 | 역할 |
| --- | --- |
| `custom_security_kb/kb_engine.py` | L2 엔진: 인입·게이트·검색·Sigma·STIX·스냅샷 |
| `custom_security_kb/config.py` | 자산/수집기 설정 로드·검증 |
| `custom_security_kb/catalog.py` | ATT&CK/CAPEC/CWE 큐레이션 매핑 |
| `custom_security_kb/labeling.py` | 이벤트 라벨링·자산 가중·Gold 승격 |
| `custom_security_kb/analysis.py` | 시계열/포트/공격 흐름/히트맵/킬체인/위협 모델링 |
| `custom_security_kb/pipeline.py` | 수집 → 라벨링 → 분석 → 적재 오케스트레이션 |
| `custom_security_kb/cli.py` | CLI (`ingest/search/classify/sigma/stix/snapshot/rollback/stats/analyze/prelabel/pipeline`) |
| `custom_security_kb/__main__.py` | `python -m custom_security_kb` 엔트리 |
| `custom_security_kb/config/assets.json` | 관제 자산 6개·중요도 가중치 |
| `custom_security_kb/config/log_sources.json` | 수집기 6개 연결 설정 |
| `custom_security_kb/tests/test_kb_engine.py` | 지식 DB 단위 테스트 24개 |
| `custom_security_kb/tests/test_pipeline.py` | 수집/라벨링/분석/CLI 테스트 24개 |
| `custom_security_kb/sample_data/threatgraph_gold_labels.jsonl` | 게이트 데모 데이터 12건 |
| `custom_security_kb/sample_data/threatgraph_security_events.jsonl` | 라벨링/분석 데모 이벤트 25건 |
| `custom_security_kb/README.md` | 사용법 |
| `custom_security_kb/BLUEPRINT.md` | 본 설계서 |

### 11.2 공개 API

| API | 설명 |
| --- | --- |
| `CustomSecurityKB()` | 테넌트 기본값으로 KB 생성 |
| `ingest_gold_jsonl(text, policy=...)` | JSONL 적재, 추가 건수 반환 |
| `ingest_records(records, policy=...)` | dict 목록 적재 |
| `ingest_file(path, policy=...)` | 파일 적재 |
| `search_similar(query, top_k=3, ...)` | `[(KnowledgeRecord, score)]` |
| `classify_event(query, ...)` | `KNOWN_ATTACK`/`LIKELY_BENIGN`/`NOVEL` 판정 |
| `generate_sigma_drafts(min_samples=2, tenant_id=...)` | YAML 문자열 목록 |
| `generate_sigma_draft_objects(...)` | 메타데이터 포함 `SigmaDraft` 목록 |
| `generate_sigma_files(dir, ...)` | YAML 파일 저장 |
| `export_stix_bundle(tenant_id=...)` | STIX 2.1 Bundle dict |
| `export_stix_bundle_json(...)` / `export_stix_file(...)` | JSON/파일 내보내기 |
| `save(path)` / `load(path)` | JSONL 영속화 |
| `create_snapshot(dir, tag=...)` / `rollback(path)` | 버전 스냅샷/롤백 |
| `stats()` | 레코드·그룹·테넌트·어휘 통계 |
| `last_ingest_report` | 최근 인입 리포트(거부 사유 포함) |

### 11.3 CLI

```bash
python3 -m custom_security_kb ingest   --input threatgraph_gold_labels.jsonl --db kb.jsonl
python3 -m custom_security_kb search   --db kb.jsonl "UNION SELECT password FROM users"
python3 -m custom_security_kb classify --db kb.jsonl "GET /healthz HTTP/1.1 200 OK"
python3 -m custom_security_kb sigma    --db kb.jsonl --min-samples 5 --out sigma_rules
python3 -m custom_security_kb stix     --db kb.jsonl --out stix_bundle.json
python3 -m custom_security_kb snapshot --db kb.jsonl --dir snapshots
python3 -m custom_security_kb rollback --db kb.jsonl --snapshot snapshots/v2026.12.08.jsonl
python3 -m custom_security_kb stats    --db kb.jsonl --json
python3 -m custom_security_kb prelabel --events events.jsonl --assets config/assets.json --out enriched.jsonl
python3 -m custom_security_kb analyze  --events events.jsonl --format markdown --out report.md
python3 -m custom_security_kb pipeline --events events.jsonl --db kb.jsonl --promote-gold --out report.json
```

---

## 12. 배포·운영

### 12.1 스케줄

| 작업 | 주기 | 명령/방식 |
| --- | --- | --- |
| L1 온톨로지 동기화 | 주 1회 | 별도 STIX/TAXII 동기화 잡 |
| L2 인입 | 실시간/5분 | 워크벤치 webhook → `ingest` |
| Sigma 합성 | 일 1회 | `sigma --min-samples 5 --out ...` |
| STIX 내보내기 | 일 1회/수동 | `stix --out ...` |
| 스냅샷 | 주 1회 | `snapshot --dir ...` |
| KPI 집계 | 일 1회 | `stats --json` → 시계열 저장 |

```cron
# 매주 일요일 03:00 KST 스냅샷
0 3 * * 0  cd /opt/threatgraph && python3 -m custom_security_kb snapshot --db data/kb.jsonl --dir backups
# 매일 04:00 KST Sigma/STIX 재생성
0 4 * * *  cd /opt/threatgraph && python3 -m custom_security_kb sigma --db data/kb.jsonl --min-samples 5 --out out/sigma && python3 -m custom_security_kb stix --db data/kb.jsonl --out out/stix.json
```

### 12.2 용량 산정

| 규모 | 벡터 저장(1024d float32) | 비고 |
| --- | --- | --- |
| 100k 레코드 | ~400MB + HNSW 오버헤드 | 단일 노드 |
| 1M 레코드 | ~4GB + HNSW 오버헤드 | 16GB RAM 권장 |
| 10M 레코드 | ~40GB | 파티셔닝/샤딩 |

### 12.3 일일 점검

- 인입 거부 사유 Top-5 (`label_status`, `pii`, `low_confidence`)
- 테넌트별 레코드 증가량
- 검색 점수 분포 p50/p95
- 스냅샷/매니페스트 해시
- Sigma 초안 수와 stable 전환 수

---

## 13. 테스트 전략

| 계층 | 내용 | 현재 상태 |
| --- | --- | --- |
| Unit | 인입·중복·PII·오염·검색·Sigma·STIX·스냅샷·설정·라벨링·분석 | ✅ 48개 통과 |
| Golden | 샘플 JSONL → 기대 번들/룰 스냅샷 비교 | 권장 |
| Property | 동일 입력 반복 → 동일 hash/ID | 권장 |
| Integration | pgvector·Neo4j·KMS 연동 | 운영 전 |
| Security | PII 우회, 프롬프트 인젝션, 테넌트 교차 접근 | 권장 |
| Performance | 1M 레코드 검색 p95 | 운영 전 |

**인수 기준**: 아래 항목이 모두 통과해야 L3 배포한다.

- [x] 48개 단위 테스트 통과
- [ ] `payload_hash` 멱등성 검증
- [ ] PII 4종 각각 거부/마스킹 검증
- [ ] CONFLICT·저신뢰 라벨 미적재
- [ ] STIX 관계 참조 무결성
- [ ] 스냅샷 변조 탐지 및 롤백
- [ ] 테넌트 격리 검색

---

## 14. 로드맵

| 단계 | 기간 | 내용 | 완료 기준 |
| --- | --- | --- | --- |
| Phase 0 | 현재 | 로컬 stdlib 엔진, JSONL, TF-IDF, Sigma/STIX, 수집/라벨링/분석 | 48 테스트 통과 |
| Phase 1 | 1~2개월 | pgvector + BGE-M3, 테넌트 파티션, KMS | 1M 레코드 p95 < 150ms |
| Phase 2 | 2~4개월 | Sigma 생명주기 저장소, STIX/TAXII 서버 | stable 룰 100개 |
| Phase 3 | 4~6개월 | 피드백 루프, 능동 학습, 오탐 자동 억제 | 오탐률 -20% |
| Phase 4 | 6~12개월 | 멀티테넌트 SaaS, RBAC/감사, 과금 연계 | 테넌트 10개 운영 |

---

## 15. 수집·자산·라벨링·분석 파이프라인 (v3 확장)

### 15.1 전체 흐름

```mermaid
flowchart LR
  A["로그 수집<br/>WAF · Nginx · API GW · pgaudit · K8s · NetFlow"] --> B["정규화 + PII 마스킹"]
  B --> C["자산 중요도 가중<br/>1.00x ~ 2.00x"]
  C --> D["이벤트 라벨링<br/>GOLD / AI_PRELABELED / BENIGN / PENDING"]
  D --> E["L2 독점 지식 DB<br/>SHA-256 멱등 적재"]
  D --> F["분석 엔진"]
  F --> G["시계열 추이"]
  F --> H["출발지/목적지 · 포트 분포"]
  F --> I["5단계 공격 흐름"]
  F --> J["ATT&CK 히트맵 · 킬체인"]
  F --> K["위협 모델링 요약"]
  E --> L["로컬 RAG · Sigma · STIX 2.1"]
  K --> M["Gold 확정 피드백"]
  M --> E
```

### 15.2 로그 수집 설정

로그 소스 1개는 **어떤 장비에서, 어떤 포맷으로, 어느 자산으로** 로그가 들어오는지를
선언한다(에이전트/경로 개념 없음). Python 엔진은 `config/log_sources.json`, UI는
`LogCollectorConfig`가 같은 필드를 공유한다.

| 필드 | 타입 | 설명 |
| --- | --- | --- |
| `source_id` | string | 로그 소스 고유 ID |
| `name` | string | 표시 이름 |
| `source_type` | string | `WAF`, `Nginx`, `SIEM-CEF`, `DB-Audit`, `K8s-Audit`, `Network-Flow` 등 |
| `enabled` | boolean | 로그 소스 활성화 |
| `vendor` | string | 제조사/장비명 (예: Palo Alto PAN-OS) |
| `file_format` | string | `auto`, `syslog`, `cef`, `leef`, `json`, `csv`, `clf`, `welf`, `gelf`, `kv` |
| `target_asset_id` | string | 로그가 귀속되는 자산 |
| `parser_note` | string | 파서 담당자가 남기는 정규화 메모 |
| `sample_payload` | string | 파서 회귀 테스트용 샘플 |

원칙:

- `target_asset_id`가 자산 목록에 없으면 **경고**(`validate_config`)로 차단한다.
- 샘플 페이로드도 저장 전 PII 마스킹 대상이다.
- 수집기 설정과 이벤트 스키마는 버전을 함께 올린다(현재 `1.0`).

### 15.3 자산 중요도와 위험 점수

자산은 `asset_id`, `name`, `tier`, `criticality_weight`, `ports`, `tech_stack`,
`owner_team`으로 정의한다. 가중치는 **1.00x~2.00x**만 허용한다.

| Tier | 예시 가중치 | 의미 |
| --- | ---: | --- |
| Crown Jewel | 1.80 ~ 2.00 | DB/API/관리자 게이트웨이 |
| Production Edge | 1.50 ~ 1.60 | 웹/Ingress/K8s |
| Internal Service | 1.20 ~ 1.40 | 내부 서비스 |
| Dev/Staging | 1.00 | 개발/검증 |

이벤트 위험 점수:

```
risk_score = base_severity × asset_criticality_weight
킬체인 점수 = min(100, max_risk × (1 + 0.12 × (전술 단계 수 - 1)))
종합 위협도 = min(100, max_risk × 0.6 + min(100, 공격유형 수 × 8) × 0.4)
```

가중치가 2.00x이면 동일 로그의 위험 점수가 1.00x 자산 대비 정확히 2배가 된다(테스트로 고정).
가중치 변경은 저장된 이벤트를 재라벨링하지 않고 **분석 시점에 재계산**하는 것을 기본으로 한다.

### 15.4 이벤트 라벨링 수명주기

| 라벨 | 생성 조건 | 다음 단계 |
| --- | --- | --- |
| `PENDING` | 시그니처/지식 DB 근거 없음 | 분석가 검토 → Gold/BENIGN |
| `AI_PRELABELED` | Sigma 시그니처 또는 지식 DB RAG 매칭 | 분석가 검토 → Gold 확정 |
| `GOLD` | 분석가 확정 또는 명시적 Gold 입력 | 지식 DB 적재 완료 |
| `BENIGN` | 정상 헬스체크/정적 리소스/오탐 확정 | 지식 DB에 BENIGN 예외로 축적 |

- 라벨 문자열은 `CONFIRMED`, `FALSE_POSITIVE`, `AI` 등 별칭을 정규화한다.
- **PII 마스킹 → 공격 매칭** 순서다. 저장되는 `raw_log_masked`에는 원문 PII가 없다.
- Gold 승격은 `(tenant_id, payload_hash)` 멱등 키로 중복을 제거한다.
- BENIGN은 STIX로 내보내지 않는다(온톨로지 오염 방지).

### 15.5 분석 엔진

| 분석 | 알고리즘 | 출력 |
| --- | --- | --- |
| 시계열 추이 | timestamp를 `minute/15m/hour/day` 버킷으로 내림, 빈 버킷 보간 | 버킷별 전체/GOLD/AI/BENIGN/PENDING/평균 위험 |
| 포트 분포 | `dst_port` 그룹화 | 건수, 공격/정상 건수, 평균 위험, 관련 자산 |
| 출발지/목적지 분포 | `src_ip` / `dst_ip` 그룹화 | 건수, 공격 건수, 공격 유형 Top-3 |
| 공격 유형 분포 | `attack_type` 그룹화 | ATT&CK/CAPEC/CWE, 최고 위험, 라벨 분포 |
| 5단계 공격 흐름 | `(src_ip, asset, port, ATT&CK, CAPEC, CWE)` 그룹화 | `Src IP → Dst Asset:Port → ATT&CK → CAPEC → CWE` |
| 어택 히트맵 | 자산 × ATT&CK 전술 | 셀별 건수/위험 합계, 최대 위험 |
| 킬체인 | `src_ip`별 전술 순서, 2개 이상 전술이면 인시던트 | 단계, 복합 점수, 심각도, 권고 |
| 위협 모델링 | 공격 유형·CWE·자산 노출도 집계 | 종합 위험도, 노출 자산, 권고 통제 |

공격 흐름은 **5개 노드**를 고정한다. 매핑이 없으면 `-`로 표시하되 흐름을 생략하지 않는다.
킬체인은 전술 순서(`TA0043` → `TA0040`)로 정렬하며 점수가 높은 이벤트를 단계 대표로 선택한다.

### 15.6 ATT&CK v16 × CAPEC v3.9 × STIX 2.1 연계

```
로그 시그니처 → ATT&CK Technique (전술/단계)
             → CAPEC Pattern (공격 메커니즘)
             → CWE Weakness (근본 원인)
             → STIX 2.1 attack-pattern / weakness / indicator / relationship
```

- Python 카탈로그(`catalog.py`)는 오프라인 데모용 **큐레이션 서브셋**이다.
- 전체 L1 온톨로지는 `src/data/knowledgeBase.ts`와 운영 Neo4j가 보유한다.
- STIX 내보내기는 `indicator(SHA-256) → attack-pattern(ATT&CK/CAPEC) → weakness(CWE)` 관계를
  결정적 UUIDv5로 생성한다.
- `mapping_status`가 `curated`인 항목은 운영 배포 전 공식 매핑 대조가 필요하다.

### 15.7 Python 패키지 구현 매핑

| 모듈 | 역할 |
| --- | --- |
| `config.py` | 자산/수집기 설정 로드·검증 |
| `catalog.py` | ATT&CK/CAPEC/CWE 큐레이션 매핑·시그니처 매칭 |
| `labeling.py` | 이벤트 정규화, PII 마스킹, 라벨링, 위험 점수, Gold 승격 |
| `analysis.py` | 시계열·포트/IP·공격 흐름·히트맵·킬체인·위협 모델링 |
| `pipeline.py` | 수집 → 라벨링 → 분석 → 지식 DB 적재 오케스트레이션 |
| `kb_engine.py` | L2 지식 DB, RAG, Sigma, STIX, 스냅샷 |
| `cli.py` | `analyze`, `prelabel`, `pipeline` 포함 CLI |

### 15.8 서비스 화면 재설계 매핑

| 화면 | 핵심 컴포넌트 | 데이터 |
| --- | --- | --- |
| 로그 분석 & 공격 흐름 | `LogAnalysisView` | 시계열 차트, 포트 분포, 5단계 흐름 카드, 라벨 필터 테이블, Gold 확정 |
| 데이터 라벨링 & 지식 DB | `DataLabelingKBView` | 검수 큐, 자산 가중 슬라이더, 로컬 RAG 테스트, Sigma 미리보기, STIX 내보내기 |
| ATT&CK 히트맵 | `AttackNavigator` | 탐지 이력, CAPEC 강조, 지식 DB 라벨 검수 진입 |
| 로그 수집 설정 | `LogCollectionView` | 수집기 설정, 자산 가중치 동기화 |

구현 프롬프트는 레포 루트 `14_certthreatgraph_full_redesign_prompt.md`에 있다.

### 15.9 수용 기준

- [x] `criticality_weight` 1.00x~2.00x 검증
- [x] 동일 로그가 2.00x 자산에서 2배 위험 점수
- [x] PII 4종 마스킹 후 저장
- [x] 5단계 공격 흐름 고정
- [x] 2개 이상 전술 → 킬체인 승격
- [x] Gold 승격 멱등성(`payload_hash`)
- [x] 시계열/포트/히트맵/위협 모델링 리포트 생성
- [x] 48개 테스트 통과

## 부록 A. JSONL 예시

```json
{"id":"LBL-1001","tenant_id":"acme","status":"GOLD","confidence":98,"labelers":["sec-analyst-01","sec-analyst-02"],"label":{"attack":"T1190","capec":"CAPEC-66","cwe":"CWE-89"},"text":"GET /api/orders?id=1 UNION SELECT username,password FROM users--"}
{"id":"LBL-1004","tenant_id":"acme","status":"GOLD","confidence":99,"labelers":["sec-analyst-01","sec-analyst-04"],"label":"BENIGN","text":"GET /healthz HTTP/1.1 200 OK"}
```

## 부록 B. Sigma 초안 예시

§6.3 참조. 실제 생성 파일명은 `sigma_T1190_CAPEC-66_e7302b56.yml` 형식이다.

## 부록 C. STIX 번들 예시(발췌)

```json
{
  "type": "bundle",
  "id": "bundle--fcc149f2-09ae-555a-a734-3607ec2e8b79",
  "objects": [
    {
      "type": "attack-pattern",
      "spec_version": "2.1",
      "id": "attack-pattern--...",
      "name": "ATT&CK T1190",
      "external_references": [
        {"source_name": "mitre-attack", "external_id": "T1190", "url": "https://attack.mitre.org/techniques/T1190/"}
      ]
    },
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--...",
      "pattern": "[artifact:hashes.'SHA-256' = '<payload_hash>']",
      "pattern_type": "stix",
      "pattern_version": "2.1",
      "valid_from": "2026-12-08T00:00:00Z",
      "external_references": [
        {"source_name": "mitre-attack", "external_id": "T1190"},
        {"source_name": "capec", "external_id": "CAPEC-66"},
        {"source_name": "cwe", "external_id": "CWE-89"}
      ]
    },
    {
      "type": "relationship",
      "spec_version": "2.1",
      "id": "relationship--...",
      "relationship_type": "indicates",
      "source_ref": "indicator--...",
      "target_ref": "attack-pattern--..."
    }
  ]
}
```

## 부록 D. pgvector DDL

```sql
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE kb_records (
  id            bigserial PRIMARY KEY,
  tenant_id     text NOT NULL,
  record_id     text NOT NULL,
  payload_hash  char(64) NOT NULL,
  raw_masked    text NOT NULL,
  is_benign     boolean NOT NULL DEFAULT false,
  attack_id     text,
  capec_id      text,
  cwe_id        text,
  confidence    smallint NOT NULL CHECK (confidence BETWEEN 0 AND 100),
  status        text NOT NULL DEFAULT 'GOLD',
  embedding     vector(1024),
  ingested_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, payload_hash),
  UNIQUE (tenant_id, record_id)
);

-- 테넌트 선필터 + HNSW
CREATE INDEX kb_records_tenant_idx ON kb_records (tenant_id);
CREATE INDEX kb_records_embedding_idx ON kb_records
  USING hnsw (embedding vector_cosine_ops)
  WITH (m = 16, ef_construction = 64);

-- 검색 예시: 테넌트 필터를 먼저 적용
SET hnsw.ef_search = 64;
SELECT record_id, attack_id, capec_id, cwe_id,
       1 - (embedding <=> $1::vector) AS score
FROM kb_records
WHERE tenant_id = $2 AND is_benign = false
ORDER BY embedding <=> $1::vector
LIMIT 3;
```

## 부록 E. Neo4j 적재 예시

```cypher
MERGE (a:AttackPattern {id: 'T1190'})
SET a.name = 'Exploit Public-Facing Application', a.layer = 'L1'
MERGE (c:CapecPattern {id: 'CAPEC-66'})
SET c.name = 'SQL Injection', c.layer = 'L1'
MERGE (w:Weakness {id: 'CWE-89'})
SET w.name = 'SQL Injection', w.layer = 'L1'
MERGE (a)-[:RELATED_TO]->(c)
MERGE (c)-[:TARGETS]->(w)
```

## 부록 F. 용어

| 용어 | 의미 |
| --- | --- |
| Gold | 다중 검토·확정된 고신뢰 공격 라벨 |
| Benign | 정상/오탐으로 확정된 예외 라벨 |
| L1/L2/L3 | 공개 온톨로지 / 독점 지식 DB / 파생 탐지 룰 |
| payload_hash | 마스킹·정규화 텍스트의 SHA-256 (멱등 키) |
| RAG | 검색 증강 생성. 여기서는 LLM 없이 검색 결과로 태깅 |
| Sigma | SIEM 로그 탐지 룰 공통 포맷(YAML) |
| STIX 2.1 | 위협 정보 표현 표준(JSON) |
| Poisoning | 잘못되거나 악의적인 라벨로 지식 DB를 오염시키는 공격 |
