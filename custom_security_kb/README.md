# Custom Security KB

ThreatGraph SecOps 데이터 라벨링 워크벤치에서 확정된 **Gold / Benign** 라벨을
독점 보안 지식 DB(L2)로 축적하고, 외부 LLM 없이 재활용하는 Python 엔진입니다.
수집 로그의 자산 가중 라벨링과 시계열·공격 흐름·킬체인 분석까지 같은 패키지에서 수행합니다.

- Gold JSONL 중복 제거 인입 (`payload_hash` = SHA-256)
- 로컬 TF-IDF 코사인 유사도 RAG 검색 + 자동 태깅
- 누적 공격 패턴 기반 Sigma 룰 YAML 초안 합성
- ThreatGraph SecOps 온톨로지 & STIX 탭에 임포트 가능한 STIX 2.1 번들 내보내기
- PII 마스킹 검증 게이트, 오염 방지 게이트, 주간 스냅샷/롤백
- 자산 중요도(1.00x~2.00x) 가중 위험 점수와 이벤트 라벨링(GOLD/AI_PRELABELED/BENIGN/PENDING)
- 시계열 추이, 출발지/목적지·포트 분포, 5단계 공격 흐름, ATT&CK 전술 히트맵, 킬체인, 위협 모델링 요약
- 표준 라이브러리만 사용 (외부 런타임 의존성 없음)

설계 배경과 운영 기준은 [BLUEPRINT.md](BLUEPRINT.md)를 참고하세요.

## 요구 사항

- Python 3.10+
- 외부 패키지 불필요 (테스트: `unittest`)

## 구성

| 경로 | 설명 |
| --- | --- |
| `kb_engine.py` | L2 지식 DB 엔진 (인입·검색·Sigma·STIX·스냅샷) |
| `config.py` | 자산/수집기 설정 로더 및 교차 검증 |
| `catalog.py` | ATT&CK v16 × CAPEC v3.9 × CWE 큐레이션 매핑 카탈로그 |
| `labeling.py` | 이벤트별 라벨링·자산 가중·Gold 승격 |
| `analysis.py` | 시계열/포트/IP/공격 흐름/히트맵/킬체인/위협 모델링 |
| `pipeline.py` | 수집 → 라벨링 → 분석 → 지식 DB 적재 오케스트레이션 |
| `cli.py` | `ingest/search/classify/sigma/stix/snapshot/rollback/stats/analyze/prelabel/pipeline` |
| `config/assets.json` | 관제 자산 6개와 중요도 가중치 |
| `config/log_sources.json` | 수집기 6개의 프로토콜·경로·포맷·대상 자산 |
| `sample_data/threatgraph_gold_labels.jsonl` | 품질 게이트 데모용 Gold 라벨 12건 |
| `sample_data/threatgraph_security_events.jsonl` | 라벨링/분석 데모용 수집 로그 25건 |
| `tests/` | 단위/통합 테스트 48개 |

## 빠른 시작

레포 루트(`custom_security_kb/`의 부모)에서:

```bash
# 1) 지식 DB 적재 (PII 미마스킹 레코드는 기본 거부)
python3 -m custom_security_kb ingest \
  --input custom_security_kb/sample_data/threatgraph_gold_labels.jsonl \
  --db /tmp/kb.jsonl

# 2) 통계
python3 -m custom_security_kb stats --db /tmp/kb.jsonl

# 3) 유사 과거 사례 검색 (Top-3)
python3 -m custom_security_kb search \
  --db /tmp/kb.jsonl "UNION SELECT password FROM users"

# 4) 신규 이벤트 자동 태깅 (KNOWN_ATTACK / LIKELY_BENIGN / NOVEL)
python3 -m custom_security_kb classify \
  --db /tmp/kb.jsonl "GET /healthz HTTP/1.1 200 OK"

# 5) 수집 로그 라벨링 + 자산 가중 (JSONL 출력)
python3 -m custom_security_kb prelabel \
  --events custom_security_kb/sample_data/threatgraph_security_events.jsonl \
  --db /tmp/kb.jsonl --out /tmp/enriched.jsonl

# 6) 시계열/포트/공격 흐름/킬체인 분석 (Markdown 리포트)
python3 -m custom_security_kb analyze \
  --events custom_security_kb/sample_data/threatgraph_security_events.jsonl \
  --format markdown --out /tmp/report.md

# 7) 라벨링 → 분석 → Gold 적재 일괄 실행
python3 -m custom_security_kb pipeline \
  --events custom_security_kb/sample_data/threatgraph_security_events.jsonl \
  --db /tmp/kb.jsonl --promote-gold \
  --out /tmp/report.json --events-out /tmp/enriched.jsonl

# 8) Sigma 초안 합성 (기본 임계치 5건)
python3 -m custom_security_kb sigma \
  --db /tmp/kb.jsonl --min-samples 2 --out /tmp/sigma_rules

# 9) STIX 2.1 번들 내보내기
python3 -m custom_security_kb stix \
  --db /tmp/kb.jsonl --out /tmp/stix_bundle.json

# 10) 주간 스냅샷 / 롤백
python3 -m custom_security_kb snapshot --db /tmp/kb.jsonl --dir /tmp/snapshots
python3 -m custom_security_kb rollback \
  --db /tmp/kb.jsonl --snapshot /tmp/snapshots/v2026.12.08.jsonl
```

패키지 디렉터리 안에서는 `python3 cli.py ...` 또는 `python3 -m unittest discover -s tests -v`로
실행할 수 있습니다.

## Python API

### 지식 DB

```python
from custom_security_kb import CustomSecurityKB, IngestPolicy

kb = CustomSecurityKB()
kb.ingest_file(
    "threatgraph_gold_labels.jsonl",
    policy=IngestPolicy(min_confidence=70, require_multi_labeler=True),
)
print(kb.last_ingest_report.as_dict())

hits = kb.search_similar("GET /orders?id=1 UNION SELECT 1--", top_k=3)
verdict = kb.classify_event("GET /healthz HTTP/1.1 200 OK")

sigma_drafts = kb.generate_sigma_drafts(min_samples=5)
stix_bundle = kb.export_stix_bundle(tenant_id="acme")
kb.save("kb.jsonl")
restored = CustomSecurityKB.load("kb.jsonl")
```

### 수집 로그 라벨링 · 분석

```python
from custom_security_kb import SecurityKnowledgePipeline

pipeline = SecurityKnowledgePipeline.from_config(kb_path="kb.jsonl")
result = pipeline.run(
    open("threatgraph_security_events.jsonl", encoding="utf-8").read(),
    promote_gold=True,
)

for event in result.events:
    print(event.event_id, event.label_status, event.attack_type,
          event.attack_id, event.risk_score, f"{event.asset_weight:.2f}x")

print(result.report["summary"])
print(result.report["kill_chains"])
print(result.report_markdown())
```

개별 함수로도 사용할 수 있습니다.

```python
from custom_security_kb import AssetRegistry, EventLabeler, analyze_events

assets = AssetRegistry.load()
events = EventLabeler(assets=assets).label_events(records)
report = analyze_events(events)
```

## 로그 수집 · 자산 설정

`config/log_sources.json`:

```json
{
  "source_id": "src-waf-edge",
  "name": "Edge WAF",
  "source_type": "WAF",
  "vendor": "Cloudflare WAF",
  "file_format": "cef",
  "target_asset_id": "asset-web-prod",
  "parser_note": "CEF → JSON 정규화 후 공격 유형 1차 매핑"
}
```

`config/assets.json`:

```json
{
  "asset_id": "asset-api-prod",
  "name": "api-prod-01",
  "tier": "Crown Jewel",
  "criticality_weight": 2.0,
  "ports": [443, 8080],
  "tech_stack": ["Node.js", "Express 4"]
}
```

- `criticality_weight` 는 **1.00x~2.00x** 만 허용합니다.
- `target_asset_id` 가 자산 목록에 없으면 `validate_config()` 가 경고를 반환합니다.
- YAML 설정은 표준 라이브러리만 사용하는 원칙에 따라 명시적으로 거부합니다(JSON 사용).

## 이벤트 라벨링

| 라벨 | 의미 | 생성 주체 |
| --- | --- | --- |
| `GOLD` | 분석가가 확정한 고신뢰 공격 라벨 | 분석가 / Gold 승격 |
| `AI_PRELABELED` | 시그니처·지식 DB RAG로 사전 태깅 | 엔진 |
| `BENIGN` | 정상/오탐으로 판정된 예외 | 엔진 / 분석가 |
| `PENDING` | 자동 판정 근거 부족, 검토 필요 | 엔진 |

위험 점수는 `기본 심각도 × 자산 중요도 가중치`로 계산하며, 킬체인 점수는 전술 단계가
늘어날수록 가중됩니다. Gold 승격 시 마스킹된 페이로드의 SHA-256으로 중복을 제거합니다.

## 입력 JSONL 스키마 (Gold 라벨)

한 줄에 JSON 객체 1건. 최소 필드는 `text`(또는 `payload`/`raw_log`)와 `label`입니다.

| 필드 | 타입 | 필수 | 설명 |
| --- | --- | --- | --- |
| `id` | string | ⬜ | 라벨 레코드 ID. 없으면 `KB-<hash12>` 생성 |
| `text` / `payload` / `raw_log` | string | ✅ | 이미 마스킹된 이벤트 페이로드 |
| `label` | string \| object | ✅ | `"BENIGN"` 또는 `{attack, capec, cwe}` |
| `status` | string | ⬜ | `GOLD`/`CONFIRMED`만 허용. `CONFLICT` 등은 거부 |
| `confidence` | number | ⬜ | 0~100. 미지정 시 100(레거시 호환) |
| `labelers` | array | ⬜ | 라벨러 목록. 다중 라벨러 정책에 사용 |
| `tenant_id` | string | ⬜ | 멀티테넌시 격리 키 (기본 `default`) |
| `labeled_at` | string | ⬜ | ISO-8601 라벨 확정 시각 |

## 품질·보안 게이트

| 게이트 | 기본 정책 | 우회 옵션 |
| --- | --- | --- |
| Gold 확정 | 상태 미지정은 레거시 GOLD로 간주 | `--strict-gold`로 명시 요구 |
| 신뢰도 | `confidence >= 70` | `--min-confidence` |
| 다중 라벨러 | 기본 비활성 | `--require-multi-labeler` |
| PII | 이메일/전화번호/주민번호/JWT 발견 시 거부 | `--pii-action mask` |
| 중복 | `payload_hash` 기준 멱등 적재 | - |
| 스냅샷 무결성 | manifest SHA-256 검증 후 롤백 | - |

## ThreatGraph SecOps 연동

1. 데이터 라벨링 워크벤치에서 `threatgraph_gold_labels.jsonl` 내보내기
2. `ingest`로 L2 지식 DB 적재 (품질/PII 게이트 통과)
3. `sigma`로 룰 초안 생성 후 분석가 검토
4. `stix`로 번들 생성 → 온톨로지 & STIX 탭에서 임포트
5. 수집 로그는 `prelabel`/`analyze`/`pipeline`으로 라벨링·분석하고 Gold만 지식 DB로 승격

STIX 번들은 `indicator`(마스킹 페이로드 해시), `attack-pattern`(ATT&CK/CAPEC),
`weakness`(CWE), `relationship`(`indicates`/`related-to`/`targets`)을 포함하며,
`external_references`를 통해 OntologyExplorer가 노드의 `externalId`를 표시할 수 있습니다.

## 테스트

```bash
cd custom_security_kb
python3 -m unittest discover -s tests -v
```

또는 레포 루트에서:

```bash
python3 -m unittest discover -s custom_security_kb/tests -t .
```

## 참고

- `custom_security_kb.zip`(원본)은 보존되어 있으며, 이 디렉터리는 원본 API와 호환되는
  확장 버전입니다.
- `catalog.py`의 ATT&CK/CAPEC/CWE 연결은 로컬 데모용 큐레이션입니다. 운영 배포 전
  MITRE 공식 매핑과 대조해 `mapping_status`를 승격하세요.
- STIX 번들은 기존 단순 indicator 목록에서 온톨로지 노드/관계를 포함하는 형태로
  확장되었습니다. `export_stix_bundle()` 호출 방식은 동일합니다.
