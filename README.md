# ThreatGraph SecOps

> MITRE ATT&CK · CAPEC 온톨로지 기반 **End-to-End 위협 모델링, 킬체인 상관분석, DevSecOps 보안 관제 SaaS**

웹 애플리케이션과 클라우드 인프라를 운영하는 팀을 위한 보안 관제 콘솔입니다.
공격자의 **목표(ATT&CK)** 와 **구체적 약점(CAPEC → CWE → CVE)** 을 하나의 그래프 온톨로지로 연결하고,
설계 단계의 위협 모델링부터 런타임 로그 수집·탐지·오탐 억제까지 한 화면에서 이어줍니다.

---

## 1. 기획 배경

### 문제 정의

| 현장의 문제 | 결과 |
| --- | --- |
| ATT&CK, CAPEC, CWE, CVE가 각각 다른 도구·스프레드시트에 흩어져 있음 | 위협-취약점-탐지 룰 간 추적 불가 |
| WAF, NGFW/IPS, SIEM, NetFlow, Linux/Windows, K8s, DB 감사 로그가 서로 다른 포맷 | 정규화·상관분석에 많은 수작업 |
| 단발성 스캔/차단 이벤트가 경보로 쏟아짐 | 알림 피로(Alert Fatigue) → 진짜 침해 놓침 |
| 위협 모델링 결과가 CI/CD 게이트로 이어지지 않음 | 설계 단계 보안 통제가 문서로만 남음 |
| MITRE 공식 ATT&CK ↔ CAPEC 매핑에 공백(클라우드 IAM, 방어 무력화 등) | 온톨로지 커버리지 구멍 |

### 해결 방식

- **단일 온톨로지 그래프**: ATT&CK Tactic/Technique ↔ CAPEC ↔ CWE ↔ CVE를 한 데이터 모델로 관리
- **이기종 로그 정규화**: 포맷 파서(Syslog/CEF/JSON/CSV/Auto) + 소스 자동 추론 + Sigma 결정론 매칭 + LLM 시맨틱 분류
- **킬체인 상관분석**: 공격 IP 기준으로 2개 이상 전술이 연쇄되면 하나의 인시던트로 승격, 단일 저신호 이벤트는 억제
- **자산 중요도 가중 스코어링**: `기본 심각도 × 자산 중요도 가중치 × 탐지 빈도 계수`
- **매핑 공백 LLM 보완**: 공식 매핑이 없는 기법은 의미 유사도 추론으로 CAPEC 후보와 신뢰도 제시
- **DevSecOps 게이트 연계**: 위협별로 파이프라인 단계(Design/SAST/IaC/DAST)와 검증 룰(Semgrep, Kyverno, Checkov, Sigma) 제시

### 타깃 사용자

| 페르소나 | 사용 목적 |
| --- | --- |
| 스타트업 보안 담당자 / CISO | 서비스 위험도 파악, DevSecOps 통제 우선순위 결정 |
| SOC 분석가 | 이기종 로그 트리아지, 킬체인 인시던트 확인, 오탐 억제 |
| 백엔드 / 플랫폼 엔지니어 | 설계 단계 위협 모델링, CI/CD 보안 게이트 적용 |
| 보안 컨설턴트 | 고객 아키텍처 위협 모델링 리포트 생성 |

---

## 2. 핵심 기능

### ① ATT&CK 히트맵 (Navigator 매트릭스)
- 전술(Tactic) 컬럼 × 기법(Technique) 카드 매트릭스, 탐지 이벤트 기반 히트 표시
- 기법별 상세: 플랫폼, 한국어 설명, 연결된 CAPEC/CWE, 매핑 상태(공식/LLM 추론/미매핑)
- 매핑 공백 기법은 원클릭 CAPEC 유사도 추론 보완 (키가 없으면 로컬 온톨로지 폴백)

### ② 로그 수집 설정
- 에이전트 설치 없이 보안장비/서버/DB 로그 포맷 등록: CEF, LEEF, JSON/NDJSON, Syslog, CSV, CLF, WELF, GELF, Key=Value
- 로그 파일 업로드 → 확장자·첫 줄 기반 포맷 자동 감지 → ATT&CK/CAPEC/CWE 분석
- 장비군별 로그 소스 프로필: 단일 보안장비 / SIEM / 네트워크 장비 / 서버·클라우드 / 데이터베이스
- 샘플 페이로드 및 파서 노트 확인, 분석 배치 이력 관리

### ③ 킬체인 탐지 관제
- 로그 붙여넣기 또는 파일 업로드, 기간·작업명 지정
- Sigma 룰 사전 매칭 → LLM 정규화 → ATT&CK/CAPEC/CWE 태깅, 심각도·신뢰도 산출
- `GEMINI_API_KEY`가 없거나 호출이 실패하면 Sigma + 로컬 휴리스틱으로 폴백 분석
- 오탐 억제(단일 차단/스캔 이벤트), 공격 IP 기준 킬체인 인시던트 집계
- 이벤트 테이블: 원본 로그, 로그 소스·포맷, 자산, 탐지 근거, 위험 점수

### ④ 위협 모델링 & DevSecOps 게이트
- 서비스 아키텍처 설명 + 기술 스택 + 규제 기준 입력
- 6~8개 위협을 전술 단계별로 도출하고 각 위협에 공격 경로·방어 통제·검증 룰 매핑
- 종합 위험도(0~100) 및 DevSecOps 체크리스트(단계/도구/우선순위) 생성
- `GEMINI_API_KEY`가 없거나 호출이 실패하면 로컬 온톨로지 기반 폴백 결과 제공

### ⑤ 온톨로지 & STIX
- ATT&CK ↔ CAPEC ↔ CWE ↔ CVE 관계 탐색 및 검색
- STIX 2.1 Bundle 가져오기/내보내기, 노드·엣지 그래프와 타입별 통계, 스키마 검증 결과 표시

### ⑥ 로그 분석 & 공격 흐름
- 출발지/목적지 IP·포트·호스트명에서 공격자와 공격 대상 자산을 도출 (고정 자산 카탈로그 미사용)
- 시간대별 시계열 추이, 목적지 포트(443·5432·8080·22) 분포
- `Src IP → Dst Asset:Port → ATT&CK → CAPEC → CWE` 5단계 공격 흐름 카드
- 이벤트별 공격 유형·라벨 상태(GOLD / AI_PRELABELED / BENIGN / PENDING) 테이블
- 라벨 필터와 `[Gold 확정]` 원클릭 승격 → 지식 DB 즉시 반영

### ⑦ 데이터 라벨링 & 지식 DB
- 자산 중요도 가중치(1.00x~2.00x) 슬라이더와 실시간 위험도 재계산
- Gold 검수 큐, 로컬 TF-IDF RAG 테스트, Sigma YAML 초안 미리보기
- STIX 2.1 번들·Gold JSONL 내보내기로 Python 지식 DB 엔진과 연동
- Python 엔진: `custom_security_kb/` (48개 테스트, 외부 런타임 의존성 없음)
- 화면 재설계 프롬프트: `14_certthreatgraph_full_redesign_prompt.md`

### ⑧ 문의 / 지원
- 헤더·푸터의 `문의하기`에서 모달로 접수: 문의 유형, 이름, 회신 이메일, 제목, 내용
- 문의 유형: 서비스 오류 / 일반 문의 / 사업 제휴 / 보안 신고
- 서버가 Telegram Bot API로 관리자에게 알림 전송 (봇 토큰은 서버 환경 변수에만 보관)
- 입력 검증·길이 제한·허니팟·IP 기준 rate limit 적용, 문의 원문은 서버에 저장하지 않음

### ⑨ 사용 안내 팝업
- 헤더·푸터의 `사용법`에서 서비스 개요, 주요 화면, 빠른 사용법, 데이터·보안 원칙을 한 번에 확인
- 문의 모달과 상호 배타적으로 열려 안내 중 바로 문의로 이동 가능

---

## 3. 아키텍처

### 전체 구성

```mermaid
flowchart LR
  subgraph Browser["Browser (SPA)"]
    UI["React 19 UI<br/>Tailwind CSS v4"]
    KB["Ontology & Sigma KB<br/>(src/data/knowledgeBase.ts)"]
    UI <--> KB
  end

  subgraph Edge["Docker Compose (로컬)"]
    APP["app 컨테이너<br/>server.ts (Express + dist 정적 서빙)<br/>127.0.0.1:13100"]
    DB[("Postgres 16<br/>127.0.0.1:15432<br/>better-auth · 감사 로그 · FORCE RLS")]
    APP --> DB
  end

  GEMINI["Gemini API<br/>(@google/genai)"]
  LLM["로컬 LLM (LM Studio/Strata)<br/>host.docker.internal:1235"]

  UI -- "정적 자산 + JSON /api/*" --> APP
  APP -- "프롬프트 + 구조화 스키마" --> GEMINI
  GEMINI -- "구조화 JSON" --> APP
  APP -- "LLM 프롬프트 (Copilot/판정)" --> LLM
  APP -- "정규화 이벤트 / 위협 모델 / 추론 결과" --> UI
```

### 로컬 실행 모드 (단일 프로세스)

```
server.ts (Express)
 ├─ /api/*  → server/app.ts (API 라우트)
 └─ 그 외    → Vite middleware (dev) 또는 dist 정적 서빙 (production)
```

### 배포 모드 (Docker Compose)

```
docker-compose.yml
 ├─ app  (threatgraph-app) → tsx server.ts :3000 → 호스트 127.0.0.1:13100
 │    ├─ /api/*  → server/app.ts (API 라우트, better-auth 세션 쿠키)
 │    └─ 그 외   → dist/ 정적 서빙 (SPA)
 │    └─ entrypoint: 관리자 계정(tg_admin)으로 마이그레이션 → tg_app 권한 부여 → tg_app로 기동
 └─ db   (threatgraph-db, Postgres 16) → 호스트 127.0.0.1:15432 (루프백 전용)
```

> 두 포트 모두 `127.0.0.1` 바인딩이라 기존 로컬 서비스(3000/80/5432 등)와 충돌하지 않습니다.

### 로그 분석 데이터 흐름

```
원본 로그 (Syslog / CEF / JSON / CSV / Auto)
   │ ① 포맷 파싱
   ▼
라인 단위 이기종 소스 추론 (장비군·벤더·자산·타임스탬프·IP 추출)
   │ ② Sigma 결정론 사전 매칭 (11개 룰, 정규식)
   ▼
Gemini 시맨틱 분류 (ATT&CK / CAPEC / CWE / 심각도 / 신뢰도)
   │ ③ 자산 가중치 × 빈도 계수 스코어링
   ▼
오탐 억제 판정 → 킬체인 상관분석 (공격 IP 기준, ≥2 전술)
   ▼
정규화 이벤트 + 배치 요약 + 킬체인 인시던트
```

---

## 4. 기술 스택

| 계층 | 기술 |
| --- | --- |
| Frontend | React 19, TypeScript, Tailwind CSS v4, lucide-react, motion |
| Build | Vite 8, `@vitejs/plugin-react`, `@tailwindcss/vite` |
| API | Node.js (≥20.19), Express 4 |
| AI | Google Gemini (`@google/genai`), 구조화 JSON 출력(JSON Schema) |
| 배포 | Docker Compose (앱 컨테이너 + 로컬 Postgres 16, 루프백 포트 13100/15432) |
| 품질 | `tsc --noEmit` 타입 검사, Vite 프로덕션 빌드 |

---

## 5. 저장소 구성

```
.
├── server.ts                     # 프로덕션 엔트리 (dev: Vite 미들웨어 / prod: dist 서빙) — Docker ENTRYPOINT
├── docker/
│   ├── entrypoint.sh             # 마이그레이션(tg_admin) → tg_app 권한 부여 → 앱 기동
│   ├── grant-app-role.mjs        # 앱 계정(tg_app) 권한 부여 스크립트
│   └── init-app-role.sh          # Postgres 초기화 훅 — 앱 계정 생성
├── server/
│   ├── app.ts                    # API 앱 팩토리 — AI 엔드포인트 + v1 계약 API + 사용자 관리
│   ├── auth.ts                   # Better Auth (local-dev/prod 분기 + admin 플러그인)
│   ├── authMiddleware.ts         # 인증 미들웨어
│   ├── db/
│   │   ├── schema.sql            # Neon Postgres 타깃 스키마 (RLS)
│   │   ├── schema.timescale.sql  # TimescaleDB 타깃 스키마 (P4 스파이크 — audit_logs 하이퍼테이블)
│   │   ├── persistStore.ts       # 테넌트 스코프 지속성 (postgres RLS / file)
│   │   ├── migrate.ts            # 마이그레이션 러너 (MIGRATION_SCHEMA_FILE 선택)
│   │   ├── rollback.ts           # 롤백 러너
│   │   └── timescale_smoke.ts    # TimescaleDB 스파이크 실측 검증 (22 checks)
│   ├── services/
│   │   ├── telegramNotifier.ts   # 텔레그램 알림
│   │   └── verdictWorker.ts      # [P3] LLM 판정 근거 워커 (cache-aside)
│   └── utils/
│       ├── llmQuota.ts           # [F09] 테넌트 LLM 쿼터
│       ├── llmValidation.ts      # LLM 입력 검증
│       └── piiMasker.ts          # PII 마스킹
├── docs/
│   └── spikes/
│       └── P4-timescaledb.md     # TimescaleDB 이관 스파이크 리포트 (검증 22/22)
├── eval/
│   └── ground-truth.jsonl        # 정답셋 — 공격 259 / 정상 204 (463엔트리)
├── reports/
│   └── eval/
│       └── baseline-*.json       # 평가 베이스라인 (타임스탬프 리포트는 git 제외)
├── scripts/
│   ├── generate_ground_truth.ts  # 정답셋 결정론적 생성기 (엔진 패턴 미러링+자기검증)
│   ├── eval_ground_truth.ts      # 정답셋 평가 하네스 (고립 spawn, 엔트리당 1콜)
│   └── e2e_verdict_worker.ts     # P3 LLM 판정 워커 실모델 e2e 턴키
├── tests/
│   └── ground-truth.test.ts      # 정답셋 무결성 테스트 (스키마·건수·판정 미러)
├── src/
│   ├── App.tsx                   # 셸: 사이드바 내비게이션, KPI 스트립, 다크 모드
│   ├── main.tsx
│   ├── index.css                 # Tailwind v4 + 다크 변형 + 폰트/스크롤바
│   ├── components/
│   │   ├── AttackNavigator.tsx        # ATT&CK 히트맵 매트릭스
│   │   ├── LogCollectionView.tsx      # 수집기 설정 · 수집 파이프라인
│   │   ├── DetectionKillChainView.tsx # 로그 분석 · 킬체인 관제
│   │   ├── ThreatModelingView.tsx     # 위협 모델링 · DevSecOps 체크리스트
│   │   ├── OntologyExplorer.tsx       # 온톨로지 탐색 · STIX 2.1
│   │   ├── SettingsView.tsx           # 설정 · 사용자 및 권한(초대/역할/비밀번호/삭제)
│   │   ├── ChangePasswordModal.tsx    # 본인 비밀번호 변경(초대 초기 비밀번호 강제 변경 포함)
│   │   └── ...
│   ├── data/
│   │   └── knowledgeBase.ts      # 온톨로지/시그마/자산/수집기/시드 데이터 (약 1.9k lines)
│   └── types/
│       └── security.ts          # 도메인 타입 (Event, KillChain, ThreatModel, STIX …)
├── docker-compose.yml            # 앱 + Postgres 16 로컬 배포 (루프백 13100/15432)
├── vite.config.ts                # React + Tailwind v4 + '@' alias
├── tsconfig.json
├── package.json
└── .env.example
```

### DB 스키마와 TimescaleDB 이관 (P4 스파이크)

- 현행: Neon Postgres + RLS(`server/db/schema.sql`) — 앱 DB 역할은 테이블 비소유자·
  비슈퍼유저여야 RLS가 강제된다(superuser는 FORCE 무력 — 스파이크 F5 실측).
- TimescaleDB 타깃: `server/db/schema.timescale.sql` — `audit_logs`만 하이퍼테이블
  (7일 청크)로 전환, 나머지 테이블은 현행과 동일 시맨틱.
- 적용: `MIGRATION_SCHEMA_FILE=schema.timescale.sql npx tsx server/db/migrate.ts`
- 스파이크 결론: **RLS와 컬럼스토어(압축)는 상호 배타**(TimescaleDB 2.32.3 실측,
  upstream [#6827](https://github.com/timescale/timescaledb/issues/6827) 오픈) →
  멀티테넌시 격리(RLS)를 유지하고 압축은 보류. 앱 코드(persistStore) 수정 0건으로
  이관 가능함을 검증(22/22). 상세·재현: `docs/spikes/P4-timescaledb.md`,
  `server/db/timescale_smoke.ts`.

### 내장 온톨로지 데이터

| 데이터 | 수량 | 설명 |
| --- | --- | --- |
| ATT&CK 전술 | 12 | Initial Access ~ Impact |
| ATT&CK 기법 | 29 | 플랫폼, 한국어 설명, CAPEC 매핑 상태 포함 |
| CAPEC 패턴 | 24 | 실행 약점, CWE 연결, 한국어 설명 |
| CWE 약점 | 18 | OWASP 계열, 보완책, DevSecOps 게이트, 코드 수정 예시 |
| CVE 레코드 | 8 | Log4Shell, XZ 백도어, Citrix Bleed 등 실제 사례 |
| Sigma 룰 | 11 | WAF, Linux auditd, K8s audit, CloudTrail, Nginx, NGFW/IPS, NetFlow/DNS, DB audit, Windows Event, SIEM CEF |
| 데모 자산(개발 모드) | 8 | 로컬 데모용. 운영에서는 로그의 출발지/목적지 IP·포트·호스트명으로 자산 도출 |
| 로그 소스 기본 구성 | 7 | 장비군별 제조사/로그 포맷 예시 |

---

## 6. API 명세

Base URL: 로컬 `http://localhost:3000`, Docker 배포 시 `http://localhost:13100` (또는 터널 도메인 `https://soc.certlab.work`)

### `GET /api/health`
서버 상태 확인.

```json
{ "status": "ok", "timestamp": "2026-12-07T07:36:47.460Z" }
```

### `POST /api/threat-model`
아키텍처 설명을 기반으로 위협 모델과 DevSecOps 체크리스트를 생성합니다.

```json
// 요청
{
  "serviceName": "Payment API",
  "architectureText": "Cloudflare WAF → Nginx Ingress → Spring Boot API → PostgreSQL(RDS) ...",
  "techStack": ["Spring Boot", "PostgreSQL", "AWS EKS"],
  "complianceTarget": "ISMS-P / OWASP ASVS"
}
```

응답: `serviceName`, `architectureSummaryKo`, `overallRiskScore`(0–100), `analyzedAt`,
`threats[]`(`tacticId`, `attackId`, `capecId`, `cweId`, `severity`, `attackPathKo`, `devsecopsControlKo`, `pipelineStage`, `verificationRule` …),
`devsecopsChecklist[]`(`stage`, `actionKo`, `toolRecommendation`, `priority`).

### `POST /api/analyze-logs`
이기종 로그를 정규화·분류·스코어링하고 킬체인 상관분석 결과를 반환합니다.

```json
// 요청 (단일 로그)
{
  "rawLogs": "2026-12-06T23:01:12Z edge-ngfw-01 THREAT|vulnerability|src=198.51.100.44 dst=10.20.4.15 dst_port=5432 action=allow",
  "sourceType": "auto-heterogeneous",
  "collectionMode": "batch-upload",
  "fileFormat": "auto",
  "periodStart": "2026-12-01T00:00:00Z",
  "periodEnd": "2026-12-07T00:00:00Z",
  "batchName": "12월 1주차 통합 수집"
}
```

```json
// 요청 (등록된 로그 소스 포맷 방식)
{
  "connectorEntries": [
    {
      "connectorId": "COL-DB-07",
      "vendor": "PostgreSQL pgaudit",
      "sourceType": "DB-Audit",
      "deviceCategory": "데이터베이스",
      "targetAssetId": "asset-core-db",
      "fileFormat": "csv",
      "rawLogs": "timestamp,device,src_ip,message\n2026-12-06T23:03:10Z,core-postgres-db,198.51.100.44,\"pgaudit AUDIT: SESSION,14,1,READ,SELECT * FROM customer_pii_master;\""
    }
  ]
}
```

응답: `events[]`(`attackId`, `tacticId`, `capecId`, `cweId`, `matchedBy`, `baseSeverityScore`, `assetRiskScore`, `suppressedAsNoise`, `killChainId`, `reasoningKo` …),
`batchSummary`(건수·활성/억제·장비군·로그 소스 요약), `isBatchKillChain`, `usedFallback`(Gemini 없이 Sigma/로컬 분석 여부).

> 한 번의 요청은 최대 25개 로그 라인을 처리합니다.

### `POST /api/infer-mapping`
공식 매핑이 없는 ATT&CK 기법에 대해 의미적으로 유사한 CAPEC 후보를 추론합니다.

```json
// 요청
{ "techniqueId": "T1098" }
```

```json
// 응답 (예시)
{
  "techniqueId": "T1098",
  "bridgeSummaryKo": "IAM 정책·자격 증명 조작은 권한 남용과 계정 위장으로 이어집니다.",
  "candidates": [
    { "capecId": "CAPEC-122", "capecName": "Privilege Abuse", "confidence": 92, "relatedCweIds": ["CWE-269"], "rationaleKo": "…" }
  ]
}
```

### `POST /api/contact`
문의를 접수하고 관리자 Telegram으로 알림을 전송합니다.

```json
// 요청
{
  "inquiryType": "서비스 오류",
  "name": "홍길동",
  "email": "hong@example.com",
  "title": "로그 업로드 분석 오류",
  "content": "로그 파일 업로드 후 분석 버튼을 누르면 오류가 발생합니다."
}
```

응답: `{ "ok": true, "inquiryId": "INQ-..." }`

- `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` 가 없으면 `503`을 반환합니다.
- 문의 원문은 서버에 저장하지 않고 Telegram 알림으로만 전달합니다.
- 허니팟 필드(`website`)와 IP 기준 rate limit(10분 5회)이 적용됩니다.

### `GET /api/v1/detections/:id`
통합 이벤트 데이터 계약([G7]) — 단일 JSON으로 탐지 이벤트의 점수·XAI·킬체인·온톨로지·라벨링을 반환합니다.
외부 SIEM/BFF/SOAR 연동 및 프론트엔드 BFF 전환의 진입점이며, 필드명은 REST 관례를 따르는 snake_case입니다.

- **인증**: 세션 쿠키(`tg_session`) 필수 — 미인증 시 `401`. `/api` 전체에 `requireAuth()` 게이트가 적용됩니다.
- **테넌트 스코프**: 조회 대상 테넌트는 세션에서 도출됩니다(`tenantIdOf`). 타 테넌트/미존재 ID는
  존재 열거(existence enumeration)를 차단하기 위해 동일하게 `404`를 반환합니다.
- **단일 소스 점수 엔진**: 응답의 `risk`/`xai`는 프론트엔드와 동일한 `eventEnrichment → riskScore → riskExplainer`
  엔진(`DEFAULT_RISK_ENGINE_CONFIG`: K=120, 반감기 6시간, baseScores)으로 산출되어 양쪽 수식이 항상 일치합니다.

```json
// 응답 (예시 — 필드 구조)
{
  "detection_id": "ev-v1-a",
  "tenant_id": "acme",
  "timestamp": "2026-12-29T02:35:10.000Z",
  "source": { "source_type": "WAF", "device_category": "단일 보안장비", "connector_id": null },
  "network": { "src_ip": "203.0.113.10", "dst_ip": "10.0.0.5", "dst_port": 443 },
  "risk": {
    "base_score": 30.0,           // 기본 점수 S_attack
    "confidence": 0.95,           // AI 신뢰도 0~1
    "status_multiplier": 1.0,     // 응답코드 유효성 M_status
    "asset_multiplier": 1.4,      // 자산 중요도 M_asset (0.8~1.5 클램프)
    "time_decay": 0.9885,         // 시간 감쇠 e^(-λΔt), 반감기 6시간
    "final_event_score": 39.44,   // 최종 개별 기여도 E_i (배율 곱)
    "suppressed": false           // 억제 여부(조직 집계 제외)
  },
  "xai": {
    "summary_text": "…",
    "llm_verdict": "자동 판정: 주의(CAUTION) — …",  // 판정 근거 문장(등급은 배지와 동일 소스)
    "raw_payload": "…",          // PII 마스킹 완료 원본
    "highlights": [ { "token": "OR", "score": 0.42, "start": 31, "end": 33 } ],
    "charts": {
      "keyword_importance": { "labels": ["…"], "values": [0.42] },
      "score_factors": { "labels": ["…"], "values": [30.0] }
    }
  },
  "kill_chain": {                 // 성립한 체인이 없으면 null
    "kill_chain_id": "KC-…",
    "title_ko": "…",
    "composite_score": 62.4,
    "severity": "HIGH",
    "stages": [ { "event_id": "…", "tactic_id": "TA0001", "attack_id": "T1190", "capec_id": "CAPEC-66", "timestamp": "…" } ]
  },
  "ontology": {
    "tactic": "초기 침투",
    "technique_id": "T1190",
    "capec_id": "CAPEC-66",
    "cwe_id": "CWE-89",
    "cve_ids": ["CVE-2023-34362"]   // CWE 약점 연결 CVE (지식 DB 기준)
  },
  "labeling": {
    "status": "GOLD",
    "verdict": "…",               // xai.llm_verdict와 동일 산출물
    "rag_similar_count": 1        // 테넌트 내 동일 CWE 이벤트 수(벡터 RAG 프록시)
  }
}
```

| HTTP | 의미 |
| --- | --- |
| 400 | `detection id` 누락/1~128자 초과 |
| 401 | 미인증(세션 쿠키 없음/만료) |
| 404 | 미존재 ID 또는 타 테넌트 ID(존재 열거 차단) |
| 422 | 저장된 페이로드가 AnalyzedEvent 계약 스키마 불일치 |
| 500 | 스토어/엔진 내부 오류 |

> 회귀 테스트: `tests/v1-detections.test.ts`(스키마·401·IDOR·404 고정). 목표 아키텍처(Python/FastAPI+TimescaleDB)
> 이관 시 이 스키마가 Pydantic 계약으로 1:1 매핑되도록 필드명을 고정합니다.

### `GET /api/v1/detections/:id/verdict`
[P3] LLM 판정 근거 폴링 엔드포인트 — 휴리스틱(`source: "heuristic"`)을 즉시 반환하고,
캐시 미스면 백그라운드로 LLM 워커를 트리거한다. 워커가 성공하면 이후 조회는
`source: "worker"` + LLM 산출물을 반환한다(cache-aside, TTL 24h).

```json
// 응답 (워커 완료 후)
{
  "detection_id": "ev-v1-a",
  "source": "worker",
  "verdict": "메타데이터 서비스 SSRF 시도 — 즉시 IP 차단을 권장합니다.",
  "generated_at": "2026-12-29T04:12:33.101Z",
  "worker_pending": false
}
```

워커 거버넌스(`server/services/verdictWorker.ts`):

| 항목 | 값 |
| --- | --- |
| 프로토콜 | OpenAI 호환 `chat/completions`(로컬 LM Studio/Strata 기본) |
| 기본 엔드포인트 | `http://127.0.0.1:1235/v1/chat/completions` (`LLM_VERDICT_ENDPOINT`로 교체) |
| 모델 | `LLM_VERDICT_MODEL` (기본 `threatgraph-verdict`) |
| 타임아웃 | `LLM_VERDICT_TIMEOUT_MS` (기본 8000) |
| 스위치 | `LLM_VERDICT_WORKER_ENABLED=false`로 완전 비활성 |
| 쿼터 | 테넌트 LLM 쿼터(F09) 공유 — 관리자가 끈 테넌트는 스킵 |
| 서킷 브레이커 | 연속 3회 실패 → 60초 스킵(로컬 모델 다운 시 타임아웃 대기 방지) |
| 입력 sanitization | PII 마스킹 원본 앞 400자, `<untrusted_log>` 태그로 지시문 분리, 출력은 코드 펜스 제거·600자 클램프 |

> 캐시/브레이커는 프로세스 메모리다(서버리스 인스턴스 간 미공유) — `llmQuota`와 동일한
> 최선형(best-effort) 가드이며, 엄격한 공유가 필요하면 persistStore/Redis로 이관한다.
> 회귀 테스트: `tests/v1-verdict-worker.test.ts`(루프백 가상 OpenAI 호환 서버).

### `POST /api/v1/soar/execute` [Phase 1]

SOAR 승인 실행 엔드포인트 — AI Copilot의 Recommended Actions가 호출한다.
`requireRole('admin')` + `approved: true` 이중 게이트를 통과해야 실행된다.

```json
// 요청
{
  "action": "block_ip",          // block_ip | isolate_subnet | revoke_credentials | notify_telegram | create_ticket
  "target": "203.0.113.66",      // block_ip: IP/CIDR, isolate_subnet: CIDR 전용(node:net isIP 검증)
  "detectionId": "ev-v1-a",      // 선택 — 근거 탐지 ID(128자 클램프)
  "note": "자동 차단 승인",       // 선택 — 승인 메모(500자 클램프)
  "approved": true                // 필수 — 누락/false/문자열 "true" 모두 400
}
```

```json
// 응답 200
{
  "ok": true,
  "execution": {
    "executionId": "soar-<uuid>",
    "action": "block_ip",
    "target": "203.0.113.66",
    "detectionId": "ev-v1-a",
    "note": "자동 차단 승인",
    "status": "executed",          // executed | failed
    "connectorStatus": "pending",  // pending(커넥터 미배선) | sent | failed — 정직 표기
    "approvedBy": "admin@acme.local",
    "executedAt": "2026-12-29T05:00:00.000Z"
  }
}
```

거버넌스:

| 항목 | 동작 |
| --- | --- |
| 실행 기록 | `audit_logs` 재사용(`action='soar_executed'`, detail에 전체 레코드) — 신규 테이블 없음, 감사 보존정책 자동 적용 |
| 쓰기 보장 | 감사 기록 실패 시 성공 응답하지 않음(500) — 기록 없는 실행 방지 |
| `notify_telegram` | `TELEGRAM_BOT_TOKEN`/`TELEGRAM_CHAT_ID` 실발송. 미설정 503(기록 안 남김), 전송 실패 시 `failed` 기록 + 502 |
| 나머지 4개 액션 | [Phase 2] `SOAR_CONNECTOR_URL` 설정 시 운영자 커넥터 엔드포인트에 반영 위임(2xx → `sent`, 실패 → `failed` + 502). 미설정 시 `status='executed'` + `connectorStatus='pending'` 정직 표기. 벤더별 반영 로직은 운영자 커넥터가 소유 |
| 실행 웹훅 [Phase 2] | 감사 기록 성공 후 `SOAR_WEBHOOK_URL`에 JSON POST 통지(fire-and-forget). https만 허용(루프백 http 예외), 사설/링크 로컬 IP·자격증명 포함 URL 거부. 웹훅 장애가 실행 응답을 바꾸지 않음. 실패 실행(telegram)도 `soar.failed`로 통지 |
| 회귀 테스트 | `tests/v1-soar.test.ts`(401/403/approved 게이트/타깃 검증/테넌트 격리/telegram 503), `tests/soar-webhook.test.ts`(URL 검증·발송·장애 격리) |

### `GET /api/v1/soar/executions` [Phase 1]

SOAR 실행 이력 조회 — 감사 로그(`soar_executed`)를 파싱해 반환한다. 모든 인증 역할 가능(읽기 전용), 테넌트 스코프 강제.

| 쿼리 | 동작 |
| --- | --- |
| `limit` | 1~100 클램핑(기본 20). 비숫자는 기본값 폴백 |

```json
// 응답 200
{ "executions": [ /* SoarExecutionRecord[] — 최신순 */ ] }
```

### `GET /api/v1/pipeline/status` [Phase 1]

6단계 데이터 흐름 상태 — 대시보드 상단 PipelineStatusBar의 데이터 소스.
`ingest → api → storage → visualize → insight → response` 스테이지별 건강도(`ok`/`idle`/`degraded`)와 24h 집계를 반환한다.

```json
// 응답 200
{
  "generatedAt": "2026-12-29T05:00:00.000Z",
  "stages": [
    { "id": "ingest", "health": "ok", "detail": "최근 24시간 SIEM/EDR에서 이벤트 12건 수집", "metric": 12 }
    // ... api / storage / visualize / insight / response
  ],
  "events": { "total": 48, "last24h": 12 },
  "soar": { "total": 3, "last24h": 1 },
  "analysis": {
    "llmEnabled": true, "dailyLimit": 200, "usedToday": 12,
    "cacheSize": 8, "inflight": 0, "breakerOpen": false,
    "requestsAttempted": 20, "requestsSucceeded": 19
  },
  "storageKind": "file"  // 로컬 파일 스토어 | postgres(Neon)
}
```

> 미래 시각 이벤트는 시계 불량 신호로 간주해 24h 창에서 제외된다(오버펄로 방지).
> 회귀 테스트: `tests/v1-soar.test.ts`(6 스테이지 shape + 집계 경계).

### `POST /api/v1/copilot/ask` [Phase 2]

AI Copilot 대화형 질의 — 로컬 LLM(루프백 전용 OpenAI 호환 엔드포인트)에 질문하고
**근거 인용 가드**를 통과한 답변만 반환한다. 실패 시 503 +
`code=COPILOT_LLM_UNAVAILABLE`을 돌려 클라이언트가 결정론적 규칙 엔진
(`answerCopilotQuestion`)으로 폴백한다. 인증은 `/api/*` 전역 게이트 적용.

요청: 질문(≤500자) + 압축 컨텍스트 — 조직 요약(`score/level/eventCount/topAttackType`)·
`totalActive`·근거 이벤트 최대 20건(`id/attackId/attackType/srcIp/dstAssetName/riskScore/timestamp`).
서버는 스키마·길이·범위를 재검증한 사본만 프롬프트에 넣는다(원문 로그 미전송).

```json
// 요청 200
{ "question": "가장 위험한 이벤트는?",
  "context": { "org": { "score": 72, "level": "WARNING", "eventCount": 3, "topAttackType": "SQL Injection" },
               "totalActive": 1,
               "evidence": [ { "id": "evt-1", "attackId": "T1190", "attackType": "SQL Injection",
                               "srcIp": "203.0.113.9", "dstAssetName": "주문 API 게이트웨이",
                               "riskScore": 42.5, "timestamp": "2026-12-29T00:00:00.000Z" } ] } }

// 응답 200
{ "ok": true, "source": "llm", "answer": "근거 [evt-1] 이벤트의 위험도가 높습니다. …",
  "citations": ["evt-1"], "model": "threatgraph-copilot", "generatedAt": "2026-12-29T00:00:00.000Z" }

// 응답 503 (LLM 장애/인용 가드 폐기/쿨다운 — 클라이언트 폴백 신호)
{ "error": "LLM 답변을 생성할 수 없습니다. 결정론적 규칙 엔진으로 폴백하세요.",
  "code": "COPILOT_LLM_UNAVAILABLE" }
```

- 인용 가드: 근거가 있으면 제공 ID 1건 이상 인용 필수, 대괄호 인용 중 목록에 없는
  ID가 있으면 답변 전체 폐기. 테넌트 LLM 쿼터(F09)·연속 실패 시 60초 서킷 브레이커 적용.
- 엔드포인트는 루프백 전용으로 강제한다(`COPILOT_LLM_ENDPOINT`, 기본 LM Studio
  `127.0.0.1:1235`; Strata `8080` 사용 시 `COPILOT_LLM_DISABLE_THINKING=true` 권장).
- 회귀 테스트: `tests/copilot-llm.test.ts`(401/인용 성공·폐기/503 수렴/비루프백 거부/400/클라이언트 분기).

### 사용자 및 권한 관리 (admin 전용) [Docker/better-auth 모드 전용]

설정 화면의 `사용자 및 권한` 탭에서 동작하며, 서버는 better-auth(`DATABASE_URL` 설정
시) 모드에서만 활성화됩니다. 모든 엔드포인트는 세션 인증 + `role === 'admin'` +
테넌트 스코프 SQL(`WHERE "tenantId" = req.auth.tenantId`)로 보호됩니다.
local-dev 모드에서는 503을 반환합니다.

| 메서드·경로 | 설명 | 주요 오류 |
| --- | --- | --- |
| `GET /api/v1/users` | 자기 테넌트 사용자 목록(이름·이메일·역할·상태·비밀번호 변경 필요 여부·마지막 로그인) | 401/403/503 |
| `POST /api/v1/users` | 초대 — `{ name, email, role, password }` 로 계정 생성 + 역할·테넌트 부여 + `passwordChangeRequired=true` 설정. 비밀번호 해싱은 better-auth `signUpEmail`에 위임 | 400(검증)/409(이메일 중복) |
| `PATCH /api/v1/users/:userId/role` | 역할 변경 — `{ role: 'ADMIN'\\|'ANALYST'\\|'VIEWER' }`. 자기 자신 강등·마지막 관리자 강등 차단 | 400/403(자기 강등·최종 관리자)/404 |
| `POST /api/v1/users/:userId/password` | 비밀번호 초기화 — `{ password }` 지정 또는 생략 시 서버 생성(20자, 4문자 클래스 보장)해 `generatedPassword`로 **1회** 반환. 모든 세션 무효화(`revokeUserSessions`) + `passwordChangeRequired=true` 재설정 | 400(10~128자 검증)/404 |
| `DELETE /api/v1/users/:userId` | 사용자 삭제 — 계정·세션은 FK CASCADE로 함께 정리. 자기 자신·마지막 관리자 삭제 차단 | 400/403/404 |

- 초대/초기화된 사용자는 첫 로그인 시 `passwordChangeRequired` 플래그가 true로
  유지되어 화면이 **본인 비밀번호 변경**을 강제 안내합니다. 본인이 `change-password`
  성공 시 서버 훅이 플래그를 해제합니다.
- 모든 변경(초대·역할 변경·비밀번호 초기화·삭제)은 RLS 테넌트 스코프로 감사 로그에
  기록됩니다(`user_invite` / `user_role_change` / `user_password_reset` / `user_delete`).
- 비밀번호 정책: 10~128자(better-auth `minPasswordLength`와 동일). 평문은 저장하지
  않으며, 관리자 초기화 시 반환값도 재조회 불가입니다.
- 회귀 테스트: `tests/user-admin.test.ts`(미인증 401 / analyst·viewer 403 / local-dev 503).

### 오류 응답

| HTTP | 의미 |
| --- | --- |
| 400 | 입력 누락/검증 실패 |
| 401 | 세션 없음/만료 |
| 403 | 역할(RBAC) 권한 없음 또는 금지된 자기 대상 작업 |
| 404 | 리소스 없음(온톨로지에 없는 기법 ID / 테넌트 내 사용자 없음) |
| 409 | 중복 리소스(초대 이메일 중복) |
| 429 | Gemini 요청 한도 또는 문의 접수 rate limit 초과 |
| 500 | 분석 엔진 내부 오류 |
| 502 | Telegram 문의 알림 전송 실패 |
| 503 | 외부 채널 미구성(Telegram / better-auth 사용자 관리) |

> `GEMINI_API_KEY`가 없으면 로그 분석은 Sigma/휴리스틱, 위협 모델링과 ATT&CK↔CAPEC 추론은
> 로컬 온톨로지 폴백으로 응답합니다. 키가 있으면 Gemini 정밀 분석이 우선 사용됩니다.

---

## 7. 로컬 실행

**요구 사항:** Node.js ≥ 20.19, npm

```bash
# 1) 의존성 설치
npm install

# 2) 환경 변수 (.env)
cp .env.example .env
# .env 에 GEMINI_API_KEY 설정

# 3) 개발 서버 (Express + Vite HMR, 기본 포트 3000)
npm run dev

# 4) 프로덕션 빌드 및 실행
npm run build
npm start            # NODE_ENV=production, dist 정적 서빙 + API

# 타입 검사
npm run lint
```

브라우저에서 `http://localhost:3000` 접속.

### 개발/운영 데이터 모드

| 모드 | 실행 | 초기 데이터 |
| --- | --- | --- |
| 개발(Demo) | `npm run dev` | 테스트용 시드 이벤트·배치·로그 소스 + `DEMO DATA` 배지 |
| 운영(Production) | `npm run build && npm start` 또는 Docker Compose | 시드 없음. 업로드/분석된 로그만 표시 |

프로덕션 번들에서는 `INITIAL_EVENTS`, `DEFAULT_LOG_COLLECTORS`, `REALTIME_STREAM_SAMPLES` 등
데모 데이터가 기본 상태로 표시되지 않는다(`import.meta.env.DEV` 분기). 따라서 배포 서비스에는
테스트 로그가 표시되지 않는다.

### 운영 시뮬레이션 (관리자 전용)

프로덕션에서 admin으로 로그인하면 **설정 및 관리** 화면의
`운영 시뮬레이션 (관리자 전용)` 카드로 로컬 데모와 같은 시드 데이터
(이벤트·배치·수집기·사용자/감사 샘플)를 브라우저에만 불러와
수집·분석·대응·지식·설정 전 메뉴를 확인할 수 있다.

- 클라이언트 상태 전용: 시뮬레이션 데이터는 서버에 저장되지 않는다
  (이벤트/라벨 지속성 효과에 `simulationActive` 가드 적용).
- 종료 시 상태를 비우고 저장된 실제 데이터로 다시 불러온다(재수화).
- 시뮬레이션 중에도 SOAR 실행을 승인하면 실제 감사 기록이 남으므로 배너로 경고한다.
- 게이트 판정은 `src/lib/simulationMode.ts`(`canUseSimulation`: 프로덕션 빌드 + admin)

---

## 8. Docker Compose 배포 (로컬)

Vercel 대신 로컬 Docker Compose로 배포합니다. 앱(`server.ts` 단일 프로세스 +
`dist` 정적 서빙)과 로컬 Postgres를 함께 기동하며, 호스트 포트는 다른 로컬
서비스와 충돌하지 않는 루프백 전용 포트를 사용합니다.

| 서비스 | 컨테이너 포트 | 호스트 포트 |
| --- | --- | --- |
| app (`threatgraph-app`) | 3000 | `127.0.0.1:13100` (`APP_HOST_PORT`) |
| db (`threatgraph-db`, Postgres 16) | 5432 | `127.0.0.1:15432` (`DB_HOST_PORT`) |

```bash
# 1) 환경 변수 (.env) — GEMINI_API_KEY, TELEGRAM_* 등 시크릿 설정
cp .env.example .env

# 2) 빌드 및 실행
docker compose up -d --build

# 3) 확인
docker compose ps
curl http://localhost:13100/api/health   # 세션 쿠키와 함께 호출 (미인증 시 401)
```

브라우저에서 `http://localhost:13100` 접속. 종료는 `docker compose down`,
데이터까지 초기화하려면 `docker compose down -v`를 실행합니다.

> **동작 방식**
> - 앱 진입점(`docker/entrypoint.sh`)이 관리자 계정으로 마이그레이션을 적용한 뒤
>   앱 전용 계정 `tg_app`(테이블 비소유자·비슈퍼유저)에 권한을 부여하고, 앱은
>   그 계정으로 접속해 FORCE RLS 테넌트 격리가 실제로 강제됩니다.
> - Docker 환경에서는 `.env`의 Neon `DATABASE_URL`을 사용하지 않고 로컬
>   Postgres를 사용하며, `BETTER_AUTH_URL`은 `https://soc.certlab.work`를 기본값으로
>   하고 로컬 `http://localhost:13100`도 신뢰 오리진에 포함합니다 (`TG_BETTER_AUTH_URL`로 교체 가능).
> - 호스트 LM Studio(`1235`)/Strata(`8080`) LLM은 `host.docker.internal`로 연결합니다.
> - `GEMINI_API_KEY`는 서버 측 환경 변수로만 사용되며 클라이언트 번들에 포함되지 않습니다.

---

## 9. 환경 변수

| 이름 | 필수 | 기본값 | 설명 |
| --- | --- | --- | --- |
| `GEMINI_API_KEY` | ⬜ | — | Gemini API 키. 있으면 AI 정밀 분석, 없으면 로컬 온톨로지/Sigma 폴백 |
| `GEMINI_MODEL` | ⬜ | `gemini-4-hydrogen` | 사용할 Gemini 모델 ID |
| `TELEGRAM_BOT_TOKEN` | ⬜ | — | 문의 알림용 Telegram Bot API 토큰 (**서버 전용**) |
| `TELEGRAM_CHAT_ID` | ⬜ | — | 문의 알림을 받을 관리자 Telegram chat ID |
| `SOAR_WEBHOOK_URL` | ⬜ | — | [Phase 2] SOAR 실행/실패 웹훅 수신처 (https, 루프백 http 예외). 미설정 시 통지 없음 |
| `SOAR_WEBHOOK_TIMEOUT_MS` | ⬜ | `5000` | SOAR 웹훅 전송 타임아웃(ms) |
| `SOAR_CONNECTOR_URL` | ⬜ | — | [Phase 2] SOAR 실커넥터 엔드포인트 (https, 루프백 http 예외). 설정 시 notify_telegram 외 액션 반영을 위임. 미설정이면 pending 표기 |
| `SOAR_CONNECTOR_TOKEN` / `SOAR_CONNECTOR_TIMEOUT_MS` | ⬜ | — / `5000` | 커넥터 Bearer 토큰(선택) / 타임아웃(ms) |
| `COPILOT_LLM_ENDPOINT` | ⬜ | `http://127.0.0.1:1235/v1/chat/completions` | [Phase 2] Copilot LLM 엔드포인트 — **루프백 전용 강제**, 비루프백 거부 |
| `COPILOT_LLM_MODEL` / `COPILOT_LLM_TIMEOUT_MS` | ⬜ | `threatgraph-copilot` / `20000` | Copilot LLM 모델 ID / 타임아웃(ms) |
| `COPILOT_LLM_DISABLE_THINKING` / `LLM_VERDICT_DISABLE_THINKING` | ⬜ | `false` | 추론 모델(Strata 등) thinking-off 게이트. `true`일 때만 `enable_thinking=false` 전송 |
| `PORT` | ⬜ | `3000` | 로컬 서버 포트 |
| `NODE_ENV` | ⬜ | — | `production`이면 dist 정적 서빙, 아니면 Vite 미들웨어 |

---

## 10. 보안 설계 원칙

| 영역 | 적용 내용 |
| --- | --- |
| 시크릿 관리 | API 키는 서버 런타임 환경 변수로만 접근, 프론트엔드 번들에 미포함 |
| 입력 검증 | JSON body 2MB 제한, 필수 입력 검증, 로그 라인 최대 25건 처리, 문의 폼 서버 검증·rate limit·허니팟 |
| 최소 권한 | 로그 분석은 읽기 전용 분류, DB/시스템 명령 실행 없음 |
| 데이터 최소화 | 로그는 요청 처리 중에만 사용하며 서버에 영속 저장하지 않음 (인메모리 데모 구조) |
| 문의 데이터 | 이름·이메일·문의 내용은 Telegram 관리자 알림으로만 전송하고 서버에 저장하지 않음 |
| 공급망 | lockfile 고정, `npm audit` 0 취약점 기준 유지 |
| 프롬프트 격리 | 로그 원문은 JSON 스키마로 구조화된 출력만 강제하는 분석 프롬프트 내 데이터로 전달 |

### 운영(멀티테넌시) 전환 시 추가 필요 사항

- ~~사용자 인증/인가~~ — better-auth 세션 + RBAC(admin/analyst/viewer) + 테넌트 스코프로 1차 적용됨. OIDC SSO는 여지
- ~~테넌트별 데이터 격리 및 감사 로그~~ — FORCE RLS + 감사 로그 적용됨
- 로그 저장소(예: ClickHouse / S3 + OpenSearch)와 보존 정책
- 비밀 관리(KMS/Vault), 전송·저장 암호화
- API 요청 속도 제한 및 비용 가드레일

---

## 11. 정답셋 평가 하네스

오탐률·미탐률을 결정론적으로 측정하는 평가 파이프라인이다. 외부 LLM 없이
**엔진의 Sigma/휴리스틱 패턴 테이블을 그대로 재사용**하므로 결과가 재현 가능하다.

### 구성

| 요소 | 경로 | 설명 |
| --- | --- | --- |
| 정답셋 | `eval/ground-truth.jsonl` | 공격 259 / 정상 204 = 463엔트리 (id·format·rawLog·label·expectedAttackId·acceptableAttackIds·sigmaRuleId) |
| 생성기 | `npm run gt:generate` | 시드 49엔트리 유지 + 26개 패밀리로 414건 결정론적 생성. 엔진 패턴과 동일 테이블로 자기검증(의도≠예측이면 미쓰기), 멱등(2회 실행 동일 출력) |
| 평가 하네스 | `npm run eval` | 고립 spawn 서버(포트 3212·DATABASE_URL 빈값 선점·GEMINI 키 제거·임시 DEV_DATA_DIR)에서 엔트리당 1콜 `POST /api/analyze-logs` → 결정론적 판정 비교 |
| 무결성 테스트 | `tests/ground-truth.test.ts` | 스키마·건수(각 200+)·id/rawLog 고유성·maskPIIStrict 통과·엔진 미러 판정·sigmaRuleId 메타데이터 일치 (5건) |
| 베이스라인 | `reports/eval/baseline-2026-12-29-expanded.json` | 463엔트리 전수 TP 259/TN 204, 오답 0, 원문 드리프트 0 |

### 측정 지표

탐지 재현율(recall)·기법 정확도·미탐률(miss rate)·오탐률(false positive rate)·
정밀도(precision)·엄격 정확도. 현재 베이스라인 전 지표 1(100%)·오류 0.

### 한계

- 생성셋은 규칙 파생이므로 파이프라인 정상성(순서 우선순위·회귀 가드) 검증용이다.
  실전 오탐·미탐 측정은 실로그 기반 후속 워크스트림에서 진행.
- rate limit: 기본 `API_RATE_LIMIT_MAX=200`/60s이 463엔트리 연속 호출을 막으므로
  `API_RATE_LIMIT_MAX=5000 npm run eval`로 실행한다(로컬 spawn 서버 전용).
- 실로그 진성 측정: 실환경 로그를 같은 JSONL 스키마(`id/format/rawLog/label/expectedAttackId/acceptableAttackIds`)로 라벨링해 두면
  `API_RATE_LIMIT_MAX=5000 npm run eval -- --ground-truth <파일 경로>`로 그대로 측정한다(임의 파일 경로 실측 검증 완료). 실로그 확보가 선행 조건이다.

---

## 12. 로드맵

- [ ] 실시간 스트림 수집 커넥터 (Kafka / Kinesis / Pub/Sub)
- [ ] Sigma 룰 자동 생성·튜닝 및 룰 저장소
- [ ] STIX/TAXII 서버 연동 및 지식 그래프 영속화
- [ ] 멀티테넌시 · RBAC · 감사 로그
- [ ] 인시던트 대응 플레이북(SOAR) 연계
- [ ] 리포트 내보내기 (PDF / Markdown)

---

## 13. 라이선스

내부/비공개 프로젝트 (`private: true`). 별도 라이선스 정책은 저장소 소유자와 협의.
