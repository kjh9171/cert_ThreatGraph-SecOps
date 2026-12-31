# ThreatGraph SecOps

> MITRE ATT&CK · CAPEC 온톨로지 기반 **위협 모델링 → 로그 수집·탐지 → 킬체인 상관분석 → 이중 승인 SOAR 대응**까지 이어지는 End-to-End 보안 관제 SaaS

이기종 보안 로그(에이전트리스)를 수집해 ATT&CK 전술·기법으로 정규화하고, 동일 공격자의 전술 연쇄를 인시던트로 자동 승격하며, 위협 모델링 결과를 CI/CD 게이트로 연결하고, 위험한 대응 액션은 4-eyes(이중 승인)로만 실행하는 단일 프로세스 웹 애플리케이션입니다.

---

## 1. 기술 스택

| 레이어 | 기술 | 비고 |
| --- | --- | --- |
| 프론트엔드 | React 19 + TypeScript + Vite 8 | SPA, Tailwind CSS 4, `lucide-react`/`motion` |
| 백엔드 | Express 4 (Node.js ≥ 20.19) | `server.ts` 단일 프로세스 — API + 정적 서빙 |
| 데이터베이스 | PostgreSQL 16 | **ORM 없음** — 원시 SQL + 파라미터 바인딩, JSONB 페이로드, RLS 멀티테넌시 |
| 인증 | better-auth 1.7 | 이메일/비밀번호 + 쿠키 세션 + admin 플러그인 (운영 모드) |
| LLM | 로컬 LM Studio (루프백 전용) | Copilot/판정/이상도 점수 — 외부 클라우드 라우팅 금지 |
| 테스트 | `node:test` + tsx | 프로세스 내 임시 포트 Express 앱 대상 (200건+ 스위트) |
| 배포 | Docker Compose | 앱 + Postgres 16, 루프백 바인딩 (`127.0.0.1:13100` / `15432`) |

> **의도적 미도입**: Prisma(ORM), Neo4j, Recharts — `persistStore` 추상화와 결정론적 그래프/자체 SVG 차트로 충분하며, 도입 발동 기준은 [`docs/roadmap.md`](docs/roadmap.md)에 명시되어 있습니다.

---

## 2. 아키텍처

### 2.1 단일 프로세스 구조

```
┌───────────────────────────── Docker Compose ──────────────────────────────┐
│                                                                           │
│  ┌────────────── app 컨테이너 (node:22) ──────────────┐   ┌── db 컨테이너 ─┐ │
│  │  server.ts (Express, PORT=3000)                   │   │  PostgreSQL 16 │ │
│  │   ├─ /api/**  REST API (requireAuth 게이트)       │──▶│  RLS FORCE     │ │
│  │   ├─ /api/v1/ingest/webhook (X-API-Key 공개 경로) │   │  tg_app 역할만 │ │
│  │   └─ dist/**  Vite 프로덕션 번들 정적 서빙        │   │  접속 (비소유자)│ │
│  └──────────────────────┬────────────────────────────┘   └────────────────┘ │
│                         │ 호스트 루프백 노출만 허용                          │
└─────────────────────────┼───────────────────────────────────────────────────┘
                          ▼
        http://localhost:13100 (앱)   127.0.0.1:15432 (DB)
                          ▲
   로컬 LLM (LM Studio 1235) — host.docker.internal 경유, 루프백 전용
```

- **엔트리**: `server.ts` — dev에서는 Vite 미들웨어(HMR)를, prod에서는 `dist` 정적 서빙을 붙입니다.
- **부팅 순서** (`docker/entrypoint.sh`): 슈퍼유저 `tg_admin`으로 마이그레이션 → `tg_app` 권한 부여 → 앱은 **비소유자 역할 `tg_app`**으로 기동. RLS는 소유자/슈퍼유저에게 무력화되므로 이 순서는 변경 불가.
- **라우트**: 모든 REST 엔드포인트는 `server/app.ts`(약 4,400줄)에 인라인 정의됩니다 (`server/routes/` 디렉터리 없음).

### 2.2 6단계 통합 보안 파이프라인

| 단계 | 기능 | 구현 위치 |
| --- | --- | --- |
| 01 수집·탐지 | 에이전트리스 웹훅 인제스트 — 9종 포맷 파싱(CEF/LEEF/JSON·NDJSON/GELF/Syslog/CLF/WELF/KV/CSV) + 결정론적 룰(Sigma/임계치) × LLM 이상 점수 하이브리드(`0.6×rule + 0.4×anomaly`) | `server/ingestion/`, `server/detection/` |
| 02 킬체인 승격 | 동일 `tenantId`+`srcIp`, 30분 슬라이딩 윈도우 내 **서로 다른 전술 2개 이상** 감지 시 Incident 자동 승격(`riskScore = min(100, max × 1.25)`), 단일 전술 노이즈는 억제 | `server/detection/killChainCorrelator.ts` |
| 03 5단계 체인 | `출발지 IP → 대상 자산 → 사용자 계정 → ATT&CK 기법 → CWE 취약점` 경로 시각화 | `GET /api/v1/ontology/chain/:eventId`, `LogAnalysisView` |
| 04 온톨로지 | ATT&CK ↔ CAPEC ↔ CWE ↔ CVE ↔ STIX 2.1 관계 통합 조회 (ATT&CK v20.2 공식 카탈로그 생성물 내장) | `GET /api/v1/ontology/trace`, `src/data/generated/` |
| 05 보안 게이트 | 위협 모델링 결과(기술 스택 + CWE 목록)에서 Sigma/SAST 검증 규칙 자동 도출 및 `PASS`/`FAIL` 판정 | `POST /api/v1/threat-modeling/gate` |
| 06 이중 승인 SOAR | `PENDING_L1 → 1차 승인(analyst/admin/responder) → PENDING_L2 → 2차 승인(admin/responder, **1차 승인자와 동일인 403**) → EXECUTED` + 감사 로그 | `server/app.ts` SOAR 라우트, `SoarApprovalModal` |

인제스트 웹훅 인증은 세션 대신 `X-API-Key` 원문의 SHA-256 해시로 `INGEST_API_KEYS`({sha256hex → tenantId})를 역조회하는 방식이며, 전역 레이트리밋(200req/60s/IP)에서 제외된 유일한 공개 POST 경로입니다.

### 2.3 인증 이원화

| 모드 | 조건 | 동작 |
| --- | --- | --- |
| **better-auth (운영)** | `DATABASE_URL` 설정 | Postgres 영속 사용자 + 쿠키 세션 + admin 플러그인. 운영에서는 `AUTH_SECRET`(32자 이상) 없으면 기동 중단(fail-closed) |
| **local-dev (개발)** | `DATABASE_URL` 없음 | HMAC 서명 데모 쿠키. 계정 규약 `{role}@{tenant}.local`(예: `admin@acme.local`), 비밀번호는 `LOCAL_DEV_PASSWORD`(기본 `ThreatGraph!Dev`) |

보호된 API는 전역 `requireAuth()` 미들웨어가 통과하며, 관리자 기능은 `requireRole('admin')` 등이 추가됩니다. 역할·테넌트는 항상 **검증된 세션/유저 레코드**에서만 도출하고 `x-tenant-id` 헤더는 신뢰하지 않습니다.

### 2.4 데이터 영속화 규약

- 스키마 단일 소스: `server/db/schema.sql` (마이그레이션은 entrypoint가 자동 적용)
- 쿼리: `server/db/persistStore.ts`의 원시 SQL + 파라미터 바인딩만 사용
- **신규 도메인 테이블을 만들지 않고 `audit_logs` 재사용**: action prefix로 도메인 구분
  (`kill_chain_incident` / `soar_request` / `soar_executed`), 상태 머신은 append-only + version bump
- 모든 앱 쿼리는 `WHERE "tenantId" = req.auth.tenantId`로 테넌트 격리 + DB 단에서 RLS FORCE

---

## 3. 디렉터리 구조

```
├── server.ts                  # Express 엔트리 (dev: Vite 미들웨어 / prod: dist 정적)
├── server/
│   ├── app.ts                 # 모든 REST 라우트 + 미들웨어 (인라인)
│   ├── auth.ts                # better-auth / local-dev 이원 인증
│   ├── authMiddleware.ts      # requireAuth / requireRole / tenantIdOf
│   ├── db/                    # schema.sql, migrate.ts, persistStore.ts (원시 SQL)
│   ├── detection/             # 결정론 룰 엔진, LLM 이상도, 하이브리드 스코어, 킬체인 상관
│   ├── ingestion/             # 인제스트 웹훅 라우터, 파이프라인, 큐 어댑터
│   ├── parser/                # 9종 로그 포맷 파서
│   ├── services/              # Copilot LLM, SOAR 커넥터/웹훅, 트리아지, 텔레그램 등
│   └── utils/                 # LLM 검증/쿼터, PII 마스커
├── src/                       # React 19 SPA
│   ├── App.tsx                # 섹션 라우팅 + 상태 오케스트레이션
│   ├── components/            # 대시보드, 킬체인 뷰, SOAR 승인 모달, 파이프라인 상태 바 등
│   ├── lib/                   # API 클라이언트, 리스크 엔진, 킬체인, SOAR 클라이언트
│   ├── data/generated/        # ATT&CK 카탈로그 (npm run sync:attack 산출물 — 수동 수정 금지)
│   └── types/                 # 공유 타입 (security.ts, attackCatalog.ts)
├── tests/                     # node:test 스위트 (프로세스 내 임시 포트)
├── scripts/                   # 카탈로그 sync/검증, 백테스트, 9종 포맷 라이브 검증 등
├── docker/                    # entrypoint.sh(마이그레이션→권한부여→기동), 역할 부여 스크립트
├── docker-compose.yml         # 앱(13100) + Postgres 16(15432), 루프백 전용
├── docs/                      # roadmap.md, runbooks/, spikes/
├── eval/                      # 그라운드 트루드 데이터셋 (백테스트 하네스용)
├── sample_logs/               # 9종 포맷 샘플 페이로드
└── custom_security_kb/        # 독립 Python 지식 엔진 (본 앱 빌드에 미포함)
```

---

## 4. 시작하기

### 요구 사항

- Node.js ≥ 20.19 (CI는 22 LTS 고정)
- Docker Desktop (컨테이너 배포 시)
- 로컬 LLM: LM Studio `localhost:1235` (Copilot/정밀 분석 사용 시)

### 로컬 개발 (DB 없이)

```bash
npm install
npm run dev        # http://localhost:3000 — DATABASE_URL 없으면 local-dev 인증 모드
```

local-dev 모드 데모 계정: `admin@{tenant}.local` / `analyst@{tenant}.local` / `viewer@{tenant}.local`
(비밀번호 기본값 `ThreatGraph!Dev`, `LOCAL_DEV_PASSWORD`로 변경).

### Docker Compose 배포 (권장)

```bash
cp .env.example .env   # 시크릿 입력 (AUTH_SECRET 등)
docker compose up -d --build
# 앱: http://localhost:13100   DB: 127.0.0.1:15432
```

- 첫 기동 시 entrypoint가 마이그레이션 + 역할 부여 + 앱 기동을 순서대로 수행합니다.
- `BETTER_AUTH_URL` 기본값은 `https://soc.certlab.work`(Cloudflare Tunnel 경유)이며
  `http://localhost:13100`이 신뢰 오리진에 포함됩니다. 로컬 전용이면
  `TG_BETTER_AUTH_URL=http://localhost:13100`로 오버라이드하세요.
- 데이터 초기화: `docker compose down -v` (**볼륨 삭제 — 파괴적**).

---

## 5. 개발 명령어

| 작업 | 명령 |
| --- | --- |
| 타입 검사 | `npm run lint` (= `tsc --noEmit`, ESLint 아님) |
| 테스트 전체 | `npm test` (`node --import tsx --test tests/*.test.ts`) |
| 테스트 단일 파일 | `node --import tsx --test tests/<파일>.test.ts` |
| 프로덕션 빌드 | `npm run build` (Vite) |
| ATT&CK 카탈로그 생성/검증 | `npm run sync:attack` / `npm run check:attack` |
| 백테스트/평가 | `npm run eval`, `npm run backtest:p2`, `npm run gt:generate` |
| 9종 포맷 라이브 검증 | `node --env-file=.env --import tsx scripts/test-9formats.ts` (기동 중인 앱 대상) |
| Docker 재빌드·기동 | `docker compose up -d --build` |
| 앱 로그 / DB 콘솔 | `docker compose logs app --tail 50` / `docker compose exec db psql -U tg_admin -d threatgraph` |

**커밋 전 검증 세트**: `npm run lint` → `npm test` → `npm run check:attack` → `npm run build` → (배포 변경 시) `docker compose up -d --build` → `curl http://localhost:13100/api/health` 200 확인.

> 서버reachable 그래프의 상대 import는 **확장자(`.ts`) 필수**입니다 — tsx는 없어도 동작하지만 `tests/p6-serverless-esm.test.ts`가 BFS로 강제합니다.

---

## 6. 환경 변수

`.env.example`이 전체 키의 단일 참고 자료입니다(시크릿은 `.env`에만 존재, 커밋 금지). 핵심 그룹:

| 그룹 | 키 | 용도 |
| --- | --- | --- |
| 인증·DB | `DATABASE_URL`, `AUTH_SECRET`, `BETTER_AUTH_URL`, `BETTER_AUTH_TRUSTED_ORIGINS` | better-auth 운영 모드 + RLS 지속성 (없으면 local-dev) |
| 인제스트 | `INGEST_API_KEYS`, `INGEST_RATE_LIMIT_PER_MIN`, `REDIS_URL` | 웹훅 API 키(SHA-256 맵), 큐 백엔드 |
| LLM | `COPILOT_LLM_ENDPOINT`/`MODEL`, `LLM_VERDICT_*`, `LLM_ANOMALY_*`, `GEMINI_API_KEY` | 루프백 LLM 기본 (LM Studio 1235). Gemini는 선택 정밀 모드 |
| SOAR·알림 | `SOAR_WEBHOOK_URL`, `SOAR_CONNECTOR_URL`/`TOKEN`, `TELEGRAM_BOT_TOKEN`/`CHAT_ID` | 대응 웹훅/커넥터/텔레그램 알림 |
| 자율 응답 | `AGENT_AUTO_*` | P2 제한적 자율 실행 (킬스위치·예산, 기본 off) |
| 레이트리밋 | `API_RATE_LIMIT_MAX`/`WINDOW_MS`, `UPSTASH_REDIS_*` | 전역 API 게이트 (기본 200req/60s) |
| compose | `TG_DB_*`, `APP_HOST_PORT`, `DB_HOST_PORT`, `TG_BETTER_AUTH_URL` | 컨테이너 조립 파라미터 |

---

## 7. 테스트 & CI

- 테스트는 모두 **프로세스 내 `127.0.0.1` 임시 포트 Express 앱**으로 호출합니다 — 운영 서버에 대한 테스트 금지(수동 curl 스모크는 사용자 요청 시 별도).
- local-dev 인증 테스트는 파일 상단에서 `delete process.env.DATABASE_URL`로 모드를 고정하고, `tests/testAuth.ts` 헬퍼를 사용합니다.
- 신규 API 추가 시 401/403/모드 503 게이트 테스트를 같은 파일 패턴으로 추가합니다.
- CI(`.github/workflows/ci.yml`, Node 22): `npm ci` → `tsc --noEmit` → `npm test` → `npm run build` → `npm run check:attack`.

---

## 8. 보안 모델

| 원칙 | 구현 |
| --- | --- |
| 멀티테넌시 격리 | 앱 쿼리 전체 `tenantId` 스코프 + Postgres RLS FORCE (앱은 비소유자 `tg_app` 역할로만 접속) |
| 입력 검증 | 외부 입력(HTTP/웹훅/LLM 응답)은 경계에서 스키마 검증 (`server/utils/llmValidation.ts` 패턴) |
| SQL 인젝션 | 파라미터 바인딩만 — 문자열 결합 금지 |
| XSS | 원본 로그는 `SafePayloadViewer`(텍스트 노드 분할)로만 렌더, `dangerouslySetInnerHTML` 금지 |
| 시크릿 | `.env`(gitignore) 전용, 로그/응답 노출 금지, 운영 `AUTH_SECRET` fail-closed |
| RBAC | 관리자 엔드포인트는 `requireAuth` + `requireRole` + tenant 스코프 3종 세트 필수 |
| 4-eyes | SOAR 2차 승인은 1차 승인자와 다른 사람만 가능 (동일인 403) |
| LLM 격리 | Copilot/판정 LLM은 루프백 전용 — 외부 클라우드 엔드포인트 라우팅 금지 |
| PII | JWT/RRN/이메일/전화번호 마스킹 (`server/utils/piiMasker.ts`) |

---

## 9. 관련 문서

| 문서 | 내용 |
| --- | --- |
| [`AGENTS.md`](AGENTS.md) | 에이전트/개발자용 저장소 규칙 (명령어, 아키텍처 함정, 테스트 규약, 보안 체크리스트) |
| [`docs/roadmap.md`](docs/roadmap.md) | 완료 매트릭스·미도입 인프라 발동 기준·에이전트 로드맵 (PM 상태 문서) |
| [`docs/runbooks/`](docs/runbooks) | 자동 응답 게이트 운영, 실로그 그라운드 트루드 라벨링 런북 |
| [`docs/spikes/`](docs/spikes) | 기술 스파이크 리서치 (예: TimescaleDB) |
| [`.env.example`](.env.example) | 환경 변수 키 카탈로그 |