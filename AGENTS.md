# AGENTS.md — ThreatGraph SecOps

이 저장소에서 작업하는 에이전트(또는 개발자)를 위한 프로젝트 규칙 모음.
전역 규칙(보안 원칙, 코드 생성 원칙 등)은 `~/.config/opencode/AGENTS.md`가 우선한다.

## 프로젝트 한 줄 요약

ATT&CK 기반 SecOps 관제 SPA(React 19 + Express)를 **로컬 Docker Compose**(앱 + Postgres 16,
루프백 포트 `127.0.0.1:13100` / `127.0.0.1:15432`)로 배포한다. Vercel 배포는 제거됨
(`vercel.json`, `api/index.ts` 삭제 — 되살리지 말 것).

**ORM 미사용(Prisma 도입 금지)**: 스키마는 `server/db/schema.sql` 단일 소스, 모든 쿼리는
`server/db/persistStore.ts`의 원시 SQL + 파라미터 바인딩. 외부 지시서에 `prisma/schema.prisma`
확대가 언급돼도 이 저장소엔 해당 없음 — 도입 발동 기준은 `docs/roadmap.md` 참조.

## 명령어

| 작업 | 명령 |
| --- | --- |
| 타입 검사 | `npm run lint` (별칭이지만 `tsc --noEmit` 실행) |
| 테스트 전체 | `npm test` (`node --import tsx --test tests/*.test.ts`) |
| 테스트 단일 | `node --import tsx --test tests/<파일>.test.ts` |
| 개발 서버 | `npm run dev` (`tsx server.ts` + Vite 미들웨어 HMR. 인증 모드는 `DATABASE_URL` 유무로 결정 — 없으면 local-dev) |
| 프로덕션 빌드 | `npm run build` |
| Docker 재빌드·기동 | `docker compose up -d --build` |
| Docker 상태·로그 | `docker compose ps` / `docker compose logs app --tail 50` |
| DB 콘솔 | `docker compose exec db psql -U tg_admin -d threatgraph` |
| ATT&CK 카탈로그 | `npm run sync:attack`(생성) / `npm run check:attack`(검증 — CI도 실행) |
| 평가/백테스트 | `npm run eval`, `npm run backtest:p2`, `npm run gt:generate` |
| 9종 포맷 라이브 검증 | `node --env-file=.env --import tsx scripts/test-9formats.ts` (기동 중인 앱 필요) |

## 아키텍처 핵심

- **엔트리**: `server.ts`(Express) — dev는 Vite 미들웨어, prod는 `dist` 정적 서빙.
  Docker ENTRYPOINT는 `docker/entrypoint.sh`.
- **마이그레이션 순서**: entrypoint가 슈퍼유저 `tg_admin`으로 마이그레이션 →
  `docker/grant-app-role.mjs`로 비소유자·비슈퍼유저 `tg_app`에 권한 부여 → 앱은
  `tg_app`으로 기동. **RLS는 소유자/슈퍼유저에게 무력화되므로 이 순서를 바꾸지 말 것.**
- **테넌트 스코프**: 앱 쿼리는 항상 `WHERE "tenantId" = req.auth.tenantId`
  (`tenantIdOf(req)`). 감사 로그는 `persistStore.writeAudit(tenantId, ...)` 경유(FORCE RLS).
- **인증**: better-auth(`server/auth.ts`). `DATABASE_URL` 있으면 prod 모드(쿠키 세션 +
  admin 플러그인), 없으면 local-dev 모드(HMAC 데모 쿠키, `{role}@{tenant}.local`).
  보호 API는 전역 `requireAuth()` + 필요 시 `requireRole('admin')`.
- **임포트 규칙**: 서버reachable 그래프의 상대 import는 **확장자 필수**
  (`./server/app.ts`). `tests/p6-serverless-esm.test.ts`가 `server.ts`부터 BFS로 강제한다.
  tsx는 확장자 없어도 돌아가므로 tsc만으로는 못 잡는다.
- **LLM 라우팅**: Copilot/판정 LLM은 루프백 전용(`127.0.0.1:1235` LM Studio,
  `host.docker.internal` 허용 목록은 `server/services/copilotLlm.ts`·`soarWebhook.ts`).
  외부 LLM 클라우드 엔드포인트로 라우팅 금지. `GEMINI_API_KEY`는 위협 모델링/로그 분석
  정밀 모드 전용 선택 기능이며 실패 시 Sigma+로컬 휴리스틱 폴백.
- **라우트 위치**: API 라우트는 `server/routes/` 같은 별도 디렉터리가 **없고 전부
  `server/app.ts`(약 4,400줄)에 인라인**으로 정의된다. 신규 엔드포인트 추가도 동일 파일.
- **생성 파일**: `src/data/generated/attackCatalog.ts`·`attackCatalogMeta.ts`는
  `npm run sync:attack` 산출물 — **직접 수정 금지** (MITRE ATT&CK v20.2 STIX 번들 변환).
- **audit_logs 재사용 패턴**: 신규 도메인 테이블을 만들지 않고 `audit_logs`에 action
  prefix로 영속화한다 — 킬체인 인시던트 `kill_chain_incident`, SOAR 요청 `soar_request`,
  SOAR 실행 `soar_executed`. 상태 머신은 append-only + version bump, `loadAudit`는
  최신순 정렬이라 **같은 id의 첫 행이 최신 상태**.
- **인제스트 웹훅 인증**: `POST /api/v1/ingest/webhook`은 세션 인증 대신
  `X-API-Key` 원문을 SHA-256 해시 후 `INGEST_API_KEYS`({sha256hex: tenantId}) 역조회.
  전역 레이트리밋(200req/60s/IP)에서 제외된 유일한 공개 POST 경로.
- **better-auth 레이트리밋**: 로컬 직접 접근(X-Forwarded-For 부재)에서는 클라이언트 IP를
  못 읽어 경로당 공유 버킷(기본 3req/10s)으로 폴백한다. `server/auth.ts`의
  `relaxAuthLimitWhenNoForwardedIp`이 XFF 부재일 때만 sign-in/sign-up 등 10req/60s로
  완화 — 터널 경유 트래픽의 엄격 기본값을 건드리지 말 것. 로그의 "shared per-path
  bucket" WARN은 로컬 접근에서 정상이다.
- **프론트 실행 모드**: `DEMO_MODE = import.meta.env.DEV` — dev 빌드에서만 시드 데이터가
  보인다. 실데이터 E2E 검증은 반드시 Docker 프로덕션 빌드에서 수행한다.

## 통합 파이프라인 규칙 (6단계 관제 — 바꾸기 전 반드시 확인)

- **킬체인 승격** (`server/detection/killChainCorrelator.ts`, 훅: `server/ingestion/pipeline.ts`):
  동일 `tenantId`+`srcIp`, 30분 슬라이딩 윈도우, `uniqueTactics >= 2` → Incident 승격.
  riskScore = `Math.min(100, Math.round(maxAssetRiskScore * 1.25))`. 단일 전술은 억제
  (알림 피로 방지) — 임계값·윈도우를 임의 조정하지 말 것. 테넌트별 프로세스 내
  promise-chain 직렬화로 동시 승격 경쟁을 막는다.
- **SOAR 4-eyes 상태 머신**: `PENDING_L1 → (approve-l1: analyst/admin/responder) →
  PENDING_L2 → (approve-l2: admin/responder, firstApproverId와 동일인이면 403) →
  EXECUTED`. 반려는 PENDING 상태에서만. 실행 실패 시 PENDING_L2 유지(재시도 가능).
  액션은 `SOAR_ALLOWED_ACTIONS` 허용목록(block_ip/isolate_subnet/revoke_credentials/
  notify_telegram/create_ticket)만.
- **온톨로지**: `GET /api/v1/ontology/trace`, `GET /api/v1/ontology/chain/:eventId`
  (srcIp→자산→사용자→ATT&CK→CWE 5단계 + CAPEC/CVE/STIX 2.1). 타 테넌트 이벤트는
  404를 반환(IDOR 방지) — 403이 아니라 404로 응답하니 테스트도 이렇게 작성.
- **DevSecOps 게이트**: `POST /api/v1/threat-modeling/gate` — techStack+CWE 목록 입력,
  갭 없으면 PASS. `GET /api/v1/pipeline/status`는 프론트 상태 바의 단일 소스.
- **위험도 결합**: `combinedScore = clamp(0.6×ruleScore + 0.4×anomalyScore, 0, 1)`
  (`server/detection/hybridScorer.ts`) — 가중치 변경은 테스트 동반.

## 사용자 관리 규칙 (admin 전용 API)

- 엔드포인트: `/api/v1/users` (GET·POST), `/:userId/role` (PATCH),
  `/:userId/password` (POST), `/:userId` (DELETE) — `server/app.ts`.
- better-auth 모드 전용(local-dev는 503). 평문 비밀번호 저장 금지 — 생성은
  `auth.api.signUpEmail`, 초기화는 `setUserPassword` + `revokeUserSessions` 위임.
  단, InferAPI 타입에 admin 플러그인 메서드가 없으므로 `UserAdminAuthApi` 캐스팅 사용.
- `passwordChangeRequired`는 서버 소유 필드(input:false). 초대·초기화 시 true,
  본인 change-password 성공 시 `databaseHooks.account.update.after`가 해제.
- 금지 가드: 자기 역할 변경/자기 삭제, 마지막 관리자 강등/삭제, 이메일 중복(409).
  비밀번호 10~128자(better-auth minPasswordLength와 동일).

## 테스트 규약

- 모든 테스트는 프로세스 내 `127.0.0.1` 임시 포트 Express 앱으로만 호출한다.
  **운영 서버(soc.certlab.work, localhost:13100)에 대한 테스트 금지.**
  (수동 curl 스모크는 별도 — 사용자가 요청한 경우에만 배포 인스턴스 대상.)
- local-dev 인증 테스트는 파일 상단에서 `delete process.env.DATABASE_URL`로 모드를 고정한다.
- 세션 헬퍼는 `tests/testAuth.ts`(`signInDev`/`authHeaders`/`useTempDataDir`) 사용.
- 신규 API 추가 시 게이트 테스트(401/403/모드 503)를 같은 파일 패턴으로 추가.
- 프로덕션 better-auth 세션 경로는 단위 테스트가 없다 — 배포 후 쿠키 로그인 E2E로만 검증.
  curl 로그인은 `origin: http://localhost:13100` 헤더 필요, 쿠키는
  `__Secure-better-auth.session_token`(URL 인코딩 값 그대로 재전송).

## 보안 체크리스트 (변경 시 필수)

- 외부 입력은 경계에서 스키마 검증(`server/utils/llmValidation.ts` 패턴).
- SQL은 파라미터 바인딩만. 문자열 결합 금지. 멀티테넌시 쿼리는 tenant_id 스코프 강제.
- 시크릿은 `.env`(gitignore됨)로만. `.env.example`에 키 이름만 추가. 로그/응답에 시크릿 노출 금지.
- 새 관리자성 엔드포인트는 requireAuth + requireRole + tenant 스코프 3종 세트를 반드시 거친다.
- 파괴적 작업(DB 드롭, 볼륨 삭제, 외부 전송)은 사용자 승인 없이 실행 금지.

## 배포/운영 메모

- `.env`에는 라이브 시크릿(Telegram 토큰, Neon URL, AUTH_SECRET)이 있다. 출력·커밋 금지.
- compose는 `environment:`가 `env_file: .env`보다 우선한다. `BETTER_AUTH_URL` 기본값은
  `https://soc.certlab.work`(Cloudflare Tunnel)이며 `http://localhost:13100`이 신뢰 오리진에 포함.
  로컬 전용으로 쓰려면 `TG_BETTER_AUTH_URL=http://localhost:13100`로 오버라이드.
- 호스트 포트: 앱 13100, DB 15432 (기존 3000/80/5432/6379/1235/8080 리스너와 충돌 회피용).
  다른 로컬 서비스와 충돌하지 않도록 루프백 포트를 임의 변경하지 말 것.
- 데이터 초기화: `docker compose down -v` (파괴적 — 사용자 승인 필요).
- 커밋 전 검증 세트: `npm run lint` → `npm test` → `npm run check:attack` →
  `npm run build` → `docker compose up -d --build` →
  `curl http://localhost:13100/api/health`(200) + 미인증 보호 API(401) 확인.
  CI(`.github/workflows/ci.yml`, Node 22)는 npm ci → tsc → test → build →
  check:attack 순으로 실행된다.
