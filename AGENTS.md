# AGENTS.md — ThreatGraph SecOps

이 저장소에서 작업하는 에이전트(또는 개발자)를 위한 프로젝트 규칙 모음.
전역 규칙(보안 원칙, 코드 생성 원칙 등)은 `~/.config/opencode/AGENTS.md`가 우선한다.

## 프로젝트 한 줄 요약

ATT&CK 기반 SecOps 관제 SPA(React 19 + Express)를 **로컬 Docker Compose**(앱 + Postgres 16,
루프백 포트 `127.0.0.1:13100` / `127.0.0.1:15432`)로 배포한다. Vercel 배포는 제거됨
(`vercel.json`, `api/index.ts` 삭제 — 되살리지 말 것).

## 명령어

| 작업 | 명령 |
| --- | --- |
| 타입 검사 | `npm run lint` (별칭이지만 `tsc --noEmit` 실행) |
| 테스트 전체 | `npm test` (`node --import tsx --test tests/*.test.ts`) |
| 테스트 단일 | `node --import tsx --test tests/<파일>.test.ts` |
| 개발 서버 | `npm run dev` (Vite HMR, 로컬 dev 인증 모드) |
| 프로덕션 빌드 | `npm run build` |
| Docker 재빌드·기동 | `docker compose up -d --build` |
| Docker 상태·로그 | `docker compose ps` / `docker compose logs app --tail 50` |
| DB 콘솔 | `docker compose exec db psql -U tg_admin -d threatgraph` |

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
  외부 LLM 클라우드 엔드포인트로 라우팅 금지.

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
- local-dev 인증 테스트는 파일 상단에서 `delete process.env.DATABASE_URL`로 모드를 고정한다.
- 세션 헬퍼는 `tests/testAuth.ts`(`signInDev`/`authHeaders`/`useTempDataDir`) 사용.
- 신규 API 추가 시 게이트 테스트(401/403/모드 503)를 같은 파일 패턴으로 추가.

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
- 커밋 전 검증 세트: `npm run lint` → `npm test` → `docker compose up -d --build` →
  `curl http://localhost:13100/api/health`(200) + 미인증 보호 API(401) 확인.
