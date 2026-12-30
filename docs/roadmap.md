# ThreatGraph SecOps — 완료 매트릭스와 다음 단계 (PM 상태 문서)

> 갱신: 2026-12-31 · 기준: `main` HEAD `cad41e7`(코드) · 검증: lint 0에러 · build 성공 · 테스트 200/200 · CI green · Docker Compose 배포 완료(로컬 127.0.0.1:13100)

## 0. Phase 1 — 6단계 데이터 흐름 가시화 (2026-12-29 완료)

"[SIEM/EDR 로그] → [API] → [저장] → [Dashboard ↔ AI Copilot] → [위협 인사이트] → [SOAR 플레이북 승인 실행]"
데이터 흐름을 화면에서 직접 관제하고, 수집/분석/대응/지식·설정의 메뉴 간 유기적 연결을 구현했다.

| 워크스트림 | 내용 | 상태 |
| --- | --- | --- |
| 파이프라인 상태 바 | 대시보드 상단 6 스테이지(ingest→api→storage→visualize→insight→response) 건강도(ok/idle/degraded) + 클릭→해당 메뉴 이동 | ✅ `e8f5944` |
| SOAR 실행 API | `POST /api/v1/soar/execute`(admin+approved 이중 게이트, IP/CIDR 화이트리스트, telegram 실발송) + `GET /api/v1/soar/executions` | ✅ `e8f5944` |
| 실행 기록 저장 | `audit_logs` 재사용(action='soar_executed') — 신규 테이블 제로, 감사 보존정책 자동 적용, 쓰기 실패 시 성공 응답 거부 | ✅ `e8f5944` |
| AI Copilot 패널(베타) | 위협 요약 + Recommended Actions(결정론적 파생·승인 모달) + 결정론적 Q&A(환각 금지) + 실행 이력 | ✅ `e8f5944` |
| 회귀 테스트 | `tests/v1-soar.test.ts` 5건 + `tests/copilot.test.ts` 16건 (총 127/127) | ✅ `e8f5944` |

**Phase 2 확장 지점(보류 확정):** ①Gemini/로컬 LLM 대화형 Copilot(현재는 키워드 규칙 7단계 — 데이터 외 추측 금지 원칙 유지) ②외부 SOAR 커넥터 실배선(현재 4개 액션은 `connectorStatus='pending'` 정직 표기) ③실행 이력 웹훅/알림 연동.

**Phase 2 진행(2026-12-29):** ① **Copilot LLM 대화형 완료** `bba92d3` — `POST /api/v1/copilot/ask`(루프백 전용 라우팅·근거 인용 가드·실패 시 결정론 폴백·쿼터/브레이커) + 패널 출처 배지 + 테스트 11건; Strata 실모델 인용 가드 통과 실측. ③ **SOAR 실행 웹훅 완료** `f32659e` — 감사 기록 후 `SOAR_WEBHOOK_URL` JSON 통지(fire-and-forget·SSRF 가드) + 테스트 6건. ② **SOAR 실커넥터 어댑터 완료** `b9955e7` — `SOAR_CONNECTOR_URL` 위임(sent/failed 정직 기록), 벤더 반영 로직은 운영자 커넥터가 소유한다(미설정 시 pending 유지). 수집 현황(/ingestion)도 전역 기간(?range=)·서버 파이프라인 상태 반영 완료 `104a7bf`. 아울러 백 backlog #1(P3 실모델 e2e)도 엔진 전환 없이 Strata 모드로 완료 `fe0ada5` (13/13).

**인제스트 파이프라인 + 마스터 지시서 안정화(2026-12-29~30):** ① **에이전트리스 로그 인제스트 파이프라인** `37f6703` — 웹훅(SHA-256(X-API-Key)+rate limit) → Redis/인메모리 큐 → 9종 포맷 파싱(CEF/LEEF/JSON/GELF/syslog/CLF/WELF/KV/CSV) → 룰+LLM 이상도 하이브리드 탐지(0.6/0.4) → XAI 60/40 바 · 수집기 5종 시드. ② **안정화** `dde1175` — Neon 커넥션풀 튜닝, AUTH_SECRET fail-closed(운영 32자 미만 기동 중단), responder 롤+SOAR 게이트(`admin`,`responder`), `GET /api/v1/dashboard/summary`, `POST /api/v1/copilot/analyze`, `scripts/test-9formats.ts`(9종 라이브 검증 PASS). ③ **P0 트리아지 에이전트** `d1bcd37` — 인제스트 배치 후 CRITICAL/WARNING 이벤트 자동 트리아지(읽기 전용, 실행 권한 없음) + `GET /api/v1/triage/alerts` + Copilot 패널 섹션. ④ **보안 에이전트 P1 — 증거 팩 원클릭 승인** `f43ec75` — 트리아지 산출물에 ATT&CK 공식 카탈로그 매핑(버전 핀·미등록 ID 정직 표기·폐기/취소 무효 표시)·유사 이벤트(테넌트 스코프 loadEvents, 동일 소스 IP/기법)·판정 근거(결정론적 한국어 reasoning trace, 원시 로그 미포함)를 첨부하고 audit_logs detail로 영속화(신규 테이블 제로). CopilotPanel 추천 조치별 [승인] 버튼(SOAR 허용목록 가드)·증거 팩 펼침·SoarApprovalModal 증거 섹션. 실행 권한 변경 없음 — 실행은 여전히 soar/execute 승인 게이트(approved:true + admin/responder). 상세는 §2·§4 참조.

**에이전트 로드맵(P0·P1 완료 → P2~P3):** ~~P1 증거 팩 원클릭 승인~~ `f43ec75` → P2 제한적 자율 실행(**스캐폴딩 완료** `67982f7` — 복합 트리거 확정 `da5f133` + 비파괴 액션 한정, 예산/킬스위치 기본 off, 백테스트 오탐률 <5% 진입 게이트 ① 통과·게이트 ② 2주 관측 중) → P3 피드백 루프(오탐 라벨 환류·정밀도 대시보드).

**인프라 도입 보류 결정(타 AI 스펙 대비 편차):** Prisma/Neo4j/React Flow/Recharts는 도입하지 않는다.
근거: ①`persistStore` 추상화가 이미 DB 시맨틱을 격리하는 seam이므로 ORM 없이도 Neon 스키마 evolves 가능 ②그래프는 `knowledgeBase.ts` 온톨로지 + 결정론적 킬체인으로 충분(Neo4j는 운영 비용 대비 이득 불명) ③차트는 자체 SVG/Canvas 렌더로 요구사항 충족(Recharts는 번들 크기만 증가).
**발동 조건:** ①테넌트 스키마가 마이그레이션 주 1회 이상으로 복잡해지면 → Prisma ②공격 체인 쿼리가 5-hop 이상 심화/그래프 순회가 성능 병목이 되면 → Neo4j ③차트 요건이 인터랙티브 분석(드릴다운·브러시)으로 확장되면 → Recharts. 각 발동 시 `docs/spikes/` 리서치 선행.

## 1. 출시 관문 상태 (개선조사서 §4 기준)

| 단계 | 과제 | 관문 | 상태 |
| --- | --- | --- | --- |
| 1 | F01~F05 긴급 수정 | 재현 입력 회귀 테스트 통과 | ✅ `63debd7` + `tests/p1-regression.test.ts` |
| 2 | F06 상관분석·점수 엔진 | 상관분석·점수 테스트 통과 | ✅ `63debd7`/`770124a` (결정론적 킬체인·점수 통합, 전 화면 Risk 엔진 통일) |
| 3 | F07~F09 인증·테넌트 격리·LLM | 권한·격리 시험 통과 | ✅ `802fc44`(F07~F09) + `09203d7`(프로덕션 인증 fail-closed) + `tests/p3-auth.test.ts`/`p6-prod-auth.test.ts` |
| 4 | F10~F11 카탈로그 파이프라인·CI·접근성 | CI·접근성 점검 통과 | ✅ `fb63f9a` + `9d64844`(F12 모바일) + `aabfb17`(F13 Sigma MIT) |

관문 4종 전부 통과 — 유료 출시 전 확인 항목(조사서 §2.1 호스팅 요금, §5 검증 항목)은
§3 백로그의 제품/사업 액션으로 이관됨.

## 2. 최근 완료 (세션 단위)

| 커밋 | 내용 |
| --- | --- |
| `f01f526` | dt.ai 스타일 관제 엔진 G1~G7 — 글로벌 기간 선택기+Risk Score 칩(`?range=`), KPI 기간 필터+CTA, XAI 드로어 [오탐 억제]/[STIX 복사], `GET /api/v1/detections/:id` 계약 API |
| `b2e33e6` | STIX 복사 클립보드 폴백 결함 수정(타임아웃+execCommand) + v1 API 문서화 |
| `03f934d` | XAI 판정 등급을 Risk Level 밴드(80/60/30) 단일 소스로 통일 |
| `2f1ce4c` | P3 LLM 판정 근거 워커 — cache-aside·서킷 브레이커·쿼터 게이트·루프백 전용 + `GET /api/v1/detections/:id/verdict` 폴링 |
| `a7b88e8`/`b393c78` | P4 TimescaleDB 이관 스파이크 — 실측 22/22, 리포트, 타깃 스키마, `MIGRATION_SCHEMA_FILE` 화이트리스트 |
| `85523cd` | P3 실모델 e2e 턴키 — `npm run e2e:verdict`(엔진 가드레일 사전점검 + spawn 고립 + `--mock` 9/9) |
| `ba9cf7d` | 정답셋 평가 하네스 — 시드 49엔트리(공격 40/정상 9) + 고립 spawn 평가 + 베이스라인 49/49(오탐률 0·미탐률 0), `npm run eval` |
| `e8f5944` | Phase 1 데이터 흐름 가시화 — 파이프라인 상태 바(6 스테이지) + SOAR 승인 실행 API 3종 + AI Copilot 패널(결정론적 추천·Q&A) + 감사 로그 재사용 기록 + 테스트 21건(127/127) |
| `2b98713` | HEURISTIC_ATTACK_RULES 규칙표 모듈 추출 — 생성기/테스트가 엔진 패턴표를 단일 소스로 재사용(동작 무변경) |
| `6465bb3` | 정답셋 결정론적 생성기 — 공격 259/정상 204(463엔트리, 각 200+ 달성) + 무결성 테스트 5건(132/132) + 베이스라인 전 지표 1(오탐 0·미탐 0·드리프트 0) |
| `fe0ada5` | P3 워커 실모델 e2e Strata 엔진 모드(`--engine strata`) + verdict thinking-off 게이트 — 실모델 13/13·지연 7.2s, `--mock` 9/9 회귀 (백 backlog #1 완료) |
| `bba92d3` | Phase 2 Copilot LLM 대화형 — `POST /api/v1/copilot/ask`(루프백 전용·인용 가드·503 폴백 신호) + 패널 비동기 배선/출처 배지 + 테스트 11건 (143/143) |
| `f32659e` | Phase 2 SOAR 실행 웹훅 — `SOAR_WEBHOOK_URL` fire-and-forget 통지(SSRF 가드: https/루프백·사설 IP 거부) + 테스트 6건 (149/149) |
| `104a7bf` | 수집 현황(/ingestion) 전역 기간·서버 상태 반영 — `?range=` 필터/기간별 버킷(24h·7d·all)·서버 파이프라인 상태 카드 + 순수 로직 테스트 5건 (154/154) |
| `b9955e7` | Phase 2 SOAR 실커넥터 어댑터 — `SOAR_CONNECTOR_URL` 위임(sent/failed+502 정직 기록, 토큰 Bearer) + 테스트 5건 (159/159) |
| `b6bc8db` | 운영 admin 시뮬레이션 모드 — 설정 화면 토글(게이트: 프로덕션+admin)로 데모 시드 전 메뉴 확인, 영속화 가드+종료 시 재수화+경고 배너 + 테스트 4건 (163/163). 실 브라우저 전 메뉴 확인 완료 |
| `2fee2e6` | 운영 시뮬레이션 포맷별 실시간 샘플 스트림 — 10종 포맷 30건 실제 분석 주입·실시간 공개+포맷별 현황 카드 + 판정 대조 테스트 3건 (166/166). 프로덕션 모드 실증(30/30·DB 영속화 0건) 완료 |
| `37f6703` | 에이전트리스 로그 인제스트 파이프라인 — 웹훅(SHA-256 키+rate limit)·큐·9종 파싱·하이브리드 탐지(0.6/0.4)·XAI 60/40·수집기 시드 + 라이브 E2E(9/9 영속화) (171/171) |
| `dde1175` | 마스터 지시서 안정화 — 커넥션풀 튜닝(max 3)·AUTH_SECRET fail-closed·responder 롤+SOAR 게이트·`dashboard/summary`·`copilot/analyze`·`test-9formats.ts` 라이브 PASS (174/174) |
| `d1bcd37` | P0 트리아지 에이전트(읽기 전용) — 인제스트 후 CRITICAL/WARNING 자동 트리아지(`agent_triage` 감사 기록, LLM 쿨다운/결정론 폴백/킬스위치)·`GET /api/v1/triage/alerts`·Copilot 패널 섹션 + 테스트 6건 (180/180). 라이브 배선 검증(블랙리스트 IP→WARNING→triage 기록) 완료 |
| `f43ec75` | 보안 에이전트 P1 — 증거 팩 원클릭 승인 — 트리아지 산출물에 ATT&CK 매핑(공식 카탈로그 버전 핀·미등록 정직 표기)·유사 이벤트(테넌트 스코프)·판정 근거(결정론적 한국어 trace) 첨부, audit_logs detail 영속화(신규 테이블 제로)·방어적 파싱(오염 detail→evidence null)·CopilotPanel 조치별 승인 버튼+증거 팩 펼침+승인 모달 증거 섹션 + 테스트 2건 신규 (183/183). 선행 수정 `c5d11f6`(p6: 생성 카탈로그 import 명시적 확장자) |
| `1c8df4d` | inferDstPort 시간 성분 포트 오인식 근절 — rawLog ISO/RFC3164 타임스탬프의 분 값이 `:22` 포트(KNOWN_PORTS 오탐)로 캡처되던 기존 버그(v1-detections 테스트의 벽시계 의존 flake, CI 12:32 첫 발현)를 포트 추론 전 타임스탬프 제거+시간 3요소 Lookahead 거부로 수정 + 결정론 단위 테스트 5건 (188/188) |
| `12e94d7` | TG-SQLI-001 스택 쿼리 오탐 근절 — 스택 절(`;\s*(drop\|delete\|...)`)이 정상 트랜잭션 감사 로그(`BEGIN; DELETE FROM t; COMMIT;`, ben-dbx-07 combined 0.54)에 매칭되던 버그를 따옴표 앵커(`['"]\s*;`)로 강제 수정(P2 백테스트 첫 실행이 적출) + 회귀 테스트 3건 (191/191) |
| `a529919` | P2 진입 게이트 백테스트 하네스 `npm run backtest:p2` — 정답셋 463건을 프로덕션 `buildPayload` 체계를 그대로 재사용해 오프라인 재생(서버·DB·LLM 없음). 게이트 ① benign 자동 실행률 <5% 측정 + 임계값 스윕 + vacuous pass 가드. 첫 측정: benign FP 0.0%, ≥0.8 공격 커버리지 0%(트리거 재보정 필요), 복합(규칙≥1+점수 ≥0.5) 공격 커버리지 33.2%·FP 0%. 2회 실행 동일(결정론 검증) |
| `da5f133` | P2 트리거 재보정 확정 — 복합 트리거(결정론 규칙 적중 ≥1 + combinedScore ≥0.5)를 `--trigger composite` 1급 옵션으로 옵션화(기본값). 재측정: benign FP 0.0% · 공격 커버리지 33.2%(규칙 무장 내 86%) — 게이트 ① score@0.8과 무관하게 통과, vacuous pass 소멸. score 모드는 원기록 완전 재현 |
| `67982f7` | P2 자율 응답 엔진 스캐폴딩 — 복합 트리거(규칙≥1+score≥0.5) 기반 실행 엔진 `server/services/autoRespond.ts` + 파이프라인 훅 + 사후 리뷰 큐 `GET /api/v1/agent/auto-responses`. 킬스위치 기본 off(정확히 'true'만 활성, fail-closed)·드라이런 기본 on·테넌트 예산 한도·(테넌트,IP) 쿨다운·비파괴 허용목록(파괴적 액션 코드 수준 영구 배제). 통합 테스트 7건(킬스위치/드라이런/예산/쿨다운/테넌트 격리/401/라이브 실패 정직 기록) (198/198). **프로덕션은 게이트 ② 종료(~2027-01-13) 전까지 off 유지** |
| `11085e2` | P3 자율 응답 영속화 + create_ticket 배선 — `auto_respond_state` 테이블(RLS ENABLE/FORCE, tenant_isolation)에 테넌트당 예산 스탬프·쿨다운 스냅샷 영속화: 재시작 후 single-flight 수화로 복구, 수화 실패 시 fail-closed(배치 스킵), 저장 시 만료 항목 프리닝, 손상 행은 `normalizeAutoRespondSnapshot`으로 방어적 정규화. `AGENT_AUTO_ACTION` 정책 액션(비파괴 허용목록 검증)으로 create_ticket 선택 시 `executeSoarConnector` 위임(미설정 pending/2xx sent/실패 failed+error — soar/execute와 동일 정직성 규칙, 페이로드에 원시 로그 미포함). 통합 테스트에 재시작 시뮬레이션·커넥터 3경로 추가 (200/200) |

## 3. 다음 단계 백로그 (우선순위)

| 순위 | 항목 | 유형 | 근거·공수 |
| --- | --- | --- | --- |
| 1 | ~~**보안 에이전트 P1 — 증거 팩 원클릭 승인**~~ **완료** `f43ec75` — 트리아지 추천에 ATT&CK 매핑·유사 이벤트·판정 근거(reasoning trace) 첨부, 추천 조치별 승인 버튼 + 증거 팩 펼침으로 승인 모달 경유 원클릭 승인. 선행 수정 `c5d11f6`(p6 확장자) | — | P0(`d1bcd37`) 후속. P2의 전제 — P2 진입 게이트(백테스트 오탐률 <5% + P1 운영 중 오탐 0건 2주)는 그대로 적용 |
| 2 | **보안 에이전트 P2 — 제한적 자율 실행** — 트리거 **복합(결정론 규칙 적중 ≥1 + combinedScore ≥0.5)로 재보정 확정** `da5f133` + 비파괴 액션 notify/create_ticket 한정 자동 실행, 테넌트당 예산 한도·킬스위치·dry-run·사후 리뷰 큐 | 기술 | **게이트 ① 통과(재측정 포함)** `a529919`·`da5f133`(`npm run backtest:p2` — 오프라인 하네스, 정답셋 463건): benign 자동 실행률 **0.0% < 5%**(score@0.8과 composite@0.5 모두). 기존 score@0.8은 공격 커버리지 0%(vacuous pass — 규칙 무장 공격 combinedScore 상한 0.74) → composite@0.5로 공격 커버리지 33.2%(규칙 무장 내 86%)·FP 0% 확정. **스캐폴딩 완료** `67982f7`(실행 엔진+파이프라인 훅+사후 리뷰 큐, 킬스위치 기본 off·드라이런 기본 on). **게이트 ② 진행 중**: P1 운영(2026-12-30~) 중 오탐 0건 2주 관측 — 2027-01-13경 종료. 게이트 ② 통과 후 dry-run 기록 리뷰 → 킬스위치 on(라이브 전환). **P3 잔여 완료** `11085e2` — 예산/쿨다운 스냅샷 `auto_respond_state`(RLS FORCE) 영속화(재시작 후 복구·수화 실패 fail-closed) + create_ticket 커넥터 배선(`AGENT_AUTO_ACTION` 정책 액션, `SOAR_CONNECTOR_URL` 위임 — 미설정 pending/2xx sent/실패 failed 정직 기록). **프로덕션은 게이트 ② 종료 전까지 off 유지**. 운영 런북 준비 완료 `29cf56c` — `docs/runbooks/auto-respond-gate.md`(관측→드라이런 리뷰→활성화→롤백 절차·불변식) |
| 3 | **보안 에이전트 P3 — 피드백 루프** — BENIGN 오탐 라벨/리포트를 임계값 튜닝에 환류 + 포맷별 정밀도·재현율 대시보드 | 기술 | P2 이후. 실로그 정답셋(잔여 항목)과 연동 |
| 4 | ~~**P3 워커 실모델 e2e**~~ **완료** `fe0ada5` — 엔진 전환 없이 Strata 실모델(`--engine strata`) 13/13 통과(지연 7.2s, heuristic→worker→계약 대체). LM Studio 코더 경로는 기본값 유지되어 전환 후에도 동일 스크립트로 재검증 가능 | — | `scripts/e2e_verdict_worker.ts` — Strata 모드는 로드 모델 자동 감지 + LM Studio 미로드 가드레일 + thinking-off/60s env 주입 |
| 5 | ~~**표본 로그 정답셋 구축**~~ **완료** `6465bb3` — `npm run gt:generate`(결정론적 생성·엔진 자기검증·멱등)로 공격 259/정상 204(463엔트리, 각 200+), 무결성 테스트 5건(132/132), 베이스라인 전 지표 1·드리프트 0(`reports/eval/baseline-2026-12-29-expanded.json`). **잔여(별도 워크스트림): 실로그 기반 진성 오탐·미탐 측정** — 생성셋은 규칙 파생이라 파이프라인 정상성 검증용. 측정 도구(`npm run eval -- --ground-truth <path>`)는 임의 파일 실측 검증 완료 — 실로그(라벨링 JSONL) 확보가 선행 조건. **라벨링 스키마·템플릿·안전장치 준비 완료** `29cf56c` — `docs/runbooks/reallog-ground-truth.md`(스키마·측정 절차), `eval/ground-truth.reallog.template.jsonl`(스키마 유효 placeholder), `.gitignore`로 실데이터 커밋 차단 | 사업(출시 전 필수) | 조사서 §5. 세일즈 materials의 근거 데이터 |
| 6 | **잠재 고객 인터뷰 5~10곳** — 사용 로그 형식·지불 의향 | 사업 | 조사서 §5 |
| 7 | ~~**Phase 2 — Copilot LLM 대화형 + SOAR 실커넥터**~~ **완료** — ①LLM 대화형 ✅ `bba92d3` ③SOAR 웹훅 ✅ `f32659e` ②실커넥터 어댑터 ✅ `b9955e7` (`SOAR_CONNECTOR_URL` 위임, 벤더 반영 로직은 운영자 커넥터 소유). 수집 현황(/ingestion) 기간·서버 상태 반영 ✅ `104a7bf` | 기술 | Phase 1(`e8f5944`) 게이트·기록 + Phase 2 ①②③ 배선 완료. 실커넥터 엔드포인트 구현은 운영자 인프라 몫 |
| 8 | P4 스파이크 후속 검증 4건 — 프로덕션 규모 성능, Timescale Cloud 관리형 특이사항, Neon→Timescale 데이터 복사 리허설, Better Auth 코어 테이블 리허설 | 기술 | `docs/spikes/P4-timescaledb.md` §6. 이관 발동 시 선행 |
| 9 | P4 이관 발동 조건 모니터링 — ①audit_logs 수천만 행 DELETE 부하 ②컴플라이언스 보존 자동화 요구 ③시계열 집계 요구 | 기술(관찰) | `docs/spikes/P4-timescaledb.md` §5. 충족 시 이관 착수(0.5~1일) |
| 10 | Vercel Pro 전환 결정 + LLM 1회 분석 원가 검증 | 사업 | 조사서 §2.1·§5. 트래픽/비용 데이터 확보 후 |
| 11 | 상표·서비스명 중복 확인 | 사업 | 조사서 §5 |

## 4. 운영 메모

- **단일 엔진 원칙**: Strata(127.0.0.1:8080)와 LM Studio(localhost:1235) 모델 동시 로드 금지 — 32GB 통합 메모리 공유, OOM·가드레일 차단 위험.
- **로컬 dev 서버**: `tsx server.ts`는 파일 감시가 없으므로 서버 코드 변경 후 수동 재시작 필요.
- **커밋 규율**: `git add -A`는 작업 트리의 사용자 파일을 혼입할 수 있음(선례: `a7b88e8` 디자인 PNG) — 스테이징은 명시적 파일 지정 우선, 커밋 전 `git status` 확인.
- **CI**: GitHub Actions `verify` 잡(lint+build+test) — 푸시 후 `gh run watch <id> --exit-status`로 감시. 배포는 Vercel 제거 후 Docker Compose 로컬 배포로 전환됨(`docker compose up -d --build`).
- **정답셋 평가 하네스**: `npm run gt:generate` — 시드 49엔트리 유지 + 26개 패밀리(공격 16·정상 10)로 결정론적 생성(엔진 패턴 테이블 미러링, 의도≠예측 시 미쓰기, 멱등). `npm run eval` — 고립 spawn 서버(포트 3212·DATABASE_URL 빈값 선점·GEMINI 키 제거·임시 DEV_DATA_DIR)에서 엔트리당 1콜 `POST /api/analyze-logs` → 결정론적 휴리스틱+Sigma 베이스라인 측정. 지표: 탐지 재현율·기법 정확도·미탐률·오탐률·정밀도·엄격 정확도. rate limit 대응: `API_RATE_LIMIT_MAX=5000 npm run eval`. 베이스라인(2026-12-29 확장) 463엔트리 전 지표 1(공격 259/정상 204, 오답 0·드리프트 0, `reports/eval/baseline-2026-12-29-expanded.json`). 생성셋은 규칙 파생으로 파이프라인 정상성(Sigma>휴리스틱 우선, first-match-wins)·F03/F04 회귀 가드 검증용이며, 실정밀도 측정은 실로그 기반 후속 워크스트림에서 진행. 타임스탬프 리포트(`reports/eval/eval-*.json`)는 git 제외.
- **P3 실모델 e2e(Strata 모드)**: `npm run e2e:verdict -- --engine strata` — 로드된 Strata(8080)를 공급 엔진으로 사용(LM Studio 미로드 가드레일, thinking-off + 60s 타임아웃 주입). 실측 13/13·지연 7.2s. 기본값(lmstudio)은 전환 후 재검증용으로 유지.
- **Phase 2 LLM/웹훅 env**: Copilot LLM은 루프백 전용 강제(`COPILOT_LLM_ENDPOINT` 기본 1235, Strata 사용 시 `COPILOT_LLM_DISABLE_THINKING=true`). Vercel 프로덕션에서는 루프백 LLM에 도달할 수 없어 503 폴백 신호 → 클라이언트 결정론 엔진으로 답한다(설계상 정상 동작). SOAR 웹훅 `SOAR_WEBHOOK_URL`은 운영자 설정 전용 — https(루프백 http 예외), 사설/링크 로컬 IP·자격증명 URL 거부.
- **SOAR 실커넥터**: `SOAR_CONNECTOR_URL` 설정 시 notify_telegram 외 액션을 운영자 엔드포인트로 위임(2xx=sent, 실패=failed+502, 토큰=Bearer). URL 정책은 웹훅과 동일. 미설정이면 `pending` 정직 표기 유지 — 커넥터 구현(방화벽/SG 반영)은 운영자 인프라 소유.
- **수집 현황(/ingestion)**: 전역 기간(?range=) 필터·기간별 버킷·서버 파이프라인 상태 카드를 표시한다(`src/lib/ingestionRange.ts` 규칙 단일 소스). 프로덕션에서 수집기·이벤트가 비어 있으면 빈 안내가 정상(F01: 목업 시드 금지) — 데이터는 로그인 후 영속 이벤트가 있을 때 표시된다.
- **운영 시뮬레이션**: 프로덕션 admin은 설정 화면 토글로 데모 시드를 브라우저에만 불러올 수 있다(`canUseSimulation` 게이트). 시드 데이터의 서버 영속화는 차단되며(지속성 효과 가드), 종료 시 실제 데이터로 재수화한다. 활성화 시 10종 포맷(NetFlow 패킷 포함) 샘플 30건이 실제 분석 API를 거쳐 실시간 스트림으로 주입되고 수집 현황에 포맷별 현황 카드가 표시된다(`SAMPLE_LOG_SETS`). 로컬 개발 서버(`tsx server.ts`)는 코드 변경 후 재시작(또는 `npm run build` 재생성)이 필요하고, 배포 반영은 `docker compose up -d --build`(Vercel 제거됨 — 되살리지 말 것).
- **P0 트리아지 에이전트(읽기 전용)**: 인제스트 배치 후처리(`server/services/triageAgent.ts`)가 CRITICAL/WARNING 이벤트 감지 시 한국어 요약+추천 조치를 생성해 `audit_logs(action='agent_triage')`에 기록하고 `GET /api/v1/triage/alerts`로 노출한다. **어떤 SOAR 액션도 실행하지 않으며**(실행은 승인 모달 경유 수동 게이트), 킬 스위치는 `TRIAGE_AGENT_ENABLED=false`. LLM 요약은 테넌트당 120s 쿨다운 하 enrich이며 컨테이너에서는 루프백 LLM 미도달이 기본 → 결정론적 폴백이 정상 경로다. 프롬프트 인젝션 방어: LLM 에비던스에 rawLog 미포함(구조화 필드만). 인제스트 검증은 `INGEST_API_KEY=... DATABASE_URL=... node --import tsx scripts/test-9formats.ts`.
- **P2 게이트 백테스트(`npm run backtest:p2`)**: 정답셋 463건을 프로덕션 `buildPayload` 체계를 그대로 재사용한 오프라인 재생(서버·DB 미기동, `LLM_ANOMALY_ENABLED=false` — 컨테이너와 동일 결정론 경로). `--trigger score|composite`(기본 composite — 규칙 적중 ≥1 + combinedScore ≥0.5, 2026-12-30 재보정 확정) · `--auto-threshold`(트리거별 기본: score 0.8 / composite 0.5) · `--fp-gate`(기본 0.05) · `--out`. 게이트 ① = benign 자동 실행률 < 5%. 원기록(score@0.8) 재생: `--trigger score --auto-threshold 0.8`. 리포트는 `reports/eval/p2-backtest-*.json`(임계값 스윕·vacuous pass 가드 포함). CI에는 넣지 않는다(엔진 튜닝 시 무관 PR 차단 — 수동 측정 도구).
- **AUTH_SECRET fail-closed**: 운영(NODE_ENV=production)에서 `AUTH_SECRET` 미설정/32자 미만이면 `server.ts`가 기동을 중단한다(`openssl rand -base64 48`로 생성). 로컬 dev/test는 기존 경로 유지.
- **게이트 런북**(`docs/runbooks/`): ① `auto-respond-gate.md` — 자동 응답 게이트 ② 관측(주간 FP 검토·적발 시 리셋) → 드라이런 리뷰 → 활성화 → 롤백 절차. 프로덕션 킬스위치 off 유지(~2027-01-13, 게이트 ② 종료 후 런북 2~3단계 실행). ② `reallog-ground-truth.md` — 실로그 정답셋 라벨링 스키마·측정 워크플로(템플릿 `eval/ground-truth.reallog.template.jsonl`, 실데이터는 `.gitignore`로 커밋 차단).
