# ThreatGraph SecOps — 완료 매트릭스와 다음 단계 (PM 상태 문서)

> 갱신: 2026-12-29 · 기준: `main` HEAD `ba9cf7d` · 검증: lint 0에러 · build 성공 · 테스트 106/106 · CI green · 프로덕션 배포 Ready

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

## 3. 다음 단계 백로그 (우선순위)

| 순위 | 항목 | 유형 | 근거·공수 |
| --- | --- | --- | --- |
| 1 | **P3 워커 실모델 e2e** — 턴키 준비 완료(`npm run e2e:verdict`). 실모델 실행만 엔진 전환 후 가능: ①Strata 언로드 ②`lms load <qwen3.8 코더>` ③`npm run e2e:verdict`. 배선은 `--mock` 9/9 검증 | 사용자 액션 필요(단일 엔진 원칙) | `scripts/e2e_verdict_worker.ts` — 엔진 가드레일 사전점검(미로드/이중로드 자동 중단), spawn 서버 고립(임시 DEV_DATA_DIR·포트 3211·DATABASE_URL 빈값 선점), heuristic→worker 전이+지연+LLM 대체 검증 |
| 2 | **표본 로그 정답셋 구축** — 하네스 완료: `npm run eval`(49엔트리=공격 40/정상 9, 베이스라인 TP 40·TN 9, 오탐률 0·미탐률 0). **남은 일: 정상·공격 각 200건 이상 확장** — 시드셋은 규칙 파생(순환)이라 파이프라인 정상성 검증용, 실전 오탐·미탐 측정은 실로그 확장 후 | 사업(출시 전 필수) | 조사서 §5. 세일즈 materials의 근거 데이터 |
| 3 | **잠재 고객 인터뷰 5~10곳** — 사용 로그 형식·지불 의향 | 사업 | 조사서 §5 |
| 4 | P4 스파이크 후속 검증 4건 — 프로덕션 규모 성능, Timescale Cloud 관리형 특이사항, Neon→Timescale 데이터 복사 리허설, Better Auth 코어 테이블 리허설 | 기술 | `docs/spikes/P4-timescaledb.md` §6. 이관 발동 시 선행 |
| 5 | P4 이관 발동 조건 모니터링 — ①audit_logs 수천만 행 DELETE 부하 ②컴플라이언스 보존 자동화 요구 ③시계열 집계 요구 | 기술(관찰) | `docs/spikes/P4-timescaledb.md` §5. 충족 시 이관 착수(0.5~1일) |
| 6 | Vercel Pro 전환 결정 + LLM 1회 분석 원가 검증 | 사업 | 조사서 §2.1·§5. 트래픽/비용 데이터 확보 후 |
| 7 | 상표·서비스명 중복 확인 | 사업 | 조사서 §5 |

## 4. 운영 메모

- **단일 엔진 원칙**: Strata(127.0.0.1:8080)와 LM Studio(localhost:1235) 모델 동시 로드 금지 — 32GB 통합 메모리 공유, OOM·가드레일 차단 위험.
- **로컬 dev 서버**: `tsx server.ts`는 파일 감시가 없으므로 서버 코드 변경 후 수동 재시작 필요.
- **커밋 규율**: `git add -A`는 작업 트리의 사용자 파일을 혼입할 수 있음(선례: `a7b88e8` 디자인 PNG) — 스테이징은 명시적 파일 지정 우선, 커밋 전 `git status` 확인.
- **CI**: GitHub Actions `verify` 잡(lint+build+test) — 푸시 후 `gh run watch <id> --exit-status`로 감시, Vercel은 main 푸시 시 자동 프로덕션 배포.
- **정답셋 평가 하네스**: `npm run eval` — 고립 spawn 서버(포트 3212·DATABASE_URL 빈값 선점·GEMINI 키 제거·임시 DEV_DATA_DIR)에서 엔트리당 1콜 `POST /api/analyze-logs` → 결정론적 휴리스틱+Sigma 베이스라인 측정. 지표: 탐지 재현율·기법 정확도·미탐률·오탐률·정밀도·엄격 정확도. 베이스라인(2026-12-29) 49/49 정답(`reports/eval/baseline-2026-12-29.json`) — 시드셋(`eval/ground-truth.jsonl`)은 규칙 파생으로 파이프라인 정상성(Sigma>휴리스틱 우선, first-match-wins)·F03/F04 회귀 가드 검증용이며, 실정밀도 측정은 200건 확장에 의존. 타임스탬프 리포트(`reports/eval/eval-*.json`)는 git 제외.
