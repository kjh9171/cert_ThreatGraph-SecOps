# 자동 응답 게이트 운영 런북 — 관측 → 드라이런 리뷰 → 활성화 → 롤백

> 목적: P2 제한적 자율 실행(`docs/roadmap.md` §3 백로그 #2)의 게이트 ② 관측부터 라이브 전환까지의 운영 절차.
> 현재 상태(2026-12-31): 킬스위치 **off**(`AGENT_AUTO_RESPOND_ENABLED` 미설정 — fail-closed), 드라이런 기본 on,
> 예산/쿨다운 영속화 적용 완료(`11085e2` — `auto_respond_state`, RLS ENABLE+FORCE).

## 0. 전제와 불변식

| 항목 | 현재값 | 설명 |
| --- | --- | --- |
| 킬스위치 | off | `AGENT_AUTO_RESPOND_ENABLED`가 정확히 `'true'`일 때만 활성화(fail-closed) |
| 드라이런 | on | 기본값 — 실행 의도만 감사 로그에 기록, **실제 전송 없음** |
| 정책 액션 | `notify_telegram` | `AGENT_AUTO_ACTION`은 비파괴 허용목록(`notify_telegram`/`create_ticket`) 내 값만 |
| 예산/쿨다운 | 영속화 | `auto_respond_state`(테넌트 스코프, RLS FORCE) — 재시작 후에도 복구 |
| 게이트 ① | 통과 | `npm run backtest:p2` — benign 자동 실행률 0.0% < 5%(composite@0.5) |
| 게이트 ② | 진행 중 | P1 운영(2026-12-30~) 중 오탐 0건 2주 관측 — 약 2027-01-13 종료 |

**불변식(활성화 작업 중에도 변경 금지):**

- 파괴적 액션은 코드 수준에서 영구 배제(`AUTO_RESPOND_ALLOWED_ACTIONS`) — 추가하려면 별도 보안 리뷰 게이트 선행.
- 킬스위치/드라이런은 fail-closed — `'true'`/`'false'` 외 모든 값은 안전한 기본값으로 폴백.
- 모든 실행 기록은 테넌트 스코프 + RLS FORCE, 기록·LLM 페이로드에 원시 로그 미포함(SafePayloadViewer 원칙).
- 커넥터/웹훅 URL은 `SOAR_WEBHOOK_URL`과 동일 SSRF 정책(https 또는 루프백 http 예외, 사설/링크 로컬 IP 거부).

## 1. 1단계 — 게이트 ② 관측(2026-12-30 ~ 약 2027-01-13)

킬스위치 off 중에는 엔진이 동작하지 않으므로, 관측 대상은 **라이브 운영의 탐지 오탐**이다.

1. **주 1회**(매주 월요일) 트리아지 알림과 탐지 큐를 검토한다.
   - `GET /api/v1/triage/alerts`(admin 세션) — WARNING/CRITICAL 알림이 실제로는 정상(triage 오탐)인지 확인.
   - 탐지 목록(`GET /api/v1/detections`) 스폿 체크 — 특히 `combinedScore ≥ 0.5` + 결정론 규칙 적중 구간
     (자동 실행 후보 영역)의 판정 품질.
2. **오탐(FP) 판정 기준**: 검토자가 정상 이벤트로 확정하는 탐지 건.
3. **FP 0건 + 2주 경과** → 2단계로 진행.
4. **FP 1건 이상** → 관측 기간 리셋(적발일 기준 2주 재측정) + 트리거 재보정 검토:
   `npm run backtest:p2`(기본 composite) 재실행 후 임계값(`AGENT_AUTO_SCORE_THRESHOLD` 후보) 재평가.

> 관측 기록은 주간 검토 체크리스트로 수동 관리한다 — 별도 영속화 방식은 두지 않는다(과잉 설계 방지).

## 2. 2단계 — 드라이런 리뷰(게이트 ② 통과 후)

킬스위치 on + 드라이런 유지 → 실제 전송 없이 '무엇이 실행될 뻔했는지'만 기록한다.

1. `.env`(gitignore됨 — 커밋 금지)에 확인/추가:
   ```
   AGENT_AUTO_RESPOND_ENABLED="true"
   # AGENT_AUTO_DRY_RUN은 미설정 유지(기본 on)
   ```
2. 반영: `docker compose up -d`(env 변경 → 컨테이너 재생성. 코드 변경이 없으므로 리빌드 불필요).
3. 로그 인제스트 후 리뷰 큐 확인: `GET /api/v1/agent/auto-responses?limit=50`(admin 세션).
   - 레코드 필드: `executionId`/`action`/`target`/`detectionId`/`attackId`/`threatLevel`/
     `trigger{mode,scoreThreshold,combinedScore,matchedRuleIds}`/`dryRun`/`status`/`connectorStatus`/`note`/`executedAt`/`error`
   - 드라이런 레코드는 `status='dry_run'` — `trigger.combinedScore ≥ scoreThreshold`와 `matchedRuleIds`가
     타당한 이벤트인지 검수한다.
4. 리뷰 기간은 **최소 3일·최소 10건** 권장. FP 1건 이상 → 1단계로 복귀(임계값 재보정).

## 3. 3단계 — 라이브 전환(드라이런 리뷰 통과 후)

1. `.env` 변경:
   ```
   AGENT_AUTO_DRY_RUN="false"
   AGENT_AUTO_ACTION="notify_telegram"   # 또는 "create_ticket" — 이 경우 SOAR_CONNECTOR_URL 설정 필수
   # 선택 튜닝(기본값): AGENT_AUTO_SCORE_THRESHOLD=0.5 / AGENT_AUTO_BUDGET_MAX=5 /
   #                   AGENT_AUTO_BUDGET_WINDOW_MIN=10 / AGENT_AUTO_COOLDOWN_MIN=5
   ```
   - `create_ticket` 사용 시 `SOAR_CONNECTOR_URL` 미설정이면 실행 기록은 `pending`(미배선 정직 표기)이다 —
     성공인 척하지 않으므로 커넥터 엔드포인트를 운영자가 구현·설정해야 실제 반영된다.
2. 반영: `docker compose up -d`
3. 검증:
   - `curl -s -o /dev/null -w "%{http_code}\n" http://localhost:13100/api/health` → 200
   - 미인증 보호 API(`GET /api/v1/agent/auto-responses`) → 401
   - 후보 이벤트를 하나 유도한 뒤 리뷰 큐에서 `status='sent'`(2xx) / `failed`(+`error`) / `pending`(커넥터 미설정)
     정직 기록 확인.
4. 활성 후 모니터링(주간): 리뷰 큐 `failed` 재발, 예산 소진 스킵 로그(`[auto-respond] skip(budget_exhausted ...)`),
   오탐 발생 여부.

## 4. 롤백

```
# .env — 킬스위치 off(줄 삭제 또는 'true' 외의 모든 값)
AGENT_AUTO_RESPOND_ENABLED="false"
```

`docker compose up -d`로 반영한다. 예산/쿨다운 상태(`auto_respond_state`)는 보존되며 재활성화 시 그대로 복원된다.
스탬프는 예산 윈도우(기본 10분)마다 자연 만료하므로 별도 정리가 필요 없다. 최후 수단(전체 상태 리셋)이 필요하면
**파괴적 작업**이므로 owner 계정(`tg_admin`)에서 실행한다 — 사용자 승인 선행:

```
docker compose exec db psql -U tg_admin -d threatgraph -c "DELETE FROM auto_respond_state;"
```

## 5. 관련 코드·테스트

- 구현: `server/services/autoRespond.ts`(엔진) · `server/db/persistStore.ts`(영속화) · `server/db/schema.sql`(`auto_respond_state`)
- 테스트: `tests/p2-auto-respond.test.ts` 9건 — 킬스위치/드라이런/예산/쿨다운/테넌트 격리/재시작 시뮬레이션/create_ticket 3경로
- 백테스트 하네스: `npm run backtest:p2` · 로드맵: `docs/roadmap.md` §3 #2
