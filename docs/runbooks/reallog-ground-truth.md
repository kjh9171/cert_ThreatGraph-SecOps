# 실로그 정답셋 라벨링 · FP/FN 측정 런북

> 목적: 실(라벨링된) 로그를 확보했을 때 진성 오탐률·미탐률을 측정하는 워크플로(`docs/roadmap.md` §3 백로그 #5).
> 측정 도구는 이미 구축·검증 완료(`scripts/eval_ground_truth.ts`) — 선행 조건은 실로그 확보뿐이다.
> 생성 정답셋(`eval/ground-truth.jsonl`, 463엔트리)은 규칙 파생이라 파이프라인 회귀 가드용이며,
> 실정밀도 측정은 이 런북의 실로그 기반 후속 워크스트림에서 진행한다는 원칙을 유지한다.

## 1. 라벨링 스키마(JSONL — 한 줄에 엔트리 1건)

`npm run eval`은 로드 시 전 엔트리를 검증한다 — 한 줄이라도 무효면 전체 실행이 즉시 실패한다(fail-fast, 중복 `id` 거부).

| 필드 | 타입 | 필수 | 설명 |
| --- | --- | --- | --- |
| `id` | string | ✅ | 파일 내 고유 식별자 |
| `format` | string | ✅ | 9종 포맷 권장: `cef`/`leef`/`json`/`gelf`/`syslog`/`clf`/`welf`/`kv`/`csv` — API의 `fileFormat` 힌트로 전달되고 미스일 경우 자동 감지로 폴백 |
| `rawLog` | string | ✅ | 원시 로그 한 줄(비어 있으면 거부) — 잘라내지 않는다 |
| `label` | `attack`\|`benign` | ✅ | 정답 라벨 |
| `expectedAttackId` | string | ✅ | `attack`이면 기대 ATT&CK ID(비어 있으면 거부), `benign`이면 `""` |
| `acceptableAttackIds` | string[] | ✅ | 동급 기법 등 허용 ID 목록 — `benign`이면 `[]` |
| `sigmaRuleId` | string | — | 기대 Sigma 룰 ID(선택) |
| `note` | string | — | 라벨링 근거 메모(선택) |

템플릿: `eval/ground-truth.reallog.template.jsonl` — **placeholder 줄은 전부 교체 후 사용**한다
(그대로 실행하면 가짜 로그를 측정하게 된다). 템플릿 파일 자체는 추적하고, 실데이터 파일은
`.gitignore`(`eval/ground-truth.reallog*.jsonl` + 템플릿 예외)로 커밋 accidents를 차단한다.

## 2. 측정 절차

1. 실로그 확보 → 스키마대로 JSONL 변환(`rawLog`에 원시 줄 그대로, 로그당 1줄).
2. 라벨링: `attack`(기대 ATT&CK ID 필수) / `benign`. 동등하게 인정할 대체 ID는 `acceptableAttackIds`에 나열.
3. 실행(rate limit 대응 env 포함):
   ```
   API_RATE_LIMIT_MAX=5000 npm run eval -- --ground-truth eval/ground-truth.reallog.jsonl
   ```
4. 지표 확인: 탐지 재현율·미탐률·오탐률·정밀도·엄격 정확도 + deviation 목록
   (`reports/eval/eval-<timestamp>.json` — 타임스탬프 리포트는 git 제외).
5. 결과 반영처:
   - 트리거 임계값 재보정 검토 — `npm run backtest:p2`(생성셋 기준)의 보조 근거로 사용.
   - P3 피드백 루프(`docs/roadmap.md` §3 #3)의 오탐 라벨 환류 입력.

## 3. 주의사항(보안)

- 실로그에는 시크릿·개인정보·내부 토큰이 포함될 수 있다 — 실데이터 JSONL은 **커밋 금지**
  (`.gitignore` 패턴이 1차 차단, 포렌식·공유 전 마스킹 검토는 2차 가드).
- 측정 서버는 고립 spawn(포트 3212, `DATABASE_URL` 빈값 선점, `GEMINI` 키 제거, 임시 `DEV_DATA_DIR`)으로
  실행되므로 운영 스택·라이브 DB에 영향을 주지 않는다.
- 실로그가 없으면 이 워크스트림은 시작하지 않는다 — 생성셋으로 실정밀도를 대체 claimed 하지 않는다.
