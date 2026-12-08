# cert_ThreatGraph-SecOps 통합 재설계 및 지식 DB 구현 프롬프트

> 아래 프롬프트를 `https://github.com/kjh9171/cert_ThreatGraph-SecOps.git` 저장소를 연
> Cursor 또는 Claude Code에 그대로 입력하세요. 현재 배포본
> (https://certthreatgraph-secops.vercel.app/)의 라이트/다크 테마를 유지하면서
> 자산 중요도, 로그 분석, 이벤트 라벨링, 나만의 보안 지식 DB를 한 번에 연결합니다.

---

## Role & Context

당신은 `cert_ThreatGraph-SecOps` 저장소의 시니어 풀스택 보안 아키텍트입니다.

- Frontend: React 19, TypeScript(`strict`), Tailwind CSS v4, `lucide-react`
- Backend: Node.js `>=20.19`, Express 4(`server/app.ts`), `@google/genai`
- 분석 온톨로지: MITRE ATT&CK v16 × CAPEC v3.9 × STIX 2.1
- 기존 온톨로지 데이터: `src/data/knowledgeBase.ts`
- 기존 화면: `AttackNavigator`, `LogCollectionView`, `DetectionKillChainView`,
  `ThreatModelingView`, `OntologyExplorer`
- Python 지식 DB 엔진: `custom_security_kb/` (표준 라이브러리만 사용)
  - `python3 -m custom_security_kb ingest --input gold.jsonl --db kb.jsonl`
  - `python3 -m custom_security_kb prelabel --events events.jsonl --out enriched.jsonl`
  - `python3 -m custom_security_kb analyze --events events.jsonl --format markdown`
  - `python3 -m custom_security_kb pipeline --events events.jsonl --db kb.jsonl --promote-gold`

기존 5개 컴포넌트의 핵심 동작을 깨지 말고, 아래 4개 고도화 기능을 추가 구현하세요.

1. 자산 중요도(1.00x~2.00x) 설정 및 실시간 위협 점수 재계산
2. 수집 로그 분석 허브(시계열 추이, 출발지/목적지/포트 분포, 5단계 공격 흐름 도식화)
3. 수집 로그 이벤트별 데이터 라벨링(GOLD / AI_PRELABELED / BENIGN) 태깅 및 라벨 기반 필터링·분석 연계
4. 나만의 독점 보안 지식 DB(Gold 적재, 로컬 코사인 유사도 RAG 검색, Sigma YAML 룰 합성, STIX 2.1 내보내기)

---

## Tech Stack & Constraints

- React 19 함수형 컴포넌트, `React.FC<Props>` 패턴 유지
- TypeScript `strict: true`, **`any` 사용 금지**, `unknown` + 타입 가드 사용
- Tailwind CSS v4 유틸리티 클래스만 사용(새 CSS 파일 최소화)
- 아이콘은 `lucide-react`
- Express 4 라우트는 `server/app.ts`의 `createApiApp()`에 추가
- `@google/genai` 호출은 Structured JSON Output(`responseMimeType`, `responseSchema`) 사용
- 기존 `src/data/knowledgeBase.ts`의 export 구조 유지
- 기존 5개 컴포넌트의 props 계약을 가능한 한 유지(필요 시 optional prop 추가)
- 라이트/다크 모드 모두에서 대비(contrast) 유지: `bg-white dark:bg-slate-900`,
  `border-slate-200 dark:border-slate-800`, 텍스트 `slate-900 dark:slate-100`

---

## Security Requirements (필수)

1. 로그 수집 및 `@google/genai` 호출 **전** `server/utils/piiMasker.ts`로
   이메일, 전화번호, 주민등록번호, JWT/Bearer 토큰을 마스킹하세요.
2. 로그 내 XSS 페이로드(예: `<svg onload=...>`)는 React JSX 기본 텍스트 바인딩만 사용하세요.
   **`dangerouslySetInnerHTML` 사용 금지.**
3. `/api/labeling/prelabel`, `/api/kb/ingest` 요청은
   - 단건 로그 **16KB 초과** 또는
   - 배치 **500건 초과** 시 `413 Payload Too Large`를 반환하세요.
4. 멀티테넌시: 모든 KB 레코드/API 요청에 `tenant_id`를 전파하고, 검색·Sigma·STIX 내보내기에서
   테넌트를 선필터하세요.
5. 인증/인가: 운영 배포 시 `/api/kb/*`는 RBAC(`Viewer`, `Labeler`, `KB Admin`)을 적용하고,
   Gold 확정·적재는 `Labeler` 이상만 허용하세요. 로컬 데모에서는 헤더
   `x-tenant-id`, `x-role`로 시뮬레이션할 수 있습니다.
6. 감사 로그: `ingest`, `prelabel`, `sigma_generate`, `stix_export`, `gold_promote` 이벤트를
   구조화 로그로 남기되 PII 원문은 절대 남기지 마세요.

---

## Data Contracts

`src/types/security.ts`에 추가:

```ts
export type LabelStatus = 'GOLD' | 'AI_PRELABELED' | 'BENIGN' | 'PENDING';

export interface AssetConfig {
  assetId: string;
  name: string;
  tier: 'Crown Jewel' | 'Production Edge' | 'Internal Service' | 'Dev/Staging';
  criticalityWeight: number; // 1.00 ~ 2.00
  ports: number[];
  techStack: string[];
  ownerTeam: string;
}

export interface EnrichedSecurityEvent {
  id: string;
  timestamp: string;
  sourceType: LogSourceType;
  srcIp: string;
  dstAsset: AssetConfig;
  dstPort: number;
  attackType: string;
  attackId: string;
  tacticId: string;
  capecId: string;
  cweId: string;
  labelStatus: LabelStatus;
  confidence: number; // 0-100
  baseSeverity: number; // 1-10
  assetWeight: number; // 1.00-2.00
  riskScore: number; // baseSeverity * assetWeight
  reasoningKo: string;
}

export interface CustomKnowledgeRecord {
  recordId: string;
  tenantId: string;
  payloadHash: string; // SHA-256 of masked payload
  rawMasked: string;
  labelStatus: LabelStatus;
  attackId: string;
  capecId: string;
  cweId: string;
  confidence: number;
  ingestedAt: string;
}
```

`EnrichedSecurityEvent`는 기존 `AnalyzedEvent`를 대체하지 말고 **확장**하세요.
가능하면 `AnalyzedEvent`에 optional 필드(`labelStatus`, `dstPort`, `attackType`, `assetWeight`)를
추가하고, 신규 화면은 `EnrichedSecurityEvent`로 좁혀 사용하세요.

---

## Step-by-Step Implementation Plan

### 1. PII 마스킹 유틸

`server/utils/piiMasker.ts` 생성:

- `maskPII(text: string): string`
  - JWT: `\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b` → `[JWT_MASKED]`
  - 주민등록번호: `(?<!\d)\d{6}[- ]?[1-4]\d{6}(?!\d)` → `[RRN_MASKED]`
  - 이메일 → `[EMAIL_MASKED]`
  - 전화번호 → `[PHONE_MASKED]`
- `detectPII(text): { jwt: number; rrn: number; email: number; phone: number }`
- 마스킹 후 재검증(`detectPII(masked)`가 모두 0) 실패 시 `PIIMaskingError` throw
- 단위 테스트: `server/utils/piiMasker.test.ts` 또는 기존 테스트 러너에 맞춘 파일

### 2. Node 지식 DB 엔진 (프론트 연동용)

`server/services/customKbEngine.ts` 생성:

- `payloadHash(rawMasked): string` — Node `crypto.createHash('sha256')`
- `upsertRecord(record: CustomKnowledgeRecord): { added: boolean; reason?: string }`
  - `(tenantId, payloadHash)` 중복 제거
- `searchSimilar(query: string, opts: { tenantId: string; topK?: number; includeBenign?: boolean }): Array<{ record: CustomKnowledgeRecord; score: number }>`
  - 토큰화: `/[a-zA-Z0-9_./:-]+/g`
  - TF-IDF + 코사인 유사도(외부 의존성 금지)
- `generateSigmaDrafts(minSamples = 2): Array<{ ruleId: string; attackId: string; capecId: string; yaml: string }>`
  - 동일 `(tenantId, attackId, capecId)` 2건 이상 누적 시
  - `uuidv5` 대신 결정적 `sha1(tenant|attack|capec)` 기반 ID 사용 가능
- `exportStixBundle(tenantId: string): { type: 'bundle'; id: string; objects: unknown[] }`
  - `indicator`(SHA-256) → `attack-pattern`(ATT&CK/CAPEC) → `weakness`(CWE) → `relationship`
- 인메모리 저장 + `data/kb/*.jsonl` 파일 영속화(서버 권한이 있을 때)
- `custom_security_kb/`의 Python 엔진과 **동일한 JSONL 스키마**를 사용

### 3. Express API

`server/app.ts`의 `createApiApp()`에 추가:

| Method | Path | Body / Query | 응답 |
| --- | --- | --- | --- |
| POST | `/api/labeling/prelabel` | `{ events: RawLogEvent[], sourceIp?: string, tenantId?: string }` | `{ events: EnrichedSecurityEvent[], usedFallback: boolean }` |
| POST | `/api/kb/ingest` | `{ records: CustomKnowledgeRecord[] }` | `{ added: number, duplicates: number, rejected: number }` |
| POST | `/api/kb/search` | `{ query: string, topK?: number, includeBenign?: boolean }` | `{ matches: Array<{ record, score }> }` |
| GET | `/api/kb/sigma-drafts` | `?tenantId=&minSamples=` | `{ drafts: SigmaDraft[] }` |
| GET | `/api/kb/export-stix` | `?tenantId=` | STIX 2.1 Bundle JSON |

`/api/labeling/prelabel` 구현:

1. 입력 이벤트를 최대 500건으로 검증(초과 시 413).
2. 각 `rawLog`를 `maskPII`로 마스킹.
3. Sigma/휴리스틱 매칭 → ATT&CK/CAPEC/CWE 후보.
4. `customKbEngine.searchSimilar`로 과거 Gold 사례 보강.
5. `GEMINI_API_KEY`가 있으면 `@google/genai` Structured JSON Output으로 정밀 분류.
6. Gemini 오류/타임아웃 시 **Sigma + 로컬 RAG 결과로 폴백**하고 `AI_PRELABELED`를 반환.
   `usedFallback: true`로 표시.
7. 자산 가중치를 곱해 `riskScore` 재계산.

### 4. `src/components/AttackNavigator.tsx`

- 매트릭스 컨테이너에 `overflow-x-auto` 적용
- `탐지된 전술만 보기(Compact)` 토글
- 퀵 날짜 프리셋 `24h / 7d / 30d`
- 우측 상세 패널의 `T1190` 탐지 이력 클릭 시 매칭 CAPEC 강조
- `[지식 DB 라벨 검수]` 버튼 → `DataLabelingKBView`로 이동하는 optional callback prop
  (`onNavigateToKnowledgeDb?: () => void`) 추가
- 기존 props는 유지

### 5. `src/components/LogAnalysisView.tsx` (신규)

Props:

```ts
interface LogAnalysisViewProps {
  events: AnalyzedEvent[];
  assets: AssetConfig[];
  onPromoteGold: (eventId: string) => void;
  onNavigateToLabeling: () => void;
}
```

섹션:

1. **시계열 추이**
   - 이벤트 timestamp를 1시간 버킷으로 집계
   - SVG 또는 div 기반 막대/라인 차트(외부 차트 라이브러리 추가 금지)
   - 축·툴팁은 Tailwind로, 다크 모드 대비 유지
2. **목적지 포트 분포**
   - `443, 5432, 8080, 22`를 포함한 상위 포트
   - 가로 막대 + 건수 + 평균 위험도
3. **5단계 공격 흐름**
   - 카드: `Src IP → Dst Asset:Port → ATT&CK → CAPEC → CWE`
   - 각 단계는 `ArrowRight` 아이콘으로 연결
   - 공격 유형·라벨 상태·위험도 배지 표시
4. **로그 테이블**
   - 컬럼: 시간, 출발지 IP, 자산:포트, 공격 유형, ATT&CK/CAPEC/CWE, 라벨 상태, 위험도, 액션
   - 라벨 필터: `ALL / GOLD / AI_PRELABELED / BENIGN / PENDING`
   - 각 행에 `[Gold 확정]` 버튼(AI_PRELABELED/PENDING만)
   - `[Gold 확정]` 클릭 → `onPromoteGold(eventId)` → 즉시 지식 DB 반영 + `GOLD 확정` 필터에 표시
   - 원본 로그는 `<code>`/`<pre>` 텍스트로만 렌더링

### 6. `src/components/DataLabelingKBView.tsx` (신규)

Props:

```ts
interface DataLabelingKBViewProps {
  events: AnalyzedEvent[];
  assets: AssetConfig[];
  kbRecords: CustomKnowledgeRecord[];
  onUpdateAssetWeight: (assetId: string, weight: number) => void;
  onIngestRecords: (records: CustomKnowledgeRecord[]) => void;
  onPromoteGold: (eventId: string) => void;
}
```

섹션:

1. **자산 중요도 슬라이더**
   - 각 자산 `1.00x ~ 2.00x`, `step=0.05`
   - 변경 즉시 이벤트 위험도와 사이드바 가중치 동기화
2. **라벨링 검수 큐**
   - `PENDING` → `AI_PRELABELED` → `GOLD`/`BENIGN`
   - 다중 선택 후 일괄 Gold 확정
3. **자체 지식 DB 현황**
   - 레코드 수, ATT&CK/CAPEC/CWE 그룹 수, 테넌트
   - `payloadHash` 중복 표시
4. **로컬 RAG 테스트**
   - 쿼리 입력 → Top-3 유사 레코드와 코사인 점수 표시
   - 점수는 0~1, 소수점 4자리
5. **Sigma YAML 미리보기**
   - `(attackId, capecId)` 2건 이상 그룹에서 초안 생성
   - `<pre>`로만 표시, 복사 버튼
6. **STIX 2.1 내보내기**
   - `Blob` + `URL.createObjectURL`로 `stix-bundle.json` 다운로드
   - 내보내기 전 객체 수/관계 수 요약

### 7. `src/components/LogCollectionView.tsx`

- **에이전트 방식 제거**: `agentType`, `agentHost`, `collectorAgent`, `sourcePath` 필드와 UI를 사용하지 않는다.
- `LogCollectorConfig`를 로그 포맷 프로필로 유지: `vendor`, `fileFormat`, `samplePayload`, `parserNoteKo`
- 대상 자산은 로그의 `src/dst IP`, 포트, 호스트명에서 도출하고 고정 자산 선택 UI는 두지 않는다.
- 지원 포맷: `auto`, `syslog`, `cef`, `leef`, `json`, `csv`, `clf`, `welf`, `gelf`, `kv`
- 로그 파일 업로드 → 확장자/첫 줄 기반 포맷 자동 감지 → `/api/analyze-logs` 분석
- 자산 중요도 가중치 슬라이더(`1.00x~2.00x`) 추가
- 사이드바 가중치와 실시간 동기화(`onUpdateAssetWeight`)
- 도출된 자산에 대해서만 중요도 가중치 슬라이더를 노출하고, 업로드 전에는 빈 상태를 표시
- 기존 로그 소스 CRUD/배치 이력 동작 유지

### 8. `src/App.tsx`

- `ActiveSection`에 `'log-analysis' | 'data-labeling'` 추가
- 사이드바 메뉴:
  - `로그 분석 & 공격 흐름` (`Activity`/`ChartNoAxesCombined`)
  - `데이터 라벨링 & 지식 DB` (`Database`/`BrainCircuit`)
- `assetWeights` state를 사이드바·`LogCollectionView`·`DataLabelingKBView`가 공유
- `kbRecords` state와 `handlePromoteGold` 구현
- **런칭 데이터 모드 분리**:
  - `src/lib/runtimeMode.ts`의 `DEMO_MODE = import.meta.env.DEV`
  - 개발 모드에서만 `DEFAULT_LOG_COLLECTORS`, `INITIAL_EVENTS`, `INITIAL_BATCHES`,
    `REALTIME_STREAM_SAMPLES`, 시나리오 프리셋을 노출
  - 프로덕션 빌드에서는 빈 배열로 시작하고, 사용자가 업로드/분석한 로그만 표시
  - 개발 모드에서만 `DEMO DATA` 배지 표시
  - `DetectionKillChainView`의 실시간 샘플 탭과 시나리오 프리셋도 `DEMO_MODE`로 제한
  - 빈 상태 UI: “등록된 로그 소스가 없습니다”, “아직 분석된 로그가 없습니다”
- `handlePromoteGold`:
  1. 이벤트의 `labelStatus`를 `GOLD`로 변경
  2. 마스킹된 `rawLog`의 SHA-256 계산
  3. 중복이면 추가하지 않고 토스트로 알림
  4. 신규면 `kbRecords`에 추가하고 토스트 표시
- 기존 KPI 스트립에 `GOLD 라벨 수`, `지식 DB 레코드 수` 추가 가능

---

## Input / Output Examples & Edge Cases

### Example 1: Gold 확정

Input: `LogAnalysisView`에서 `LOG-1`
(`POST /api/v1/webhooks/preview?url=http://169.254.169.254/...`, `AI_PRELABELED`)의
`[Gold 확정]` 클릭.

Output:
- 해당 로그의 `labelStatus`가 `GOLD`로 변경
- `customKbEngine` 지식 DB 건수 +1
- `GOLD 확정` 필터에서 즉시 조회
- 토스트: `LOG-1을 Gold로 확정하고 지식 DB에 적재했습니다.`

### Example 2: 중복 Gold

동일 `rawMasked` 로그를 여러 번 Gold 확정해도 `payloadHash` 중복 체크로 지식 DB에는 1건만 존재.
토스트: `이미 지식 DB에 존재하는 페이로드입니다.`

### Edge Case 1: Gemini 키 없음/타임아웃

`GEMINI_API_KEY`가 없거나 타임아웃이 발생해도
Sigma 룰 + 로컬 `searchSimilar` 결과로 폴백해 `AI_PRELABELED`를 정상 생성.
API 응답에 `usedFallback: true` 포함. 500 에러로 전체 요청을 실패시키지 말 것.
위협 모델링(`/api/threat-model`)과 ATT&CK↔CAPEC 추론(`/api/infer-mapping`)도
로컬 온톨로지 폴백 결과를 반환해 메뉴가 빈 화면/오류로 남지 않게 한다.

### Edge Case 2: PII

원문에 이메일/전화번호/주민번호/JWT가 있어도 저장·표시·KB 적재에는 마스킹본만 사용.
원문은 메모리에서 마스킹 후 즉시 폐기.

### Edge Case 3: 대용량

단건 16KB 초과 또는 배치 500건 초과 시 413과 함께
`{ error: 'Payload too large', limit: '16KB per log / 500 events' }`.

### Edge Case 4: XSS

`<svg onload=alert(1)>`가 로그에 있어도 테이블/카드에서 텍스트로만 보이고 실행되지 않아야 함.
`dangerouslySetInnerHTML` 금지.

---

## Verification Criteria

- [ ] `npx tsc --noEmit` 타입 에러 0건
- [ ] `npm run build` Vite 프로덕션 빌드 성공
- [ ] 프로덕션 번들에 `EVT-9011` 등 데모 시드 문자열이 포함되지 않음
- [ ] `npm start`(프로덕션)에서 이벤트·배치·로그 소스가 빈 상태로 시작
- [ ] 개발 모드에서만 `DEMO DATA` 배지와 시나리오 프리셋 표시
- [ ] 라이트/다크 모드 전환 시 신규 차트, 공격 흐름 카드, 라벨 배지 가독성 유지
- [ ] `LOG-1` Gold 확정 → 지식 DB +1, GOLD 필터 조회
- [ ] 동일 로그 재확정 → 지식 DB 변화 없음
- [ ] `GEMINI_API_KEY` 제거 후 prelabel → `AI_PRELABELED` + `usedFallback: true`
- [ ] 16KB/500건 초과 → 413
- [ ] PII 4종 마스킹 확인
- [ ] XSS 페이로드 텍스트 렌더링 확인
- [ ] Python 엔진 호환:
  - [ ] `python3 -m custom_security_kb ingest --input <exported-gold>.jsonl --db kb.jsonl`
  - [ ] `python3 -m custom_security_kb pipeline --events <events>.jsonl --db kb.jsonl --promote-gold`
  - [ ] `python3 -m unittest discover -s custom_security_kb/tests -t .` 48개 통과

---

## Deliverables

1. 수정/신규 파일 목록과 각 파일의 역할 요약
2. 타입 정의 및 API 계약
3. 라이트/다크 테마를 유지한 UI 변경
4. 보안 통제(PII, XSS, 413, 테넌트 격리) 구현 근거
5. 검증 명령 실행 결과
6. 남은 리스크와 운영 전환 시 필요한 후속 작업

---

## Do Not

- 기존 5개 컴포넌트를 삭제하거나 이름을 바꾸지 말 것
- `any`를 사용하지 말 것
- `dangerouslySetInnerHTML`을 사용하지 말 것
- 외부 차트 라이브러리를 추가하지 말 것
- PII 원문을 로그/토스트/지식 DB에 남기지 말 것
- Gemini 호출 실패를 500으로만 처리하지 말 것(폴백 필수)
