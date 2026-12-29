# [P4] TimescaleDB 이관 스파이크 리포트

> 작성: 2026-12-29 · 상태: **완료(검증 22/22 통과)** · 재현: `server/db/timescale_smoke.ts`

## TL;DR

**이관은 가능하고, 앱 코드(persistStore) 수정은 0건이다.** 단, TimescaleDB 2.32에서
RLS와 컬럼스토어(압축)가 **상호 배타**이므로 멀티테넌시 격리(RLS)를 유지하려면
`audit_logs`는 **압축 없는 하이퍼테이블**로 구성해야 한다. 이 제약은 upstream 오픈
이슈([timescale/timescaledb#6827](https://github.com/timescale/timescaledb/issues/6827))로
추적되며, 해소 시 압축을 재활성화할 수 있다. 현 시점 권장안은 **"스파이크 결론 채택 +
보존 삭제 부하가 실측되는 시점에 이관"**이다(§5).

## 1. 배경과 방법

- 설계서 목표 아키텍처의 시계열 저장소(TimescaleDB) 이관 타당성을 **실측**으로 검증한다.
- 환경: 로컬 Docker `timescale/timescaledb:latest-pg16` (TimescaleDB **2.32.3**, Postgres **16.16**), 루프백 `127.0.0.1:5434`.
- 검증 스크립트: `server/db/timescale_smoke.ts` — 스키마 적용(멱등 2회), 실제
  `PostgresPersistStore`/`buildEventUpsertQuery` 전체 작업 흐름, 비슈퍼유저 앱 역할로
  RLS 교차 테넌트 격리, 하이퍼테이블 제약/보존/청크 삭제 실측. **22/22 통과**.

```bash
# 재현 방법(일회성 컨테이너 — 데이터는 보존하지 않는다)
docker run -d --name tg-timescale-spike -e POSTGRES_PASSWORD=spike \
  -p 127.0.0.1:5434:5432 timescale/timescaledb:latest-pg16
DATABASE_URL=postgres://postgres:spike@127.0.0.1:5434/postgres \
  npx tsx server/db/timescale_smoke.ts
docker rm -f tg-timescale-spike
```

## 2. 핵심 발견

### F1. RLS ⊕ 컬럼스토어(압축) 상호 배타 — 이관 설계의 최대 제약

TimescaleDB 2.32.3에서 양방향 모두 거부됨(스모크 E-section 실측 오류문 그대로):

| 순서 | 결과 |
| --- | --- |
| 압축 활성화 후 `ALTER TABLE ... ENABLE/FORCE ROW LEVEL SECURITY` | `operation not supported on hypertables that have columnstore enabled` |
| RLS 활성화 후 `ALTER TABLE ... SET (timescaledb.compress, ...)` | `columnstore cannot be used on table with row security` |

출처:
- 소스: `tsl/src/compression/create.c` → `validate_hypertable_for_compression()`이
  `ts_has_row_security()`일 때 ERROR (ERRCODE_FEATURE_NOT_SUPPORTED).
- 공식 문서: "ROW LEVEL SECURITY is not supported on chunks in the columnstore"
  (Tiger Data Docs — Hypercore limitations).
- upstream 이슈 [#6827 "RLS for hypertables with compression"](https://github.com/timescale/timescaledb/issues/6827) — 2024-04 오픈, **아직 오픈**.

**설계 결정**: 멀티테넌시 SaaS에서 RLS는 테넌트 격리의 비타협 통제(F08, OWASP
멀티테넌시 격리)이므로 **RLS를 유지하고 압축은 보류**한다. `audit_logs`는
압축 없는 하이퍼테이블(7일 청크)로 구성한다 — 시간 파티션, 청크 단위 보존 삭제,
파티션 프루닝 이득은 그대로다. 스모크는 이 제약을 **회귀 고정**한다(제한이 풀리면
단정이 깨져 문서 갱신 신호가 됨).

### F2. 하이퍼테이블 PK/유니크 제약은 파티션 컬럼을 반드시 포함 — events는 하이퍼테이블 불가

`events`의 벌크 upsert 계약은 `ON CONFLICT (tenant_id, id)`인데, 하이퍼테이블에서는
파티션 컬럼(`created_at`)을 포함하지 않는 유니크 제약이 금지된다(스모크 D-section 실측):

```
CREATE UNIQUE INDEX ... ON spike_ht (tenant_id, id)
  → cannot create a unique index without the column "created_at" (used in partitioning)

INSERT ... ON CONFLICT (tenant_id, id) DO UPDATE ...
  → there is no unique or exclusion constraint matching the ON CONFLICT specification
```

같은 id 재분석 시 `created_at`이 달라지면 청크 단위 멱등성이 깨진다. **`events`는
일반 테이블 유지가 정답**(현행 스키마와 동일). `detections`는 앱 코드에서 DB
읽기/쓰기가 없는 예약 테이블이라 스파이크 범위에서 제외(일반 테이블 유지).

### F3. 앱 코드 수정 0건 — persistStore가 그대로 동작

`PostgresPersistStore`(withTenant RLS 트랜잭션, 벌크 upsert, purgeExpired)와
`buildEventUpsertQuery`를 **한 줄도 수정하지 않고** TimescaleDB 위에서 전부 통과:

- 벌크 upsert + 배치 내 id 중복 last-write-wins 병합 ✓
- 라벨 upsert 왕복 ✓
- RLS 교차 테넌트 격리: events/labels/audit_logs(하이퍼테이블) 모두 0행 노출 ✓
  (하이퍼테이블의 청크는 부모 테이블 RLS 정책을 상속함을 실측 확인)
- `purgeExpired` 행 단위 DELETE(하이퍼테이블 포함) ✓
- 네이티브 보존 정책(`add_retention_policy`) 등록/해제 ✓ (잡 시스템 동작 확인)

### F4. 하이퍼테이블의 실익 = 청크 단위 보존 삭제

`drop_chunks(older_than => ...)`로 60일 전 청크가 **메타데이터 작업만으로** 제거됨
(스모크: 청크 2 → 1개, 현재 행만 잔존). 현행 `purgeExpired`의 행 단위 DELETE는
대규모에서 테이블 bloating·트랜잭션 부하가 있지만, 청크 드롭은 O(1)에 가깝다.
감사 로그 보존 정책(테넌트별 1/2년, F08)의 운영 비용이 크게 줄어드는 지점.

### F5. superuser는 RLS를 우회한다(FORCE 무력) — 앱 역할 설계 필수

스모크 중 검증: `postgres` 슈퍼유저로 연결하면 FORCE ROW LEVEL SECURITY가 적용되지
않아 교차 테넌트 조회가 통과된다. 이는 `schema.sql`/`schema.timescale.sql` 주석이
강조하는 "앱 DB 역할은 소유자·슈퍼유저가 아니어야 한다"의 실측 근거다. 프로덕션
연결 문자열은 반드시 전용 앱 역할(`NOSUPERUSER NOBYPASSRLS`, 테이블 비소유자)을
사용해야 한다.

## 3. 테이블별 판정

| 테이블 | 판정 | 근거 |
| --- | --- | --- |
| `tenants` | 일반 테이블 유지 | 상태 테이블(보존 설정·LLM 쿼터), 소량 |
| `events` | **일반 테이블 유지** | `ON CONFLICT (tenant_id, id)` 계약이 하이퍼테이블 제약과 양립 불가(F2) |
| `detections` | 일반 테이블 유지(예약) | 앱 코드 DB 미사용 — 향후 킬체인 스냅샷 시큐리티 테이블 |
| `labels` | 일반 테이블 유지 | 상태 테이블(upsert), 소량 |
| `audit_logs` | **하이퍼테이블(7일 청크, 압축 없음)** | append-only 시계열 + RLS⊕압축 배타(F1)로 압축 보류, 청크 보존 삭제 이득(F4) |

산출물: `server/db/schema.timescale.sql` — 위 판정을 반영한 TimescaleDB 타깃 스키마
(기존 `schema.sql`과 테이블/RLS 시맨틱 동일 + audit_logs 하이퍼테이블화).

## 4. 이관 경로

### 4.1 신규 배포(TimescaleDB/Timescale Cloud)

```bash
# Better Auth 코어 테이블 + 앱 테이블/RLS 동시 적용
MIGRATION_SCHEMA_FILE=schema.timescale.sql \
  DATABASE_URL=postgres://... npx tsx server/db/migrate.ts
```

- `migrate.ts`는 `MIGRATION_SCHEMA_FILE` 화이트리스트(`schema.sql` | `schema.timescale.sql`)만 허용.
- Timescale 타깃은 확장을 별도 문장으로 먼저 생성한다(배치 내 CREATE EXTENSION과
  하이퍼테이블 DDL의 트랜잭션 경계 회피). Timescale Cloud에서는 관리자가 확장
  설치를 대행하므로 `CREATE EXTENSION IF NOT EXISTS`가 no-op이 된다.
- 앱 연결은 전용 앱 역할(비소유·비슈퍼유저) — F5.

### 4.2 기존 Neon 데이터 → Timescale(장기, 현재 비권장)

`audit_logs`만 하이퍼테이블로 전환하는 경로(데이터 보존):

```sql
-- 1) PK 확장(파티션 컬럼 포함) — 기존 id 값은 보존
ALTER TABLE audit_logs DROP CONSTRAINT audit_logs_pkey;
ALTER TABLE audit_logs ADD PRIMARY KEY (tenant_id, created_at, id);
-- 2) 하이퍼테이블 변환(기존 데이터 마이그레이션)
SELECT create_hypertable('audit_logs', 'created_at',
  chunk_time_interval => INTERVAL '7 days', migrate_data => TRUE);
-- 3) RLS 정책은 그대로 유지(하이퍼테이블이 상속) — 단, 압축은 활성화하지 않는다(F1)
```

`events`/`labels`/`detections`/`tenants`는 스키마가 동일하므로 변환 불필요
(JSONB payload·RLS 정책 그대로). Better Auth 코어 테이블도 동일.

### 4.3 롤백

`server/db/rollback.ts`(rollback.sql) 변경 불필요 — 하이퍼테이블은 `DROP TABLE`로
함께 제거되고 청크·잡까지 정리된다.

## 5. 권장안과 발동 조건

**현 시점: 이관하지 않는다.** Neon(서버리스 Postgres + RLS)은 현재 규모에서 충분히
충족되며, 이관의 실익은 보존 삭제 부하가 발생하기 시작한다.

실측 기반 **이관 발동 조건**(하나라도 충족하면 §4.2 경로로 이관 착수):

1. `audit_logs` 행 수가 **수천만 건**을 넘어 `purgeExpired`의 행 단위 DELETE가
   운영 부하(트랜잭션 시간·bloating·autovacuum 압박)를 만들기 시작할 때.
2. 감사 로그 보존(1/2년)이 **컴플라이언스 자동 증빙**(ISMS-P/ISO27001 로그 보존
   정책)으로 요구되어 네이티브 보존 정책·파티션 정리가 필요해질 때.
3. 이벤트 시계열 분석(시간 청크 집계·연속 집계) 요구가 설계서 목표 아키텍처의
   TimescaleDB 기능(continuous aggregates 등)을 필요로 할 때.

**작업량 추정**: 이관 자체(스키마 변환 + 연결 역할 전환 + smoke 재실행)는 **0.5~1일**.
그 외 비용은 인프라(Timescale Cloud Cluster 또는 자체 호스트) 운영 부담이며, 1인
개발 체감 비용은 이보다 크다 — 발동 조건 충족 전까지 현행 유지가 합리적.

## 6. 미검증 항목(후속 과제)

- 프로덕션 규모(억 건)에서의 청크 드롭/압축 성능 — 스파이크는 기능 검증만 수행.
- Timescale Cloud 관리형 특이사항(확장 설치 권한, 커넥션 풀러 동작) — 실계정 확인 필요.
- Neon → Timescale 데이터 복사 도구(`pg_dump`/_logical replication) 실측 — §4.2는
  스키마 변환 경로까지만 검증.
- Better Auth 코어 테이블의 Timescale 이관 — 코어 테이블은 RLS 대상이 아니므로
  변환 불필요하되, 실전환 리허설에서 재확인.

## 7. 참고

- 검증 스크립트: `server/db/timescale_smoke.ts`(22 checks)
- 타깃 스키마: `server/db/schema.timescale.sql`
- 현행 스키마: `server/db/schema.sql`(Neon + RLS)
- TimescaleDB 소스: [tsl/src/compression/create.c — validate_hypertable_for_compression](https://github.com/timescale/timescaledb/blob/tsl-2.32.3/tsl/src/compression/create.c)
- Tiger Data Docs: Altering hypertables with columnstore enabled / Hypercore limitations
- upstream 이슈: [timescale/timescaledb#6827 — RLS for hypertables with compression](https://github.com/timescale/timescaledb/issues/6827)
