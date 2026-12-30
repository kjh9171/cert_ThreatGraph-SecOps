-- ============================================================================
-- [P4] ThreatGraph SecOps — TimescaleDB 타깃 스키마 (스파이크 산출물)
--
-- 기반: server/db/schema.sql (Neon Postgres) — 테이블/RLS 시맨틱은 동일하고,
--       감사 로그(audit_logs)만 TimescaleDB 하이퍼테이블로 전환한다.
--
-- 적용(신규 배포):
--   DATABASE_URL=postgres://... npx tsx server/db/migrate.ts
--   (MIGRATION_SCHEMA_FILE=schema.timescale.sql 로 선택 — migrate.ts 화이트리스트)
--   주의: CREATE EXTENSION은 슈퍼유저 권한이 필요하다. Timescale Cloud/도커
--   이미지에서는 기본 슈퍼유저로 실행하거나 관리자에게 사전 설치 요청.
--
-- 되돌리기: server/db/rollback.ts (하이퍼테이블은 DROP TABLE로 함께 제거된다)
--
-- 테이블별 판정 근거(스파이크 실측 — docs/spikes/P4-timescaledb.md):
-- - events/labels/detections/tenants: 상태 테이블(upsert·RLS 스칼라) → 일반 테이블 유지.
--   hypertable은 파티션 컬럼이 PK/유니크 제약에 포함되어야 하는데, events의
--   ON CONFLICT (tenant_id, id) 계약은 created_at을 포함할 수 없다(실측 오류 확인).
-- - audit_logs: append-only 시계열 → 하이퍼테이블(7일 청크) + 컬럼스토어 압축(30일).
--   PK는 파티션 컬럼을 포함해야 하므로 (tenant_id, created_at, id)로 확장.
--
-- 전제 조건(schema.sql과 동일):
-- - 앱 DB 역할은 테이블 소유자가 아니어야 하며 FORCE ROW LEVEL SECURITY와 함께
--   사용해야 RLS가 실제로 강제된다.
-- - 앱은 트랜잭션 안에서 set_config('app.tenant_id', $1, true) 후 쿼리한다.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS timescaledb;

-- ── 테넌트 ────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS tenants (
  id                    TEXT PRIMARY KEY,
  name                  TEXT NOT NULL DEFAULT '',
  -- 접속기록(감사 로그) 보존 기간: 1년 기본, 2년 설정 지원
  audit_retention_years INTEGER NOT NULL DEFAULT 1 CHECK (audit_retention_years IN (1, 2)),
  -- 로그 원문(events.payload 내 rawLog) 보존 기간(일). 0이면 즉시 삭제 정책.
  raw_log_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (raw_log_retention_days >= 0),
  -- [F09] 테넌트별 LLM 사용 여부와 일일 한도
  llm_enabled           BOOLEAN NOT NULL DEFAULT TRUE,
  llm_daily_limit       INTEGER NOT NULL DEFAULT 1000 CHECK (llm_daily_limit >= 0),
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 기본 테넌트 부트스트랩 — RLS 활성화 전에 수행해야 정책의 영향을 받지 않는다.
INSERT INTO tenants (id, name) VALUES ('default', '기본 테넌트')
ON CONFLICT (id) DO NOTHING;

-- ── 이벤트(수집·분석 결과) — 일반 테이블 유지 ──────────────────────────────
-- users 테이블은 Better Auth 코어 테이블(user)이 담당하며, 역할(role)·테넌트
-- (tenantId)는 user의 추가 필드로 저장한다(F07).
-- hypertable 미전환 사유: 벌크 upsert가 ON CONFLICT (tenant_id, id) 계약인데,
-- hypertable의 PK/유니크 제약은 파티션 컬럼(created_at)을 반드시 포함해야 한다.
CREATE TABLE IF NOT EXISTS events (
  tenant_id  TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id         TEXT NOT NULL,
  payload    JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_events_tenant_created ON events (tenant_id, created_at);

-- ── 탐지 결과(킬체인/상관분석 스냅샷) — 예약 테이블(현재 앱 코드 미사용) ────
CREATE TABLE IF NOT EXISTS detections (
  tenant_id  TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id         TEXT NOT NULL,
  event_id   TEXT NOT NULL,
  payload    JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_detections_tenant_event ON detections (tenant_id, event_id);

-- ── 라벨(오탐/true-positive 검토 결과) — 상태 테이블 → 일반 유지 ───────────
CREATE TABLE IF NOT EXISTS labels (
  tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  event_id     TEXT NOT NULL,
  label_status TEXT NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, event_id)
);

-- ── 감사 로그(접속기록) — TimescaleDB 하이퍼테이블 ─────────────────────────
-- append-only 시계열이므로 하이퍼테이블 이득(시간 파티션 7일 청크, 청크 단위
-- 보존 삭제 = drop_chunks, 파티션 프루닝)을 취한다.
--
-- [P4 스파이크 실측 결론] RLS와 컬럼스토어(압축)는 상호 배타다 — 양방향 모두
-- 거부됨(TimescaleDB 2.32.3, 출처: tsl/src/compression/create.c의
-- validate_hypertable_for_compression + 공식 문서 + upstream 이슈 #6827 오픈):
--   - 압축 활성화 후 ENABLE/FORCE ROW LEVEL SECURITY
--     → "operation not supported on hypertables that have columnstore enabled"
--   - RLS 활성화 후 SET (timescaledb.compress)
--     → "columnstore cannot be used on table with row security"
-- 멀티테넌시 SaaS에서 RLS는 테넌트 격리의 비타협 통제(F08)이므로 RLS를 유지하고
-- 압축은 보류한다(#6827 해소 시 재검토 — 상세는 docs/spikes/P4-timescaledb.md).
--
-- PK는 파티션 컬럼을 포함해야 하므로 (tenant_id, created_at, id)로 확장.
-- id는 BIGSERIAL 유지(앱은 id를 조회하지 않고 insert만 수행).
CREATE TABLE IF NOT EXISTS audit_logs (
  id          BIGSERIAL,
  tenant_id   TEXT NOT NULL,
  actor_email TEXT NOT NULL DEFAULT '',
  action      TEXT NOT NULL,
  target      TEXT NOT NULL DEFAULT '',
  detail      JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, created_at, id)
);
SELECT create_hypertable(
  'audit_logs',
  'created_at',
  chunk_time_interval => INTERVAL '7 days',
  if_not_exists => TRUE
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_logs (tenant_id, created_at);

-- ── 자율 응답 예산/쿨다운 상태(P2 스캐폴딩 → P3 영속화) ──────────────────────
-- schema.sql과 동일 — 테넌트당 1행 hot state이므로 하이퍼테이블 대상이 아니다.
CREATE TABLE IF NOT EXISTS auto_respond_state (
  tenant_id      TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  budget_stamps  JSONB NOT NULL DEFAULT '[]'::jsonb,
  cooldown       JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- [보류] 컬럼스토어 압축 — RLS 테이블에는 적용 불가(위 실측 결론 참조).
-- upstream #6827 해소 후 재검토할 때의 참고안(현재는 문서화용 주석):
-- ALTER TABLE audit_logs SET (
--   timescaledb.compress,
--   timescaledb.compress_segmentby = 'tenant_id',
--   timescaledb.compress_orderby = 'created_at DESC, id DESC'
-- );
-- SELECT add_compression_policy('audit_logs', INTERVAL '30 days', if_not_exists => TRUE);

-- [선택] 네이티브 보존 안전망 — 최대 설정치(2년) 초과 청크 자동 삭제.
-- 테넌트별 보존(1/2년)은 앱 purgeExpired가 관리하므로 기본은 비활성 상태로 둔다.
-- SELECT add_retention_policy('audit_logs', INTERVAL '730 days', if_not_exists => TRUE);

-- ============================================================================
-- 행 수준 보안(RLS): schema.sql과 동일 — 모든 앱 테이블은
-- current_setting('app.tenant_id')와 같은 테넌트의 행만 읽고 쓸 수 있다.
-- 하이퍼테이블에도 동일하게 적용되며, 청크는 부모 테이블 정책을 상속한다(실측 확인).
-- ============================================================================
ALTER TABLE tenants      ENABLE ROW LEVEL SECURITY;
ALTER TABLE events       ENABLE ROW LEVEL SECURITY;
ALTER TABLE detections   ENABLE ROW LEVEL SECURITY;
ALTER TABLE labels       ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs   ENABLE ROW LEVEL SECURITY;
ALTER TABLE auto_respond_state ENABLE ROW LEVEL SECURITY;

-- 소유자조차 RLS를 우회하지 않도록 FORCE를 적용한다.
ALTER TABLE tenants      FORCE ROW LEVEL SECURITY;
ALTER TABLE events       FORCE ROW LEVEL SECURITY;
ALTER TABLE detections   FORCE ROW LEVEL SECURITY;
ALTER TABLE labels       FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_logs   FORCE ROW LEVEL SECURITY;
ALTER TABLE auto_respond_state FORCE ROW LEVEL SECURITY;

-- tenants: 자기 테넌트 행만 조회/수정
DROP POLICY IF EXISTS tenant_isolation ON tenants;
CREATE POLICY tenant_isolation ON tenants
  USING (id = current_setting('app.tenant_id', true))
  WITH CHECK (id = current_setting('app.tenant_id', true));

-- events/detections/labels/audit_logs: tenant_id 일치 행만 접근
DROP POLICY IF EXISTS tenant_isolation ON events;
CREATE POLICY tenant_isolation ON events
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON detections;
CREATE POLICY tenant_isolation ON detections
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON labels;
CREATE POLICY tenant_isolation ON labels
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON audit_logs;
CREATE POLICY tenant_isolation ON audit_logs
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON auto_respond_state;
CREATE POLICY tenant_isolation ON auto_respond_state
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
