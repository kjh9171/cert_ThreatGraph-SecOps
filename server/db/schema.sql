-- ============================================================================
-- [F08] ThreatGraph SecOps 애플리케이션 테이블 마이그레이션 (Neon Postgres)
--
-- 적용: `npx tsx server/db/migrate.ts` (Better Auth 코어 테이블은 이 스크립트가
--       Better Auth CLI와 동일한 마이그레이션으로 함께 생성한다.)
-- 되돌리기: `npx tsx server/db/rollback.ts`
--
-- 전제 조건(중요):
-- - 이 테이블에 접근하는 앱 DB 역할은 테이블 소유자(OWNER)가 아니어야 한다.
--   Postgres에서 OWNER는 RLS를 우회하므로, 전용 앱 역할을 만들고 아래
--   FORCE ROW LEVEL SECURITY와 함께 사용해야 행 수준 보안이 실제로 강제된다.
-- - 앱은 트랜잭션 안에서 set_config('app.tenant_id', $tenantId, true) 를
--   실행한 뒤 쿼리한다(server/db/persistStore.ts의 withTenant 참조).
-- ============================================================================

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

-- ── 이벤트(수집·분석 결과) ─────────────────────────────────────────────────
-- users 테이블은 Better Auth 코어 테이블(user)이 담당하며, 역할(role)·테넌트
-- (tenantId)는 user의 추가 필드로 저장한다(F07).
CREATE TABLE IF NOT EXISTS events (
  tenant_id  TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id         TEXT NOT NULL,
  payload    JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_events_tenant_created ON events (tenant_id, created_at);

-- ── 탐지 결과(킬체인/상관분석 스냅샷) ──────────────────────────────────────
CREATE TABLE IF NOT EXISTS detections (
  tenant_id  TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  id         TEXT NOT NULL,
  event_id   TEXT NOT NULL,
  payload    JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_detections_tenant_event ON detections (tenant_id, event_id);

-- ── 라벨(오탐/true-positive 검토 결과) ────────────────────────────────────
CREATE TABLE IF NOT EXISTS labels (
  tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  event_id     TEXT NOT NULL,
  label_status TEXT NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, event_id)
);

-- ── 감사 로그(접속기록) ────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS audit_logs (
  id          BIGSERIAL PRIMARY KEY,
  tenant_id   TEXT NOT NULL,
  actor_email TEXT NOT NULL DEFAULT '',
  action      TEXT NOT NULL,
  target      TEXT NOT NULL DEFAULT '',
  detail      JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_logs (tenant_id, created_at);

-- ── 자율 응답 예산/쿨다운 상태(P2 스캐폴딩 → P3 영속화) ──────────────────────
-- 테넌트당 1행의 hot state다. budget_stamps는 예산 슬라이딩 윈도우 내 예약
-- 시각(epoch ms) 배열, cooldown은 [sourceIp, 마지막 실행 시각(epoch ms)] 배열.
-- 실행 이력(audit_logs, action='agent_auto_respond')과 분리된 운영 상태이며,
-- 재시작 후에도 예산/쿨다운이 복구되도록 persistStore가 읽고 쓴다.
CREATE TABLE IF NOT EXISTS auto_respond_state (
  tenant_id      TEXT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  budget_stamps  JSONB NOT NULL DEFAULT '[]'::jsonb,
  cooldown       JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================================
-- 행 수준 보안(RLS): 모든 앱 테이블은 current_setting('app.tenant_id')와
-- 같은 테넌트의 행만 읽고 쓸 수 있다. 앱 연결은 반드시 withTenant()를 통해
-- set_config('app.tenant_id', ..., true)를 트랜잭션 범위로 설정해야 한다.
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
