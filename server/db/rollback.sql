-- ============================================================================
-- [F08] 애플리케이션 테이블 롤백 스크립트
-- 적용: `npx tsx server/db/rollback.ts`
-- 주의: 앱 데이터(events/detections/labels/audit_logs)가 모두 삭제된다.
--       Better Auth 코어 테이블(user/session/account/verification)과
--       tenants 테이블은 의도적으로 보존한다(재적용 시 데이터 재구성 비용 방지).
-- ============================================================================

DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS labels;
DROP TABLE IF EXISTS detections;
DROP TABLE IF EXISTS events;
DROP TABLE IF EXISTS auto_respond_state;

-- RLS 정책과 FORCE 상태는 테이블 드롭으로 함께 제거된다.
-- tenants 보존: 재마이그레이션 시 ON CONFLICT DO NOTHING으로 재사용된다.
