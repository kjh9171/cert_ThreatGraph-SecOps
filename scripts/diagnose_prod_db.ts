/**
 * 운영 DB 직접 진단 — persist/events 500의 실제 원인을 확인한다.
 * 실행: node --env-file=.env --import tsx scripts/diagnose_prod_db.ts
 *
 * 모든 쓰기 시도는 트랜잭션 안에서 수행하고 반드시 ROLLBACK한다(데이터 미작성).
 * RLS가 FORCE이므로 app.tenant_id를 트랜잭션 범위에서 설정한 뒤 조회한다.
 */
import { Pool } from 'pg';

const url = process.env.DATABASE_URL;
if (!url) {
  console.error('치명 오류: DATABASE_URL이 없습니다.');
  process.exit(1);
}
const pool = new Pool({ connectionString: url });
const client = await pool.connect();
try {
  await client.query('BEGIN');

  // 1) certlab 스코프에서 보이는 tenants 행
  await client.query("SELECT set_config('app.tenant_id', 'certlab', true)");
  const certlabTenants = await client.query('SELECT id, name FROM tenants ORDER BY id');
  console.log('[certlab 스코프] tenants 행:', JSON.stringify(certlabTenants.rows));

  // 2) default 스코프에서 보이는 tenants 행 (부트스트랩 행 확인)
  await client.query("SELECT set_config('app.tenant_id', 'default', true)");
  const defaultTenants = await client.query('SELECT id, name FROM tenants ORDER BY id');
  console.log('[default 스코프] tenants 행:', JSON.stringify(defaultTenants.rows));

  // 3) events 테이블 스키마/제약 확인 (RLS 무관한 catalog 조회)
  const cols = await client.query(
    `SELECT column_name, data_type, is_nullable
     FROM information_schema.columns
     WHERE table_name = 'events' ORDER BY ordinal_position`
  );
  console.log('[events 컬럼]', JSON.stringify(cols.rows));
  const constraints = await client.query(
    `SELECT conname, contype, pg_get_constraintdef(oid) AS def
     FROM pg_constraint WHERE conrelid = 'events'::regclass`
  );
  console.log('[events 제약]', JSON.stringify(constraints.rows));

  // 4) 실제 saveEvents와 동일한 INSERT를 트랜잭션内で 시도 → 오류捕获 후 ROLLBACK
  await client.query("SELECT set_config('app.tenant_id', 'certlab', true)");
  try {
    const probe = await client.query(
      `INSERT INTO events (tenant_id, id, payload)
       VALUES ($1, $2, $3::jsonb)
       ON CONFLICT (tenant_id, id) DO UPDATE SET payload = EXCLUDED.payload`,
      ['certlab', '__diag_probe__', JSON.stringify({ probe: true })]
    );
    console.log('[INSERT 프로브] 성공 rowCount=', probe.rowCount, '(아래에서 ROLLBACK 예정)');
  } catch (err) {
    console.log('[INSERT 프로브] 실패 — 실제 오류:', (err as Error).message);
    const code = (err as { code?: string }).code;
    if (code) console.log('[INSERT 프로브] SQLSTATE:', code);
  }

  await client.query('ROLLBACK');
  console.log('ROLLBACK 완료 — 어떤 데이터도 기록되지 않음');
} finally {
  client.release();
  await pool.end();
}