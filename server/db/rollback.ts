/**
 * [F08] 롤백 러너 — server/db/rollback.sql 을 실행한다.
 * 실행: DATABASE_URL=postgres://... npx tsx server/db/rollback.ts
 */
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { Pool } from 'pg';

const __dirname = dirname(fileURLToPath(import.meta.url));

async function main(): Promise<void> {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    console.error('DATABASE_URL 이 설정되지 않았습니다.');
    process.exit(1);
  }
  const pool = new Pool({ connectionString: databaseUrl });
  try {
    const sql = await readFile(join(__dirname, 'rollback.sql'), 'utf-8');
    await pool.query(sql);
    console.log('[rollback] 애플리케이션 테이블 드롭 완료 (audit_logs/labels/detections/events/auto_respond_state)');
    console.log('[rollback] tenants 및 Better Auth 코어 테이블은 보존되었습니다.');
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error('[rollback] 실패:', err);
  process.exit(1);
});
