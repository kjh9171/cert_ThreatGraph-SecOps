/**
 * [F08] 마이그레이션 러너.
 *
 * 적용 순서:
 * 1. Better Auth 코어 테이블(user/session/account/verification + 추가 필드
 *    role/tenantId) — `getMigrations`(better-auth/db/migration, 내장 Kysely
 *    어댑터 전용 API)로 생성/갱신한다.
 * 2. 애플리케이션 테이블(tenants/events/detections/labels/audit_logs)과
 *    RLS 정책 — server/db/schema.sql 을 node-postgres의 멀티 문장 프로토콜로
 *    한 번에 실행한다(schema.sql은 함수/달러-quoting을 쓰지 않는 일반 문장만
 *    사용하므로 안전하다).
 *
 * 실행: DATABASE_URL=postgres://... npx tsx server/db/migrate.ts
 * 되돌리기: DATABASE_URL=postgres://... npx tsx server/db/rollback.ts
 */
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { Pool } from 'pg';

const __dirname = dirname(fileURLToPath(import.meta.url));

async function main(): Promise<void> {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    console.error('DATABASE_URL 이 설정되지 않았습니다. Neon 연결 문자열(pooler)을 설정하세요.');
    process.exit(1);
  }

  // 1. Better Auth 코어 테이블 마이그레이션
  const { getBetterAuth } = await import('../auth.ts');
  const auth = getBetterAuth();
  if (!auth) {
    console.error('Better Auth 인스턴스를 초기화할 수 없습니다(DATABASE_URL 확인).');
    process.exit(1);
  }
  const { getMigrations } = await import('better-auth/db/migration');
  const { toBeCreated, toBeAdded, runMigrations } = await getMigrations(auth.options);
  if (toBeCreated.length === 0 && toBeAdded.length === 0) {
    console.log('[migrate] Better Auth 코어 테이블: 변경 사항 없음');
  } else {
    console.log(
      `[migrate] Better Auth 코어 테이블: 생성 예정 ${toBeCreated.length}개, 컬럼 추가 예정 ${toBeAdded.length}개`,
      toBeCreated.map((t) => t.table)
    );
    await runMigrations();
    console.log('[migrate] Better Auth 코어 테이블 마이그레이션 완료');
  }

  // 2. 애플리케이션 테이블 + RLS (멀티 문장 실행)
  // [P4] MIGRATION_SCHEMA_FILE로 스키마 파일을 선택한다 — 기본 schema.sql(Neon),
  //      TimescaleDB 타깃은 schema.timescale.sql(화이트리스트 외 값 거부).
  const ALLOWED_SCHEMA_FILES = ['schema.sql', 'schema.timescale.sql'] as const;
  const schemaFile = process.env.MIGRATION_SCHEMA_FILE ?? 'schema.sql';
  if (!(ALLOWED_SCHEMA_FILES as readonly string[]).includes(schemaFile)) {
    console.error(
      `[migrate] MIGRATION_SCHEMA_FILE은 ${ALLOWED_SCHEMA_FILES.join(' 또는 ')} 중 하나여야 합니다(받음: ${schemaFile})`
    );
    process.exit(1);
  }
  const pool = new Pool({ connectionString: databaseUrl });
  try {
    // TimescaleDB 타깃은 확장 생성을 별도 문장으로 먼저 실행한다 — 배치 내
    // CREATE EXTENSION과 하이퍼테이블 DDL의 트랜잭션 경계 문제를 회피한다
    // ( Timescale Cloud에서는 이미 설치된 확장이므로 no-op이 된다).
    if (schemaFile === 'schema.timescale.sql') {
      await pool.query('CREATE EXTENSION IF NOT EXISTS timescaledb');
    }
    const schemaSql = await readFile(join(__dirname, schemaFile), 'utf-8');
    await pool.query(schemaSql);
    console.log(`[migrate] 애플리케이션 테이블/RLS 정책 적용 완료 (server/db/${schemaFile})`);
  } finally {
    await pool.end();
  }
  console.log('[migrate] 전체 마이그레이션 완료');
}

main().catch((err) => {
  console.error('[migrate] 실패:', err);
  process.exit(1);
});
