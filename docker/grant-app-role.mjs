// 마이그레이션(관리자 계정)으로 생성한 테이블에 앱 계정(tg_app) 권한을 부여한다.
// 역할 이름은 환경 변수에서 오지만 식별자 화이트리스트로 검증한 뒤에만 쿼리에 결합한다
// (값은 파라미터 바인딩 대상이 아니므로 엄격한 형식 검증으로 주입을 차단한다).
import pg from 'pg';

const appUser = process.env.TG_DB_APP_USER || 'tg_app';
if (!/^[a-z_][a-z0-9_]*$/.test(appUser) || appUser.length > 63) {
  console.error(`[grant] 유효하지 않은 앱 DB 사용자 이름: ${appUser}`);
  process.exit(1);
}

const pool = new pg.Pool({ connectionString: process.env.TG_DB_ADMIN_URL });
try {
  await pool.query(`
    GRANT USAGE ON SCHEMA public TO "${appUser}";
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO "${appUser}";
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "${appUser}";
    ALTER DEFAULT PRIVILEGES IN SCHEMA public
      GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "${appUser}";
    ALTER DEFAULT PRIVILEGES IN SCHEMA public
      GRANT USAGE, SELECT ON SEQUENCES TO "${appUser}";
  `);
  console.log(`[grant] 앱 계정(${appUser}) 권한 부여 완료`);
} finally {
  await pool.end();
}
