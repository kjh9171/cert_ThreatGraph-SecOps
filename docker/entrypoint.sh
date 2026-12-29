#!/bin/sh
# 앱 컨테이너 진입점:
# 1) DB 연결 대기 → 2) 관리자 계정으로 마이그레이션(소유자=관리자)
# 3) 앱 계정(tg_app)에 권한 부여 → 4) 앱 계정으로 서버 기동
# 앱이 소유자가 아닌 역할로 접속해야 FORCE RLS가 실제로 강제된다
# (슈퍼유저/소유자는 RLS를 우회한다 — server/db/schema.sql 전제 조건 참조).
set -eu

export TG_DB_ADMIN_URL="postgresql://${TG_DB_ADMIN_USER}:${TG_DB_ADMIN_PASSWORD}@db:5432/${TG_DB_NAME}"
export TG_DB_APP_URL="postgresql://${TG_DB_APP_USER}:${TG_DB_APP_PASSWORD}@db:5432/${TG_DB_NAME}"

echo "[entrypoint] 데이터베이스 연결 대기 중..."
attempt=0
until node --input-type=module -e 'import pg from "pg"; const p = new pg.Pool({ connectionString: process.env.TG_DB_ADMIN_URL }); try { await p.query("SELECT 1"); await p.end(); process.exit(0); } catch { process.exit(1); }'; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then
    echo "[entrypoint] 데이터베이스 연결 실패 (30회 재시도 초과)" >&2
    exit 1
  fi
  sleep 2
done

echo "[entrypoint] 마이그레이션 적용 (관리자 계정)..."
DATABASE_URL="$TG_DB_ADMIN_URL" npx tsx server/db/migrate.ts

echo "[entrypoint] 앱 계정 권한 부여..."
node docker/grant-app-role.mjs

export DATABASE_URL="$TG_DB_APP_URL"
echo "[entrypoint] ThreatGraph SecOps 서버 기동 (PORT=${PORT})..."
exec npx tsx server.ts
