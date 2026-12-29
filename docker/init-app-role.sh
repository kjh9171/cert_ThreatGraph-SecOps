#!/bin/sh
# postgres 컨테이너 최초 기동 시 1회 실행 — 앱 전용 역할(tg_app) 생성.
# tg_app은 슈퍼유저가 아니고 테이블 소유자도 아니므로 FORCE RLS가 강제된다.
# (테이블 생성은 이후 앱 진입점이 관리자 계정으로 수행하고 권한을 부여한다.)
set -eu

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v app_password="$TG_APP_PASSWORD" <<'SQL'
SELECT format(
  'CREATE ROLE tg_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE',
  :'app_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tg_app')
\gexec
SQL
