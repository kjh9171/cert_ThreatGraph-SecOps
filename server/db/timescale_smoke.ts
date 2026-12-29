/**
 * [P4] TimescaleDB 이관 스파이크 — 실측 검증 스크립트(스파이크 산출물).
 *
 * 목적: schema.timescale.sql(하이퍼테이블 audit_logs + RLS)를 실제
 * TimescaleDB 위에서 검증하고, "앱 코드(persistStore) 수정 없이 이관 가능한가"에
 * 대한 답을 실측으로 확보한다. 결과 요약은 docs/spikes/P4-timescaledb.md에 기록.
 *
 * 사용법(임시 컨테이너 기준 — 데이터는 일회성):
 *   1) docker run -d --name tg-timescale-spike \
 *        -e POSTGRES_PASSWORD=spike -p 127.0.0.1:5434:5432 \
 *        timescale/timescaledb:latest-pg16
 *   2) DATABASE_URL=postgres://postgres:spike@127.0.0.1:5434/postgres \
 *        npx tsx server/db/timescale_smoke.ts
 *   3) docker rm -f tg-timescale-spike
 *
 * 검증 항목:
 *   A. 스키마 적용(멱등성 2회) + 확장/하이퍼테이블/청크 인터벌 확인
 *   B. 앱 역할(비소유·비슈퍼유저)로 실제 persistStore 전체 작업 흐름
 *      (upsertTenant/saveEvents/buildEventUpsertQuery/loadEvents/saveLabels/
 *       writeAudit/setRetention/purgeExpired)
 *   C. RLS 교차 테넌트 격리(일반 테이블 + 하이퍼테이블)
 *   D. hypertable 제약 실측: 파티션 컬럼 미포함 유니크 인덱스 / ON CONFLICT 거부
 *      → events의 ON CONFLICT (tenant_id, id) 계약이 왜 하이퍼테이블과 양립
 *        불가한지의 근거
 *   E. 감사 로그 하이퍼테이블 운영 실측:
 *      - 시간 파티션 청크 분산(현재 + 60일 전)
 *      - RLS ⊕ 컬럼스토어 상호 배타 제약 고정(upstream #6827 — 제한이 풀리면
 *        이 단정이 깨지며 스파이크 문서 갱신 신호가 된다)
 *      - 네이티브 보존 정책 등록/해제
 *      - drop_chunks 청크 단위 보존 삭제(행 단위 DELETE 대비 이득)
 *
 * 종료 코드: 모든 검증 통과 0, 실패 1, 설정 오류 2.
 */
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { Pool, type PoolClient } from 'pg';
import assert from 'node:assert/strict';
import { getPersistStore, resetPersistStore, buildEventUpsertQuery } from './persistStore.ts';

const __dirname = dirname(fileURLToPath(import.meta.url));

/** 스파이크 컨테이너 전용 상수 — 실제 시크릿이 아니다(일회성 로컬 컨테이너). */
const APP_ROLE = 'tg_app_spike';
const APP_ROLE_PASSWORD = 'spike-only-local';

interface CheckResult {
  name: string;
  ok: boolean;
  detail: string;
}

const results: CheckResult[] = [];

function record(name: string, ok: boolean, detail?: string): void {
  results.push({ name, ok, detail: detail ?? '' });
  console.log(`  ${ok ? '✓' : '✗'} ${name}${detail ? ` — ${detail}` : ''}`);
}

/** 기대 실패(제약 거부) 검증 — 오류 메시지가 비어 있지 않으면 통과. */
async function expectFailure(
  client: Pool | PoolClient,
  sql: string,
  params: unknown[],
  name: string,
  hint: string
): Promise<void> {
  try {
    await client.query(sql, params);
    record(name, false, `기대 실패했으나 성공함 (${hint})`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    record(name, true, message.split('\n')[0]);
  }
}

async function main(): Promise<void> {
  const adminUrl = process.env.DATABASE_URL;
  if (!adminUrl) {
    console.error('DATABASE_URL 이 필요합니다(슈퍼유저 — 스파이크 컨테이너 예시 상단 주석 참조).');
    process.exit(2);
  }

  // 앱 역할 접속 문자열 — 관리 URL에서 사용자명/비밀번호를 스파이크 역할 값으로 교체.
  const appUrl = new URL(adminUrl);
  appUrl.username = APP_ROLE;
  appUrl.password = APP_ROLE_PASSWORD;

  const admin = new Pool({ connectionString: adminUrl });
  const app = new Pool({ connectionString: appUrl.toString() });

  try {
    // =========================================================================
    // A. 스키마 적용(멱등성) + 구조 검증
    // =========================================================================
    console.log('\n[A] 스키마 적용 — server/db/schema.timescale.sql');
    // 확장은 배치와 분리해 먼저 생성한다(신규 DB에서 배치 내 CREATE EXTENSION과
    // 하이퍼테이블 DDL의 트랜잭션 경계를 회피 — migrate.ts도 동일 패턴).
    await admin.query('CREATE EXTENSION IF NOT EXISTS timescaledb');
    const schemaSql = await readFile(join(__dirname, 'schema.timescale.sql'), 'utf-8');
    await admin.query(schemaSql);
    await admin.query(schemaSql); // 멱등성 2회 적용
    record('스키마 멱등 적용(2회)', true, '오류 없음');

    const extVersion = await admin.query<{ extversion: string }>(
      "SELECT extversion FROM pg_extension WHERE extname = 'timescaledb'"
    );
    const extRow = extVersion.rows[0];
    record('timescaledb 확장 활성화', extRow !== undefined, extRow ? `v${extRow.extversion}` : '미발견');

    const pgVersion = await admin.query<{ server_version: string }>('SHOW server_version');
    const pgRow = pgVersion.rows[0];
    console.log(`    (Postgres ${pgRow?.server_version ?? '?'})`);

    const hypertables = await admin.query<{ hypertable_name: string; num_chunks: string }>(
      "SELECT hypertable_name, num_chunks FROM timescaledb_information.hypertables"
    );
    const auditHt = hypertables.rows.find((row) => row.hypertable_name === 'audit_logs');
    record(
      'audit_logs 하이퍼테이블 전환',
      auditHt !== undefined,
      auditHt ? `청크 ${auditHt.num_chunks}개(적용 직후 0)` : '미발견'
    );

    const chunkInterval = await admin.query<{ time_interval: string }>(
      `SELECT time_interval::text AS time_interval
       FROM timescaledb_information.dimensions
       WHERE hypertable_name = 'audit_logs' AND dimension_type = 'Time'`
    );
    record(
      '청크 인터벌 7일',
      chunkInterval.rows[0]?.time_interval === '7 days',
      chunkInterval.rows[0]?.time_interval ?? '미발견'
    );

    // [P4 설계 결정] RLS ⊕ 컬럼스토어 상호 배타(2.32.3 실측) → 압축 없이 하이퍼테이블만.
    const htState = await admin.query<{ compression_enabled: boolean }>(
      "SELECT compression_enabled FROM timescaledb_information.hypertables WHERE hypertable_name = 'audit_logs'"
    );
    record(
      'audit_logs 압축 미사용(RLS와 상호 배타 — 의도된 상태)',
      htState.rows[0]?.compression_enabled === false,
      `compression_enabled=${String(htState.rows[0]?.compression_enabled)}`
    );

    // =========================================================================
    // 앱 역할 생성 — 비소유자·비슈퍼유저·BYPASSRLS 없음(RLS 강제 조건)
    // =========================================================================
    const roleExists = await admin.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [APP_ROLE]);
    if (roleExists.rowCount === 0) {
      await admin.query(
        `CREATE ROLE ${APP_ROLE} LOGIN PASSWORD '${APP_ROLE_PASSWORD}' NOSUPERUSER NOBYPASSRLS`
      );
    }
    // 청크는 public 스키마에 생성된다 — 앱 역할에게 CREATE(청크 생성)와
    // 기존 테이블/시퀀스 권한, 그리고 향후 생성될 객체에 대한 기본 권한을 부여.
    await admin.query(`GRANT ALL ON SCHEMA public TO ${APP_ROLE}`);
    await admin.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ${APP_ROLE}`);
    await admin.query(`GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO ${APP_ROLE}`);
    await admin.query(
      `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ${APP_ROLE}`
    );

    // =========================================================================
    // B. 실제 persistStore 작업 흐름(앱 역할 접속 — PostgresPersistStore 경로)
    // =========================================================================
    console.log('\n[B] persistStore 실제 작업 흐름(앱 역할, DATABASE_URL 스왑 후 팩토리 호출)');
    resetPersistStore();
    process.env.DATABASE_URL = appUrl.toString();
    const store = getPersistStore();
    record('스토어 종류 = postgres', store.kind === 'postgres', store.kind);

    await store.upsertTenant('acme', 'Acme 스파이크');
    await store.upsertTenant('other', 'Other 스파이크');

    const eventPayload = (id: string, offsetMs: number): Record<string, unknown> => ({
      id,
      timestamp: new Date(Date.now() - offsetMs).toISOString(),
      sourceType: 'WAF',
      rawLog: `203.0.113.${offsetMs % 250} - - "GET /admin HTTP/1.1" 403`,
      attackId: 'T1190',
      confidence: 90,
    });

    // 벌크 upsert + 배치 내 id 중복(last-write-wins) — buildEventUpsertQuery 계약 검증
    const ev1FinalPayload = eventPayload('ev-1', 10_000); // 기대값을 1회만 계산(타임스탬프 드리프트 방지)
    await store.saveEvents('acme', [
      { id: 'ev-1', payload: eventPayload('ev-1', 60_000) },
      { id: 'ev-2', payload: eventPayload('ev-2', 30_000) },
      { id: 'ev-1', payload: ev1FinalPayload }, // 중복 id — 마지막 값으로 병합
    ]);
    const events = await store.loadEvents('acme');
    record('벌크 upsert + 중복 id 병합', events.length === 2, `${events.length}행 기대 2`);
    const ev1 = events.find((e) => e.id === 'ev-1');
    const ev1Payload = ev1?.payload as { timestamp?: string } | undefined;
    record(
      'last-write-wins 반영',
      ev1Payload?.timestamp === (ev1FinalPayload.timestamp as string),
      '중복 병합 후 마지막 payload 유지'
    );

    await store.saveLabels('acme', { 'ev-1': 'true_positive', 'ev-2': 'false_positive' });
    const labels = await store.loadLabels('acme');
    record(
      '라벨 왕복',
      labels['ev-1'] === 'true_positive' && labels['ev-2'] === 'false_positive',
      JSON.stringify(labels)
    );

    await store.writeAudit('acme', {
      actorEmail: 'admin@acme.local',
      action: 'spike.login',
      target: 'session-1',
      detail: { source: 'timescale-smoke' },
    });

    // =========================================================================
    // C. RLS 교차 테넌트 격리(앱 역할 = 비소유자)
    // =========================================================================
    console.log('\n[C] RLS 교차 테넌트 격리');
    const crossEvents = await store.loadEvents('other');
    record('events 교차 접근 0행', crossEvents.length === 0, `${crossEvents.length}행 노출`);

    const crossLabels = await store.loadLabels('other');
    record('labels 교차 접근 0건', Object.keys(crossLabels).length === 0);

    // other 컨텍스트에서 acme 감사 로그 조회 — 0이어야 한다
    const crossClient = await app.connect();
    let crossAuditN = -1;
    try {
      await crossClient.query('BEGIN');
      await crossClient.query("SELECT set_config('app.tenant_id', 'other', true)");
      const res = await crossClient.query<{ n: number }>(
        "SELECT count(*)::int AS n FROM audit_logs WHERE tenant_id = 'acme'"
      );
      crossAuditN = res.rows[0]?.n ?? -1;
      await crossClient.query('COMMIT');
    } finally {
      crossClient.release();
    }
    record('audit_logs(하이퍼테이블) 교차 접근 0행', crossAuditN === 0, `${crossAuditN}행 노출`);

    // 자기 테넌트 감사 로그는 조회 가능해야 한다
    await store.writeAudit('other', {
      actorEmail: 'admin@other.local',
      action: 'spike.isolation-check',
    });
    const ownClient = await app.connect();
    let ownAuditN = -1;
    try {
      await ownClient.query('BEGIN');
      await ownClient.query("SELECT set_config('app.tenant_id', 'other', true)");
      const res = await ownClient.query<{ n: number }>(
        "SELECT count(*)::int AS n FROM audit_logs WHERE tenant_id = 'other'"
      );
      ownAuditN = res.rows[0]?.n ?? -1;
      await ownClient.query('COMMIT');
    } finally {
      ownClient.release();
    }
    record('audit_logs 자기 테넌트 조회 가능', ownAuditN >= 1, `${ownAuditN}행`);

    // =========================================================================
    // D. hypertable 제약 실측 — "왜 events는 하이퍼테이블이면 안 되는가"
    // =========================================================================
    console.log('\n[D] hypertable PK/유니크 제약 실측(스파이크 테이블 spike_ht)');
    await admin.query(`DROP TABLE IF EXISTS spike_ht`);
    await admin.query(
      `CREATE TABLE spike_ht (
         tenant_id TEXT NOT NULL,
         id TEXT NOT NULL,
         created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
         PRIMARY KEY (tenant_id, created_at, id)
       )`
    );
    await admin.query(`SELECT create_hypertable('spike_ht', 'created_at', if_not_exists => TRUE)`);

    await expectFailure(
      admin,
      'CREATE UNIQUE INDEX spike_bad_uidx ON spike_ht (tenant_id, id)',
      [],
      '파티션 컬럼 미포함 유니크 인덱스 거부',
      'events의 ON CONFLICT (tenant_id, id) 계약과 충돌'
    );
    await expectFailure(
      admin,
      "INSERT INTO spike_ht (tenant_id, id) VALUES ('t1', 'e1') ON CONFLICT (tenant_id, id) DO UPDATE SET created_at = now()",
      [],
      'ON CONFLICT (tenant_id, id) 거부',
      '유니크 제약이 파티션 컬럼을 포함하지 않음'
    );
    await admin.query('DROP TABLE IF EXISTS spike_ht');

    // =========================================================================
    // E. 감사 로그 하이퍼테이블 운영 실측
    //    (파티션 분산 / RLS⊕압축 배타 제약 고정 / 보존 정책 / 청크 단위 삭제)
    // =========================================================================
    console.log('\n[E] 감사 로그 하이퍼테이블 운영 실측');
    // 관리자(슈퍼유저)로 RLS를 우회해 과거 시각 행을 심는다(청크 시간 분산 검증용).
    await admin.query(
      `INSERT INTO audit_logs (tenant_id, actor_email, action, target, detail, created_at)
       VALUES ('acme', 'spike@seed.local', 'spike.seed.old', '', '{}'::jsonb, now() - INTERVAL '60 days')`
    );

    const chunks = await admin.query<{ chunk_name: string }>(
      `SELECT chunk_name
       FROM timescaledb_information.chunks
       WHERE hypertable_name = 'audit_logs'
       ORDER BY range_start`
    );
    record(
      '시간 파티션 청크 분산(현재+60일 전)',
      chunks.rowCount !== null && chunks.rowCount >= 2,
      `${chunks.rowCount ?? 0}개`
    );

    // [제약 고정] RLS 테이블에 컬럼스토어 압축 활성화는 거부돼야 한다
    // (upstream issue #6827 — 해소되면 이 단정이 실패하며 문서 갱신 신호가 된다).
    await expectFailure(
      admin,
      `ALTER TABLE audit_logs SET (timescaledb.compress, timescaledb.compress_segmentby = 'tenant_id', timescaledb.compress_orderby = 'created_at DESC, id DESC')`,
      [],
      'RLS ⊕ 컬럼스토어 상호 배타(#6827) 제약 고정',
      'RLS 활성화된 상태에서 compress SET이 성공함 — 상류 제한이 풀렸을 수 있음'
    );

    // 네이티브 보존 정책 등록/해제 — 잡 시스템이 RLS 하이퍼테이블에서 동작하는지.
    // 재실행 대비 기존 정책을 먼저 제거한다(멱등성).
    await admin.query(`SELECT remove_retention_policy('audit_logs', if_exists => TRUE)`);
    await admin.query(`SELECT add_retention_policy('audit_logs', INTERVAL '365 days')`);
    const retentionJob = await admin.query<{ job_id: number }>(
      `SELECT job_id FROM timescaledb_information.jobs
       WHERE hypertable_name = 'audit_logs' AND proc_name = 'policy_retention'`
    );
    record('네이티브 보존 정책 등록 가능', (retentionJob.rowCount ?? 0) >= 1);
    await admin.query(`SELECT remove_retention_policy('audit_logs', if_exists => TRUE)`);

    // [하이퍼테이블 핵심 이득] 청크 단위 보존 삭제 — 행 단위 DELETE 대비
    // 메타데이터 작업(O(1) 청크 드롭)으로 만료 감사 로그를 제거한다.
    await admin.query('SELECT drop_chunks($1::regclass, older_than => $2::timestamptz)', [
      'audit_logs',
      new Date(Date.now() - 30 * 86_400_000).toISOString(),
    ]);
    const remaining = await admin.query<{ chunk_name: string }>(
      `SELECT chunk_name FROM timescaledb_information.chunks
       WHERE hypertable_name = 'audit_logs' ORDER BY range_start`
    );
    record('drop_chunks로 60일 전 청크 제거', (remaining.rowCount ?? 0) < (chunks.rowCount ?? 0), `${chunks.rowCount ?? 0} → ${remaining.rowCount ?? 0}개`);

    // 삭제 후 앱 역할 관점 — 60일 전 시드 행은 사라지고 현재 행만 남는다.
    const postDropClient = await app.connect();
    let acmeAfterDrop = -1;
    try {
      await postDropClient.query('BEGIN');
      await postDropClient.query("SELECT set_config('app.tenant_id', 'acme', true)");
      const res = await postDropClient.query<{ n: number }>(
        "SELECT count(*)::int AS n FROM audit_logs WHERE tenant_id = 'acme'"
      );
      acmeAfterDrop = res.rows[0]?.n ?? -1;
      await postDropClient.query('COMMIT');
    } finally {
      postDropClient.release();
    }
    record('청크 삭제 후 현재 행만 잔존', acmeAfterDrop === 1, `acme ${acmeAfterDrop}행(기대 1 — spike.login 1건)`);

    // =========================================================================
    // F. 보존 기간 purge(앱 로직 — purgeExpired가 권위)
    // =========================================================================
    console.log('\n[F] 보존 기간 purge(purgeExpired)');
    await store.setRetention('acme', { rawLogRetentionDays: 0 });
    const purge = await store.purgeExpired('acme');
    record('rawLog 보존 0일 → events 전체 purge', purge.purgedEvents === 2, JSON.stringify(purge));
    const afterPurge = await store.loadEvents('acme');
    record('purge 후 조회 0행', afterPurge.length === 0);

    // =========================================================================
    // 리포트
    // =========================================================================
    const failed = results.filter((r) => !r.ok);
    console.log(`\n결과: ${results.length - failed.length}/${results.length} 통과`);
    if (failed.length > 0) {
      console.log('실패 항목:');
      for (const r of failed) console.log(`  - ${r.name}: ${r.detail}`);
      process.exitCode = 1;
    }
  } finally {
    resetPersistStore();
    await admin.end();
    await app.end();
  }
}

main().catch((err) => {
  console.error('[timescale-smoke] 실패:', err);
  process.exit(1);
});
