/**
 * [F08] 테넌트 스코프 지속성 스토어 — 이벤트/라벨/감사로그 영속화.
 *
 * 두 구현을 제공한다:
 * 1. PostgresPersistStore: DATABASE_URL 설정 시. 모든 쿼리는 트랜잭션 안에서
 *    set_config('app.tenant_id', $1, true)를 먼저 실행한 뒤 수행한다(RLS 강제).
 *    따라서 애플리케이션 코드에 버그가 있어도 교차 테넌트 접근은 DB 계층에서
 *    차단된다.
 * 2. FilePersistStore: local-dev 모드(로컬 테스트). DEV_DATA_DIR(기본 .data)
 *    아래 JSON 파일에 원자적으로 기록한다. 서버 재시작 후에도 유지되며,
 *    "새로고침 후 분석 결과와 라벨 유지" 완료 조건을 로컬에서 검증한다.
 */
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Pool, type PoolClient } from 'pg';

export interface PersistedEvent {
  id: string;
  payload: unknown;
  /** 저장 시각(ISO) — 보존 기간 만료 판정에 사용. 미지정 시 저장 시점으로 기록. */
  savedAt?: string;
}

export interface AuditEntry {
  actorEmail: string;
  action: string;
  target?: string;
  detail?: Record<string, unknown>;
}

export interface PersistStore {
  readonly kind: 'postgres' | 'file';
  saveEvents(tenantId: string, events: PersistedEvent[]): Promise<void>;
  loadEvents(tenantId: string): Promise<PersistedEvent[]>;
  saveLabels(tenantId: string, labels: Record<string, string>): Promise<void>;
  loadLabels(tenantId: string): Promise<Record<string, string>>;
  writeAudit(tenantId: string, entry: AuditEntry): Promise<void>;
  /** 테넌트 보존 정책 조회/설정 */
  getRetention(tenantId: string): Promise<{ rawLogRetentionDays: number; auditRetentionYears: number }>;
  setRetention(
    tenantId: string,
    retention: { rawLogRetentionDays?: number; auditRetentionYears?: number }
  ): Promise<void>;
  /** 보존 기간이 지난 이벤트/감사로그 삭제. 삭제 건수를 반환. */
  purgeExpired(tenantId: string): Promise<{ purgedEvents: number; purgedAudit: number }>;
  upsertTenant(tenantId: string, name?: string): Promise<void>;
}

// ---------------------------------------------------------------------------
// Postgres 구현 (RLS + tenant 스코프)
// ---------------------------------------------------------------------------

class PostgresPersistStore implements PersistStore {
  readonly kind = 'postgres' as const;
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  /**
   * 트랜잭션 범위에서 app.tenant_id를 설정하고 fn을 실행한다.
   * set_config의 세 번째 인자(true=is_local)로 트랜잭션 종료 시 자동 해제된다.
   */
  private async withTenant<T>(tenantId: string, fn: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      const result = await fn(client);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async upsertTenant(tenantId: string, name?: string): Promise<void> {
    // tenants 테이블 자체도 RLS 대상이므로, 부트스트랩은 관리자 연결(설정된
    // tenant_id 기준 자기 행 upsert)로 수행한다.
    await this.withTenant(tenantId, (client) =>
      client.query(
        `INSERT INTO tenants (id, name) VALUES ($1, $2)
         ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name`,
        [tenantId, name ?? '']
      )
    );
  }

  async saveEvents(tenantId: string, events: PersistedEvent[]): Promise<void> {
    if (events.length === 0) return;
    await this.withTenant(tenantId, (client) =>
      client.query(
        `INSERT INTO events (tenant_id, id, payload)
         VALUES ($1, $2, $3::jsonb)
         ON CONFLICT (tenant_id, id) DO UPDATE SET payload = EXCLUDED.payload`,
        events.map((e) => [tenantId, e.id, JSON.stringify(e.payload)])
      )
    );
  }

  async loadEvents(tenantId: string): Promise<PersistedEvent[]> {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query(
        'SELECT id, payload FROM events WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 2000',
        [tenantId]
      );
      return result.rows.map((row: { id: string; payload: unknown }) => ({
        id: row.id,
        payload: row.payload,
      }));
    });
  }

  async saveLabels(tenantId: string, labels: Record<string, string>): Promise<void> {
    const entries = Object.entries(labels);
    if (entries.length === 0) return;
    await this.withTenant(tenantId, async (client) => {
      // 행당 1건 upsert — 항상 명시적 파라미터 바인딩만 사용한다(문자열 결합 금지).
      for (const [eventId, status] of entries) {
        await client.query(
          `INSERT INTO labels (tenant_id, event_id, label_status, updated_at)
           VALUES ($1, $2, $3, now())
           ON CONFLICT (tenant_id, event_id)
           DO UPDATE SET label_status = EXCLUDED.label_status, updated_at = now()`,
          [tenantId, eventId, status]
        );
      }
    });
  }

  async loadLabels(tenantId: string): Promise<Record<string, string>> {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query('SELECT event_id, label_status FROM labels WHERE tenant_id = $1', [
        tenantId,
      ]);
      const labels: Record<string, string> = {};
      for (const row of result.rows as Array<{ event_id: string; label_status: string }>) {
        labels[row.event_id] = row.label_status;
      }
      return labels;
    });
  }

  async writeAudit(tenantId: string, entry: AuditEntry): Promise<void> {
    await this.withTenant(tenantId, (client) =>
      client.query(
        'INSERT INTO audit_logs (tenant_id, actor_email, action, target, detail) VALUES ($1, $2, $3, $4, $5::jsonb)',
        [tenantId, entry.actorEmail, entry.action, entry.target ?? '', JSON.stringify(entry.detail ?? {})]
      )
    );
  }

  async getRetention(tenantId: string): Promise<{ rawLogRetentionDays: number; auditRetentionYears: number }> {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query(
        'SELECT raw_log_retention_days, audit_retention_years FROM tenants WHERE id = $1',
        [tenantId]
      );
      const row = result.rows[0] as { raw_log_retention_days?: number; audit_retention_years?: number } | undefined;
      return {
        rawLogRetentionDays: row?.raw_log_retention_days ?? 90,
        auditRetentionYears: row?.audit_retention_years ?? 1,
      };
    });
  }

  async setRetention(
    tenantId: string,
    retention: { rawLogRetentionDays?: number; auditRetentionYears?: number }
  ): Promise<void> {
    await this.withTenant(tenantId, (client) =>
      client.query(
        `UPDATE tenants
         SET raw_log_retention_days = COALESCE($2, raw_log_retention_days),
             audit_retention_years = COALESCE($3, audit_retention_years)
         WHERE id = $1`,
        [
          tenantId,
          retention.rawLogRetentionDays ?? null,
          retention.auditRetentionYears ?? null,
        ]
      )
    );
  }

  async purgeExpired(tenantId: string): Promise<{ purgedEvents: number; purgedAudit: number }> {
    return this.withTenant(tenantId, async (client) => {
      const retention = await this.getRetention(tenantId);
      const eventsResult =
        retention.rawLogRetentionDays >= 0
          ? await client.query(
              'DELETE FROM events WHERE tenant_id = $1 AND created_at < now() - make_interval(days => $2)',
              [tenantId, retention.rawLogRetentionDays]
            )
          : { rowCount: 0 };
      const auditResult = await client.query(
        'DELETE FROM audit_logs WHERE tenant_id = $1 AND created_at < now() - make_interval(years => $2)',
        [tenantId, retention.auditRetentionYears]
      );
      return { purgedEvents: eventsResult.rowCount ?? 0, purgedAudit: auditResult.rowCount ?? 0 };
    });
  }
}

// ---------------------------------------------------------------------------
// 파일 구현 (local-dev 전용)
// ---------------------------------------------------------------------------

interface FileStoreShape {
  events: Record<string, PersistedEvent[]>; // tenantId -> events
  labels: Record<string, Record<string, string>>; // tenantId -> {eventId: status}
  audit: Array<AuditEntry & { tenantId: string; at: string }>;
  retention: Record<string, { rawLogRetentionDays: number; auditRetentionYears: number }>;
}

class FilePersistStore implements PersistStore {
  readonly kind = 'file' as const;
  private readonly filePath: string;
  private cache: FileStoreShape | null = null;
  private writeChain: Promise<void> = Promise.resolve();

  constructor(dataDir: string) {
    this.filePath = join(dataDir, 'dev-store.json');
  }

  private async load(): Promise<FileStoreShape> {
    if (this.cache) return this.cache;
    try {
      const raw = await readFile(this.filePath, 'utf-8');
      this.cache = JSON.parse(raw) as FileStoreShape;
    } catch {
      this.cache = { events: {}, labels: {}, audit: [], retention: {} };
    }
    return this.cache;
  }

  /** 직렬화 쓰기 체인 — 동시 호출 시 기록 유실을 막는다. */
  private async persist(): Promise<void> {
    const snapshot = JSON.stringify(this.cache);
    this.writeChain = this.writeChain.then(async () => {
      await mkdir(join(this.filePath, '..'), { recursive: true });
      const tmpPath = `${this.filePath}.tmp-${process.pid}`;
      await writeFile(tmpPath, snapshot, 'utf-8');
      await rename(tmpPath, this.filePath);
    });
    return this.writeChain;
  }

  async upsertTenant(tenantId: string, _name?: string): Promise<void> {
    const store = await this.load();
    if (!store.retention[tenantId]) {
      store.retention[tenantId] = { rawLogRetentionDays: 90, auditRetentionYears: 1 };
    }
    await this.persist();
  }

  async saveEvents(tenantId: string, events: PersistedEvent[]): Promise<void> {
    if (events.length === 0) return;
    const store = await this.load();
    const existing = store.events[tenantId] ?? [];
    const byId = new Map(existing.map((e) => [e.id, e]));
    const nowIso = new Date().toISOString();
    for (const e of events) byId.set(e.id, { ...e, savedAt: e.savedAt ?? nowIso });
    store.events[tenantId] = Array.from(byId.values()).slice(-5000);
    await this.persist();
  }

  async loadEvents(tenantId: string): Promise<PersistedEvent[]> {
    const store = await this.load();
    return store.events[tenantId] ?? [];
  }

  async saveLabels(tenantId: string, labels: Record<string, string>): Promise<void> {
    const entries = Object.entries(labels);
    if (entries.length === 0) return;
    const store = await this.load();
    const current = store.labels[tenantId] ?? {};
    for (const [eventId, status] of entries) current[eventId] = status;
    store.labels[tenantId] = current;
    await this.persist();
  }

  async loadLabels(tenantId: string): Promise<Record<string, string>> {
    const store = await this.load();
    return { ...(store.labels[tenantId] ?? {}) };
  }

  async writeAudit(tenantId: string, entry: AuditEntry): Promise<void> {
    const store = await this.load();
    store.audit.push({ ...entry, tenantId, at: new Date().toISOString() });
    if (store.audit.length > 20_000) store.audit.splice(0, store.audit.length - 20_000);
    await this.persist();
  }

  async getRetention(tenantId: string): Promise<{ rawLogRetentionDays: number; auditRetentionYears: number }> {
    const store = await this.load();
    return store.retention[tenantId] ?? { rawLogRetentionDays: 90, auditRetentionYears: 1 };
  }

  async setRetention(
    tenantId: string,
    retention: { rawLogRetentionDays?: number; auditRetentionYears?: number }
  ): Promise<void> {
    const store = await this.load();
    const current = store.retention[tenantId] ?? { rawLogRetentionDays: 90, auditRetentionYears: 1 };
    store.retention[tenantId] = {
      rawLogRetentionDays: retention.rawLogRetentionDays ?? current.rawLogRetentionDays,
      auditRetentionYears: retention.auditRetentionYears ?? current.auditRetentionYears,
    };
    await this.persist();
  }

  async purgeExpired(tenantId: string): Promise<{ purgedEvents: number; purgedAudit: number }> {
    const store = await this.load();
    const retention = store.retention[tenantId] ?? { rawLogRetentionDays: 90, auditRetentionYears: 1 };
    const eventCutoff = Date.now() - retention.rawLogRetentionDays * 86_400_000;
    const existing = store.events[tenantId] ?? [];
    const before = existing.length;
    // savedAt이 없는 구버전 레코드는 보존 기간 기준에서 제외(삭제 보류 — 페일 세이프).
    store.events[tenantId] = existing.filter((e) => {
      if (!e.savedAt) return true;
      return Date.parse(e.savedAt) >= eventCutoff;
    });
    const purgedEvents = before - (store.events[tenantId]?.length ?? 0);
    const auditCutoff = Date.now() - retention.auditRetentionYears * 365 * 86_400_000;
    const auditBefore = store.audit.length;
    store.audit = store.audit.filter((a) => a.tenantId !== tenantId || Date.parse(a.at) >= auditCutoff);
    const purgedAudit = auditBefore - store.audit.length;
    await this.persist();
    return { purgedEvents, purgedAudit };
  }
}

// ---------------------------------------------------------------------------
// 팩토리
// ---------------------------------------------------------------------------

let storeInstance: PersistStore | null = null;

export function getPersistStore(): PersistStore {
  if (storeInstance) return storeInstance;
  const databaseUrl = process.env.DATABASE_URL;
  if (databaseUrl) {
    storeInstance = new PostgresPersistStore(new Pool({ connectionString: databaseUrl }));
  } else {
    storeInstance = new FilePersistStore(process.env.DEV_DATA_DIR || join(process.cwd(), '.data'));
  }
  return storeInstance;
}

/** 테스트용: 스토어 싱글톤을 초기화한다. */
export function resetPersistStore(): void {
  storeInstance = null;
}
