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
import { createHash } from 'node:crypto';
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

/** 감사 로그 조회 행 — PG audit_logs / 파일 스토어 레코드를 통일한 형태 */
export interface AuditEntryRow {
  id: string;
  actorEmail: string;
  action: string;
  target: string;
  detail: Record<string, unknown>;
  createdAt: string;
}

export interface LoadAuditOptions {
  /** 반환 최대 행 수(기본 50, 최대 1000) */
  limit?: number;
  /** action이 이 접두사로 시작하는 행만 반환 — LIKE 와일드카드(%,_)는 이스케이프된다 */
  actionPrefix?: string;
}

/**
 * 자율 응답 예산/쿨다운 스냅샷(P2→P3 영속화) — 테넌트당 1행.
 * budgetStamps: 예산 슬라이딩 윈도우 내 예약 시각(epoch ms) 배열.
 * cooldown: [sourceIp, 마지막 실행 시각(epoch ms)] 배열 — 실행 주체는 테넌트 스코프다.
 */
export interface AutoRespondStateSnapshot {
  budgetStamps: number[];
  cooldown: Array<[string, number]>;
}

/** 스냅샷 정규화 상한 — 손상/악의 행이 메모리를 갉아먹지 않게한다. */
const AUTO_RESPOND_STAMPS_MAX = 4_096;
const AUTO_RESPOND_COOLDOWN_MAX = 4_096;
/** IPv6 최장 문자열(45자) + 여유 — 그 이상은 유효한 IP로 볼 수 없다. */
const AUTO_RESPOND_IP_MAX_LEN = 64;

/**
 * 스토어에서 읽은 원시값을 스냅샷으로 방어적 정규화한다.
 * DB/파일이 수동으로 편집·구버전·손상되어도 비 finite 숫자/비문자열 항목은
 * 버린다(스토어는 저장 형식을 신뢰하지 않는다 — 호출부가 다시 한 번 걸러도 된다).
 */
export function normalizeAutoRespondSnapshot(raw: unknown): AutoRespondStateSnapshot {
  const obj = (raw ?? {}) as Record<string, unknown>;
  const budgetStamps: number[] = [];
  if (Array.isArray(obj.budgetStamps)) {
    for (const value of obj.budgetStamps) {
      if (typeof value === 'number' && Number.isFinite(value) && budgetStamps.length < AUTO_RESPOND_STAMPS_MAX) {
        budgetStamps.push(value);
      }
    }
  }
  const cooldown: Array<[string, number]> = [];
  if (Array.isArray(obj.cooldown)) {
    for (const entry of obj.cooldown) {
      if (!Array.isArray(entry) || entry.length < 2) continue;
      const [ip, ms] = entry as [unknown, unknown];
      if (
        typeof ip === 'string' &&
        ip.length > 0 &&
        ip.length <= AUTO_RESPOND_IP_MAX_LEN &&
        typeof ms === 'number' &&
        Number.isFinite(ms) &&
        cooldown.length < AUTO_RESPOND_COOLDOWN_MAX
      ) {
        cooldown.push([ip, ms]);
      }
    }
  }
  return { budgetStamps, cooldown };
}

export interface PersistStore {
  readonly kind: 'postgres' | 'file';
  saveEvents(tenantId: string, events: PersistedEvent[]): Promise<void>;
  loadEvents(tenantId: string): Promise<PersistedEvent[]>;
  saveLabels(tenantId: string, labels: Record<string, string>): Promise<void>;
  loadLabels(tenantId: string): Promise<Record<string, string>>;
  writeAudit(tenantId: string, entry: AuditEntry): Promise<void>;
  /** 감사 로그 조회 — 테넌트 스코프, created_at 내림차순. */
  loadAudit(tenantId: string, options?: LoadAuditOptions): Promise<AuditEntryRow[]>;
  /** [P3] 자율 응답 예산/쿨다운 스냅샷 조회 — 행이 없으면 null(미사용 테넌트). */
  loadAutoRespondState(tenantId: string): Promise<AutoRespondStateSnapshot | null>;
  /** [P3] 자율 응답 예산/쿨다운 스냅샷 저장 — 테넌트당 1행 upsert. */
  saveAutoRespondState(tenantId: string, snapshot: AutoRespondStateSnapshot): Promise<void>;
  /** [P3] 테넌트의 예산/쿨다운 스냅샷 삭제(운영 리셋 — 오탐 폭주 후 예산 해제 등). */
  clearAutoRespondState(tenantId: string): Promise<void>;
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
// events 벌크 upsert SQL 생성 (saveEvents 전용 — 회귀 테스트 대상)
// ---------------------------------------------------------------------------

export interface EventUpsertQuery {
  /** 실행할 SQL — 행마다 ($a, $b, $c::jsonb) 튜플을 N개 포함한다. */
  text: string;
  /** pg에 바인딩할 파라미터 값 — 행당 tenant_id, id, payload(JSON 문자열) 3개. */
  values: unknown[];
}

/**
 * events 벌크 upsert SQL을 생성한다.
 *
 * [버그 수정 — 운영 08P01] 원래 saveEvents는 placeholder 3개($1,$2,$3) SQL에
 * 이벤트 배열 전체(`events.map(...)`)를 values로 넘겼다. node-postgres는
 * 최상위 배열의 요소를 파라미터 1개로 바인딩하므로 N≠3인 모든 배치에서
 * "bind message supplies N parameters, but prepared statement requires 3"
 * (SQLSTATE 08P01)로 실패했다. 이제 행 수 N만큼 ($3i+1..$3i+3) placeholder
 * 튜플을 생성하고, 모든 값은 values 배열로만 바인딩한다 — SQL 문자열에는
 * placeholder 토큰만 결합되며 값은 절대 문자열 결합되지 않는다.
 *
 * [멱등성] 배치 내 id 중복은 last-write-wins로 병합한다. 같은 id 행이
 * 한 문장에서 두 번 upsert되면 나는 "ON CONFLICT DO UPDATE cannot affect
 * row a second time" 오류를 예방한다.
 *
 * @throws events가 비어 있으면 Error — 호출부(saveEvents)가 사전에 걸러야 한다.
 */
export function buildEventUpsertQuery(tenantId: string, events: PersistedEvent[]): EventUpsertQuery {
  if (events.length === 0) {
    throw new Error('buildEventUpsertQuery: events는 1건 이상이어야 합니다.');
  }
  const byId = new Map<string, PersistedEvent>();
  for (const event of events) byId.set(event.id, event); // 중복 id는 마지막 값으로 병합
  const rows: string[] = [];
  const values: unknown[] = [];
  for (const event of byId.values()) {
    const base = values.length; // 행당 3개 파라미터 — 행 시작 인덱스
    rows.push(`($${base + 1}, $${base + 2}, $${base + 3}::jsonb)`);
    values.push(tenantId, event.id, JSON.stringify(event.payload));
  }
  const text =
    'INSERT INTO events (tenant_id, id, payload) VALUES ' +
    rows.join(', ') +
    ' ON CONFLICT (tenant_id, id) DO UPDATE SET payload = EXCLUDED.payload';
  return { text, values };
}

// ---------------------------------------------------------------------------
// 감사 로그 조회 공용 헬퍼 (loadAudit 전용 — 회귀 테스트 대상)
// ---------------------------------------------------------------------------

const AUDIT_LIMIT_DEFAULT = 50;
const AUDIT_LIMIT_MAX = 1000;

/** 조회 한도를 정수 [1, 1000]으로 정규화한다. */
export function normalizeAuditLimit(limit?: number): number {
  if (typeof limit !== 'number' || !Number.isFinite(limit)) return AUDIT_LIMIT_DEFAULT;
  return Math.max(1, Math.min(AUDIT_LIMIT_MAX, Math.floor(limit)));
}

/**
 * LIKE 와일드카드(% · _ · \)를 역슬래시로 이스케이프한다.
 * actionPrefix 검색이 와일드카드 주입으로 확장되는 것을 막는다(예: '%').
 */
export function escapeLikeWildcard(prefix: string): string {
  return prefix.replace(/[\\%_]/g, (ch) => `\\${ch}`);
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
    const { text, values } = buildEventUpsertQuery(tenantId, events);
    await this.withTenant(tenantId, (client) => client.query(text, values));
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

  async loadAudit(tenantId: string, options: LoadAuditOptions = {}): Promise<AuditEntryRow[]> {
    const limit = normalizeAuditLimit(options.limit);
    const values: unknown[] = [tenantId, limit];
    // 접두사 필터는 파라미터 바인딩($3)으로만 결합한다 — 문자열 결합 금지.
    let prefixFilter = '';
    if (typeof options.actionPrefix === 'string' && options.actionPrefix.length > 0) {
      values.push(`${escapeLikeWildcard(options.actionPrefix)}%`);
      prefixFilter = " AND action LIKE $3 ESCAPE '\\'";
    }
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query(
        `SELECT id, actor_email, action, target, detail, created_at
         FROM audit_logs
         WHERE tenant_id = $1${prefixFilter}
         ORDER BY created_at DESC, id DESC
         LIMIT $2`,
        values
      );
      return (result.rows as Array<{
        id: unknown;
        actor_email: unknown;
        action: unknown;
        target: unknown;
        detail: unknown;
        created_at: unknown;
      }>).map((row) => ({
        id: typeof row.id === 'bigint' || typeof row.id === 'number' || typeof row.id === 'string'
          ? String(row.id)
          : '',
        actorEmail: typeof row.actor_email === 'string' ? row.actor_email : '',
        action: typeof row.action === 'string' ? row.action : '',
        target: typeof row.target === 'string' ? row.target : '',
        detail:
          typeof row.detail === 'object' && row.detail !== null && !Array.isArray(row.detail)
            ? (row.detail as Record<string, unknown>)
            : {},
        createdAt:
          row.created_at instanceof Date
            ? row.created_at.toISOString()
            : typeof row.created_at === 'string'
              ? row.created_at
              : '',
      }));
    });
  }

  async loadAutoRespondState(tenantId: string): Promise<AutoRespondStateSnapshot | null> {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query(
        'SELECT budget_stamps, cooldown FROM auto_respond_state WHERE tenant_id = $1',
        [tenantId]
      );
      const row = result.rows[0] as { budget_stamps?: unknown; cooldown?: unknown } | undefined;
      if (!row) return null;
      return normalizeAutoRespondSnapshot({
        budgetStamps: row.budget_stamps,
        cooldown: row.cooldown,
      });
    });
  }

  async saveAutoRespondState(tenantId: string, snapshot: AutoRespondStateSnapshot): Promise<void> {
    await this.withTenant(tenantId, (client) =>
      client.query(
        `INSERT INTO auto_respond_state (tenant_id, budget_stamps, cooldown, updated_at)
         VALUES ($1, $2::jsonb, $3::jsonb, now())
         ON CONFLICT (tenant_id)
         DO UPDATE SET budget_stamps = EXCLUDED.budget_stamps,
                       cooldown = EXCLUDED.cooldown,
                       updated_at = now()`,
        [tenantId, JSON.stringify(snapshot.budgetStamps), JSON.stringify(snapshot.cooldown)]
      )
    );
  }

  async clearAutoRespondState(tenantId: string): Promise<void> {
    await this.withTenant(tenantId, (client) =>
      client.query('DELETE FROM auto_respond_state WHERE tenant_id = $1', [tenantId])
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
  /** [P3] 자율 응답 예산/쿨다운 스냅샷 — tenantId -> 스냅샷(구버전 파일은 키 부재). */
  autoRespond: Record<string, { budgetStamps: number[]; cooldown: Array<[string, number]> }>;
}

class FilePersistStore implements PersistStore {
  readonly kind = 'file' as const;
  private readonly filePath: string;
  private cache: FileStoreShape | null = null;
  /** [single-flight] 동시 load() 공유 — 아래 load() 주석 참조. */
  private loading: Promise<FileStoreShape> | null = null;
  private writeChain: Promise<void> = Promise.resolve();

  constructor(dataDir: string) {
    this.filePath = join(dataDir, 'dev-store.json');
  }

  /**
   * 캐시 로딩 — single-flight.
   *
   * 구버전은 cache가 null일 때 호출자마다 독립적으로 readFile→shape를 만들어
   * this.cache를 덮어썼다. 동시 진입 시(예: 인제스트 컨슈머의 saveEvents와 첫
   * API 폴링의 loadEvents 겹침) 먼저 변경하던 shape이 고아(orphan)가 되어
   * "파일에는 이벤트가 있는데 캐시는 계속 0건"으로 영구 어긋났다(CI 웹훅
   * 통합 테스트 flake로 관측 — 재현 5/5). 첫 호출자의 readFile 결과를 모든
   * 대기가 공유하게 한다.
   */
  private load(): Promise<FileStoreShape> {
    if (this.cache) return Promise.resolve(this.cache);
    if (!this.loading) {
      this.loading = (async (): Promise<FileStoreShape> => {
        let shape: FileStoreShape;
        try {
          const raw = await readFile(this.filePath, 'utf-8');
          shape = JSON.parse(raw) as FileStoreShape;
        } catch {
          shape = { events: {}, labels: {}, audit: [], retention: {}, autoRespond: {} };
        }
        // [P3] 구버전 파일 호환 — autoRespond 키가 없으면 빈 맵으로 보정한다.
        if (!shape.autoRespond || typeof shape.autoRespond !== 'object') shape.autoRespond = {};
        this.cache = shape;
        return shape;
      })();
    }
    return this.loading;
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

  async loadAudit(tenantId: string, options: LoadAuditOptions = {}): Promise<AuditEntryRow[]> {
    const limit = normalizeAuditLimit(options.limit);
    const store = await this.load();
    const matched = store.audit
      .map((entry, index) => ({ entry, index }))
      .filter(({ entry }) => entry.tenantId === tenantId)
      .filter(
        ({ entry }) =>
          typeof options.actionPrefix !== 'string' ||
          options.actionPrefix.length === 0 ||
          entry.action.startsWith(options.actionPrefix)
      )
      .reverse(); // push 순서 = 시간순 → 최근 항목이 먼저 오도록 반전
    return matched.slice(0, limit).map(({ entry, index }) => ({
      // [파일 스토어] id 컬럼이 없음 — 테넌트+시각+액션+타깃으로 결정론적 합성 ID를 만든다.
      id: `file-audit-${createHash('sha256')
        .update(`${tenantId}|${entry.at}|${entry.action}|${entry.target ?? ''}|${index}`)
        .digest('hex')
        .slice(0, 16)}`,
      actorEmail: entry.actorEmail,
      action: entry.action,
      target: entry.target ?? '',
      detail: entry.detail ?? {},
      createdAt: entry.at,
    }));
  }

  async loadAutoRespondState(tenantId: string): Promise<AutoRespondStateSnapshot | null> {
    const store = await this.load();
    const entry = store.autoRespond[tenantId];
    if (!entry) return null;
    return normalizeAutoRespondSnapshot(entry);
  }

  async saveAutoRespondState(tenantId: string, snapshot: AutoRespondStateSnapshot): Promise<void> {
    const store = await this.load();
    store.autoRespond[tenantId] = normalizeAutoRespondSnapshot(snapshot);
    await this.persist();
  }

  async clearAutoRespondState(tenantId: string): Promise<void> {
    const store = await this.load();
    delete store.autoRespond[tenantId];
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
    const pool = new Pool({
      connectionString: databaseUrl,
      // [신뢰성] Neon 서버리스 특성 대응: 동시 연결 상한(빌더 플랜 제한)과
      // 유휴 연결 회수를 짧게 잡아 커넥션 끊김(exit 129)을 예방한다.
      // 연결 획득은 5초 내 실패를 즉시 알리고, 다음 요청이 새 연결로 재시도한다.
      max: 3,
      idleTimeoutMillis: 10_000,
      connectionTimeoutMillis: 5_000,
    });
    // [신뢰성] Neon은 유휴(connection idle) DB 연결을 강제 종료한다. 유휴 클라이언트의
    // 'error' 이벤트가 핸들러 없이 발생하면 uncaught exception으로 서버리스 함수가
    // 죽는다(운영 로그에서 "terminating connection due to administrator command"
    // → exit 129 두 차례 관측). 로깅만 하고, 다음 요청은 풀이 새 연결로 자동 복구한다.
    pool.on('error', (err) => {
      console.error('[persist] 유휴 DB 연결 오류(무시하고 자동 복구):', err.message);
    });
    storeInstance = new PostgresPersistStore(pool);
  } else {
    storeInstance = new FilePersistStore(process.env.DEV_DATA_DIR || join(process.cwd(), '.data'));
  }
  return storeInstance;
}

/** 테스트용: 스토어 싱글톤을 초기화한다. */
export function resetPersistStore(): void {
  storeInstance = null;
}
