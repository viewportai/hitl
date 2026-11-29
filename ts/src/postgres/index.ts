/**
 * `@viewportai/hitl/postgres`: approvals, limits, grants and receipts in PostgreSQL (optional peer `pg`).
 * Compare-and-set is `UPDATE ... WHERE id = $1 AND version = $2`, creation is `INSERT ... ON CONFLICT
 * (idempotency_key) DO NOTHING`, limit reservations and receipt appends serialize on transaction-scoped advisory
 * locks, and waiters are woken with `LISTEN/NOTIFY` (with polling as a backstop).
 */

import { newId } from "@viewportai/core";
import { HitlError } from "../errors.js";
import type { EventDoc } from "../invariants/schema.js";
import type { Receipt } from "../receipts/chain.js";
import type {
  ApprovalQuery,
  Conflict,
  Execution,
  GrantQuery,
  HeldReservation,
  HistoryAppendOptions,
  HistoryEntry,
  HitlStore,
  Page,
  ReceiptReadOptions,
  ReceiptStore,
  ReserveInput,
  ReserveResult,
} from "../store/types.js";
import { receiptRead } from "../store/types.js";
import type { Approval, Grant } from "../types.js";

interface QueryResult {
  rows: Record<string, unknown>[];
  rowCount: number | null;
}
interface PoolClient {
  query(sql: string, params?: unknown[]): Promise<QueryResult>;
  release(err?: unknown): void;
  on(event: "notification", fn: (msg: { channel: string; payload?: string }) => void): unknown;
  removeListener?(event: string, fn: (...args: never[]) => void): unknown;
}
/** The `pg.Pool` surface this store uses. Pass your own pool to share connections. */
export interface PgPool {
  query(sql: string, params?: unknown[]): Promise<QueryResult>;
  connect(): Promise<PoolClient>;
  end(): Promise<void>;
}

export interface PostgresOptions {
  /** Table name prefix. Default `hitl_`. Letters, digits and underscores only. */
  prefix?: string;
  /** Pool size when the store creates the pool. Default 10. */
  max?: number;
  /**
   * Open read-only: no migrations, every write raises `HitlError("hitl.read_only")`, and a pool the
   * store creates runs with `default_transaction_read_only`. Pair it with a read-only database role.
   */
  readonly?: boolean;
}

const CHANNEL = "viewport_hitl_approvals";
/** The database clock in epoch milliseconds. */
const NOW_MS = "(extract(epoch from clock_timestamp()) * 1000)";

async function makePool(dsn: string, max: number, readonly: boolean): Promise<PgPool> {
  try {
    const mod = (await import("pg")) as unknown as {
      default?: { Pool: new (o: unknown) => PgPool };
      Pool?: new (o: unknown) => PgPool;
    };
    const Pool = mod.default?.Pool ?? mod.Pool;
    if (!Pool) throw new Error("pg.Pool not found");
    return new Pool({
      connectionString: dsn,
      max,
      ...(readonly ? { options: "-c default_transaction_read_only=on" } : {}),
    });
  } catch (e) {
    throw new HitlError("hitl.store_unavailable", "The postgres store needs the pg package: npm install pg", {
      cause: e,
    });
  }
}

const doc = <T>(row: Record<string, unknown> | undefined): T => row?.doc as T;

/** PostgreSQL store. Construct with `postgres(dsn)` or `postgres(pool)`; tables are created on first use. */
export class PostgresStore implements HitlStore {
  readonly name = "postgres";
  readonly receipts: ReceiptStore;
  private poolValue: PgPool | undefined;
  private ready: Promise<PgPool> | undefined;
  private readonly t: {
    approvals: string;
    limits: string;
    grants: string;
    receipts: string;
    tenantReceipts: string;
    secrets: string;
    taints: string;
    history: string;
    executions: string;
  };
  private readonly ownsPool: boolean;

  private readonly source: string | PgPool;
  private readonly options: PostgresOptions;
  constructor(source: string | PgPool, options: PostgresOptions = {}) {
    this.source = source;
    this.options = options;
    const prefix = options.prefix ?? "hitl_";
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,40}$/.test(prefix))
      throw new HitlError("hitl.store_invalid", "postgres prefix must be letters, digits and _");
    this.t = {
      approvals: `${prefix}approvals`,
      limits: `${prefix}limits`,
      grants: `${prefix}grants`,
      receipts: `${prefix}receipts`,
      tenantReceipts: `${prefix}tenant_receipts`,
      secrets: `${prefix}secrets`,
      taints: `${prefix}taints`,
      history: `${prefix}history`,
      executions: `${prefix}executions`,
    };
    this.ownsPool = typeof source === "string";
    this.receipts = {
      append: (r, head) => this.appendReceipt(r, head),
      head: (chain) => this.receiptHead(chain),
      read: (from) => this.readReceipts(from),
      chains: () => this.receiptChains(),
    };
  }

  private pool(): Promise<PgPool> {
    if (this.poolValue) return Promise.resolve(this.poolValue);
    this.ready ??= (async () => {
      const pool =
        typeof this.source === "string"
          ? await makePool(this.source, this.options.max ?? 10, this.readOnly)
          : this.source;
      if (this.readOnly) {
        this.poolValue = pool;
        return pool;
      }
      const { approvals, limits, grants, receipts, tenantReceipts, secrets, taints, history, executions } = this.t;
      await this.inTx(pool, async (c) => {
        await c.query("SELECT pg_advisory_xact_lock(hashtext('viewport_hitl_migrate'))");
        await c.query(`
          CREATE TABLE IF NOT EXISTS ${approvals} (
            id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, status TEXT NOT NULL, tenant TEXT, tool TEXT NOT NULL,
            requested_at TEXT NOT NULL, expires_at TEXT NOT NULL, version INTEGER NOT NULL, doc JSONB NOT NULL);
          CREATE INDEX IF NOT EXISTS ${approvals}_status ON ${approvals} (status, expires_at);
          CREATE INDEX IF NOT EXISTS ${approvals}_requested ON ${approvals} (requested_at DESC, id DESC);
          CREATE TABLE IF NOT EXISTS ${limits} (
            id TEXT PRIMARY KEY, key TEXT NOT NULL, amount DOUBLE PRECISION NOT NULL, at DOUBLE PRECISION NOT NULL,
            state TEXT NOT NULL, expires_at DOUBLE PRECISION NOT NULL);
          CREATE INDEX IF NOT EXISTS ${limits}_key ON ${limits} (key, at);
          CREATE TABLE IF NOT EXISTS ${grants} (
            id TEXT PRIMARY KEY, tenant TEXT, scope_key TEXT NOT NULL, tool TEXT NOT NULL, expires_at TEXT NOT NULL,
            revoked_at TEXT, doc JSONB NOT NULL);
          CREATE INDEX IF NOT EXISTS ${grants}_lookup ON ${grants} (tool, scope_key);
          CREATE TABLE IF NOT EXISTS ${receipts} (seq BIGINT PRIMARY KEY, entry_digest TEXT NOT NULL, doc JSONB NOT NULL);
          CREATE TABLE IF NOT EXISTS ${secrets} (name TEXT PRIMARY KEY, value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS ${taints} (scope TEXT PRIMARY KEY, reason TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS ${tenantReceipts} (
            tenant TEXT NOT NULL, seq BIGINT NOT NULL, entry_digest TEXT NOT NULL, doc JSONB NOT NULL, PRIMARY KEY (tenant, seq));
          CREATE TABLE IF NOT EXISTS ${history} (
            seq BIGSERIAL PRIMARY KEY, id TEXT NOT NULL UNIQUE, scope TEXT NOT NULL, at DOUBLE PRECISION NOT NULL, doc JSONB NOT NULL);
          CREATE INDEX IF NOT EXISTS ${history}_scope ON ${history} (scope, at, seq);
          CREATE TABLE IF NOT EXISTS ${executions} (
            key TEXT PRIMARY KEY, status TEXT NOT NULL, consumed_at TEXT NOT NULL, doc JSONB NOT NULL);
          CREATE INDEX IF NOT EXISTS ${executions}_due ON ${executions} (status, consumed_at);
        `);
      });
      this.poolValue = pool;
      return pool;
    })().catch((e) => {
      this.ready = undefined;
      throw e;
    });
    return this.ready;
  }

  private async inTx<T>(pool: PgPool, fn: (c: PoolClient) => Promise<T>): Promise<T> {
    const c = await pool.connect();
    try {
      await c.query("BEGIN");
      const out = await fn(c);
      await c.query("COMMIT");
      c.release();
      return out;
    } catch (e) {
      try {
        await c.query("ROLLBACK");
        c.release();
      } catch (rollbackError) {
        c.release(rollbackError);
      }
      throw e;
    }
  }

  private async tx<T>(fn: (c: PoolClient) => Promise<T>): Promise<T> {
    this.writable();
    return this.inTx(await this.pool(), fn);
  }

  /** True when opened with `{ readonly: true }`. */
  get readOnly(): boolean {
    return this.options.readonly === true;
  }

  private writable(): void {
    if (this.readOnly) throw new HitlError("hitl.read_only", "The postgres store was opened read-only");
  }

  private async q(sql: string, params: unknown[] = []): Promise<QueryResult> {
    return (await this.pool()).query(sql, params);
  }

  async createOrGet(approval: Approval): Promise<{ approval: Approval; created: boolean }> {
    this.writable();
    const r = await this.q(
      `INSERT INTO ${this.t.approvals} (id, idempotency_key, status, tenant, tool, requested_at, expires_at, version, doc)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (idempotency_key) DO NOTHING RETURNING doc`,
      [
        approval.id,
        approval.idempotency_key,
        approval.status,
        approval.tenant,
        approval.action.tool,
        approval.requested_at,
        approval.expires_at,
        approval.version,
        JSON.stringify(approval),
      ],
    );
    if (r.rows.length === 1) return { approval: doc<Approval>(r.rows[0]), created: true };
    const existing = await this.findByKey(approval.idempotency_key);
    if (!existing) throw new HitlError("hitl.store_unavailable", "approval vanished between insert and read");
    return { approval: existing, created: false };
  }

  async get(id: string): Promise<Approval | null> {
    const r = await this.q(`SELECT doc FROM ${this.t.approvals} WHERE id = $1`, [id]);
    return r.rows[0] ? doc<Approval>(r.rows[0]) : null;
  }

  async findByKey(key: string): Promise<Approval | null> {
    const r = await this.q(`SELECT doc FROM ${this.t.approvals} WHERE idempotency_key = $1`, [key]);
    return r.rows[0] ? doc<Approval>(r.rows[0]) : null;
  }

  async findByKeyPrefix(prefix: string, limit: number): Promise<Approval[]> {
    const r = await this.q(
      `SELECT doc FROM ${this.t.approvals} WHERE starts_with(idempotency_key, $1) ORDER BY requested_at DESC, id DESC LIMIT $2`,
      [prefix, limit],
    );
    return r.rows.map((row) => doc<Approval>(row));
  }

  async update(next: Approval, expectedVersion: number): Promise<Approval | Conflict> {
    this.writable();
    if (next.version > expectedVersion) {
      const r = await this.q(
        `UPDATE ${this.t.approvals} SET status = $3, tenant = $4, expires_at = $5, version = $6, doc = $7 WHERE id = $1 AND version = $2 RETURNING doc`,
        [next.id, expectedVersion, next.status, next.tenant, next.expires_at, next.version, JSON.stringify(next)],
      );
      if (r.rows.length === 1) {
        await this.q("SELECT pg_notify($1, $2)", [CHANNEL, next.id]);
        return doc<Approval>(r.rows[0]);
      }
    }
    return { conflict: true, current: await this.get(next.id) };
  }

  async list(query: ApprovalQuery = {}): Promise<Page<Approval>> {
    const where: string[] = [];
    const params: unknown[] = [];
    const p = (v: unknown) => {
      params.push(v);
      return `$${params.length}`;
    };
    if (query.status) where.push(`status = ${p(query.status)}`);
    if (query.tenant !== undefined) {
      const list: readonly (string | null)[] = Array.isArray(query.tenant)
        ? query.tenant
        : [query.tenant as string | null];
      const named = list.filter((t): t is string => t !== null);
      const parts = [
        ...(named.length > 0 ? [`tenant = ANY(${p(named)}::text[])`] : []),
        ...(list.includes(null) ? ["tenant IS NULL"] : []),
      ];
      where.push(parts.length > 0 ? `(${parts.join(" OR ")})` : "FALSE");
    }
    if (query.tool) where.push(`tool = ${p(query.tool)}`);
    if (query.cursor) {
      const [at, id] = decodeCursor(query.cursor);
      where.push(`(requested_at, id) < (${p(at)}, ${p(id)})`);
    }
    const limit = Math.max(1, Math.min(query.limit ?? 50, 1000));
    const r = await this.q(
      `SELECT doc FROM ${this.t.approvals} ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY requested_at DESC, id DESC LIMIT ${p(limit + 1)}`,
      params,
    );
    const items = r.rows.slice(0, limit).map((row) => doc<Approval>(row));
    const last = items[items.length - 1];
    return { items, next: r.rows.length > limit && last ? encodeCursor(last.requested_at, last.id) : null };
  }

  async dueForExpiry(nowIso: string, limit: number): Promise<Approval[]> {
    const r = await this.q(
      `SELECT doc FROM ${this.t.approvals} WHERE status = 'pending' AND expires_at <= $1 ORDER BY expires_at LIMIT $2`,
      [nowIso, limit],
    );
    return r.rows.map((row) => doc<Approval>(row));
  }

  // One LISTEN connection per store (not one per waiter, which could exhaust the pool and deadlock). It fans
  // notifications out by approval id and reconnects with backoff; while it is down, waiters fall back to polling.
  private readonly subscribers = new Map<string, Set<() => void>>();
  private listener:
    | { query(sql: string): Promise<unknown>; end?(): Promise<void>; release?(e?: unknown): void }
    | undefined;
  private listening: Promise<void> | undefined;
  private listenerBackoffMs = 100;
  private closed = false;

  private ensureListener(): void {
    if (this.listener || this.listening || this.closed) return;
    this.listening = (async () => {
      try {
        let client: PoolClient & { end?(): Promise<void>; connect?(): Promise<void> };
        if (typeof this.source === "string") {
          const mod = (await import("pg")) as unknown as {
            default?: { Client: new (o: unknown) => PoolClient & { connect(): Promise<void>; end(): Promise<void> } };
            Client?: new (o: unknown) => PoolClient & { connect(): Promise<void>; end(): Promise<void> };
          };
          const Client = mod.default?.Client ?? mod.Client;
          if (!Client) throw new Error("pg.Client not found");
          const c = new Client({ connectionString: this.source });
          await c.connect();
          client = c;
        } else client = await this.source.connect();
        const down = () => {
          if (this.listener !== client) return;
          this.listener = undefined;
          this.scheduleReconnect();
        };
        client.on("notification", (msg) => {
          if (msg.channel !== CHANNEL || msg.payload === undefined) return;
          for (const fn of this.subscribers.get(msg.payload) ?? []) fn();
        });
        (client as unknown as { on(e: string, fn: () => void): unknown }).on("error", down);
        (client as unknown as { on(e: string, fn: () => void): unknown }).on("end", down);
        await client.query(`LISTEN ${CHANNEL}`);
        this.listener = client;
        this.listenerBackoffMs = 100;
        if (this.closed) await this.endListener();
      } catch {
        this.scheduleReconnect();
      } finally {
        this.listening = undefined;
      }
    })();
  }

  private scheduleReconnect(): void {
    if (this.closed || this.subscribers.size === 0) return;
    const ms = this.listenerBackoffMs;
    this.listenerBackoffMs = Math.min(ms * 2, 30_000);
    const t = setTimeout(() => this.ensureListener(), ms);
    (t as { unref?: () => void }).unref?.();
  }

  private async endListener(): Promise<void> {
    const c = this.listener;
    this.listener = undefined;
    if (!c) return;
    try {
      if (c.end) await c.end();
      else c.release?.();
    } catch {
      // closing
    }
  }

  /** Pushes new versions of one approval via the store's shared LISTEN connection (polling covers outages). */
  async *watch(id: string, signal: AbortSignal): AsyncIterable<Approval> {
    let pending = false;
    let wake: (() => void) | undefined;
    const fn = () => {
      pending = true;
      wake?.();
    };
    const set = this.subscribers.get(id) ?? new Set();
    set.add(fn);
    this.subscribers.set(id, set);
    this.ensureListener();
    const onAbort = () => wake?.();
    signal.addEventListener("abort", onAbort);
    try {
      while (!signal.aborted) {
        if (!pending) await new Promise<void>((r) => (wake = r));
        wake = undefined;
        if (signal.aborted) break;
        pending = false;
        const a = await this.get(id);
        if (a) yield a;
      }
    } finally {
      signal.removeEventListener("abort", onAbort);
      set.delete(fn);
      if (set.size === 0) this.subscribers.delete(id);
    }
  }

  // ---------------------------------------------------------------- limits

  private async usageWith(c: { query: PgPool["query"] }, key: string, windowMs: number, now: number): Promise<number> {
    const r = await c.query(
      `SELECT COALESCE(SUM(amount), 0) AS total FROM ${this.t.limits} WHERE key = $1 AND at > $2 AND (state = 'committed' OR expires_at > $3)`,
      [key, now - windowMs, now],
    );
    return Number(r.rows[0]?.total ?? 0);
  }

  async reserve(input: ReserveInput): Promise<ReserveResult> {
    return this.tx(async (c) => {
      await c.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`viewport_hitl_limit:${input.key}`]);
      await c.query(`DELETE FROM ${this.t.limits} WHERE key = $1 AND state = 'reserved' AND expires_at <= $2`, [
        input.key,
        input.now,
      ]);
      const usage = await this.usageWith(c, input.key, input.windowMs, input.now);
      if (usage + input.amount > input.max) return { ok: false as const, usage };
      const id = newId("rsv");
      await c.query(
        `INSERT INTO ${this.t.limits} (id, key, amount, at, state, expires_at) VALUES ($1, $2, $3, $4, 'reserved', $5)`,
        [id, input.key, input.amount, input.now, input.now + input.ttlMs],
      );
      return { ok: true as const, id };
    });
  }

  async commit(id: string, _now?: number, held?: HeldReservation): Promise<void> {
    this.writable();
    if (!held) {
      await this.q(`UPDATE ${this.t.limits} SET state = 'committed' WHERE id = $1`, [id]);
      return;
    }
    // Upsert, so a reservation cleaned after its TTL still counts once committed.
    await this.q(
      `INSERT INTO ${this.t.limits} (id, key, amount, at, state, expires_at) VALUES ($1, $2, $3, $4, 'committed', 0)
       ON CONFLICT (id) DO UPDATE SET state = 'committed'`,
      [id, held.key, held.amount, held.at],
    );
  }

  /** A reservation of an unsettled execution never expires (8.64e15 is the largest Date). */
  async hold(id: string): Promise<void> {
    this.writable();
    await this.q(`UPDATE ${this.t.limits} SET expires_at = 8.64e15 WHERE id = $1 AND state = 'reserved'`, [id]);
  }

  async release(id: string): Promise<void> {
    this.writable();
    await this.q(`DELETE FROM ${this.t.limits} WHERE id = $1 AND state = 'reserved'`, [id]);
  }

  async usage(key: string, windowMs: number, now: number): Promise<number> {
    return this.usageWith(await this.pool(), key, windowMs, now);
  }

  async updateHistory(id: string, event: EventDoc): Promise<boolean> {
    this.writable();
    const r = await this.q(`UPDATE ${this.t.history} SET doc = jsonb_set(doc, '{event}', $2::jsonb) WHERE id = $1`, [
      id,
      JSON.stringify(event),
    ]);
    return (r.rowCount ?? 0) > 0;
  }

  // ---------------------------------------------------------------- history taints

  async taint(scope: string, reason: string): Promise<void> {
    this.writable();
    await this.q(
      `INSERT INTO ${this.t.taints} (scope, reason) VALUES ($1, $2) ON CONFLICT (scope) DO UPDATE SET reason = EXCLUDED.reason`,
      [scope, reason],
    );
  }

  async taintedScopes(scopes: readonly string[]): Promise<string[]> {
    if (scopes.length === 0) return [];
    const r = await this.q(`SELECT scope FROM ${this.t.taints} WHERE scope = ANY($1::text[])`, [[...scopes]]);
    return r.rows.map((row) => row.scope as string);
  }

  async clearTaint(scope: string): Promise<void> {
    this.writable();
    await this.q(`DELETE FROM ${this.t.taints} WHERE scope = $1`, [scope]);
  }

  // ---------------------------------------------------------------- secrets

  async getSecret(name: string): Promise<string | null> {
    this.writable(); // A read-only reader never sees a secret
    const r = await this.q(`SELECT value FROM ${this.t.secrets} WHERE name = $1`, [name]);
    return (r.rows[0]?.value as string | undefined) ?? null;
  }

  async putSecretIfAbsent(name: string, value: string): Promise<string> {
    this.writable();
    await this.q(`INSERT INTO ${this.t.secrets} (name, value) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING`, [
      name,
      value,
    ]);
    return (await this.getSecret(name)) as string;
  }

  async putSecret(name: string, value: string): Promise<void> {
    this.writable();
    await this.q(
      `INSERT INTO ${this.t.secrets} (name, value) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value`,
      [name, value],
    );
  }

  // ---------------------------------------------------------------- grants

  async putGrant(g: Grant): Promise<void> {
    this.writable();
    await this.q(
      `INSERT INTO ${this.t.grants} (id, tenant, scope_key, tool, expires_at, revoked_at, doc) VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (id) DO UPDATE SET tenant = EXCLUDED.tenant, scope_key = EXCLUDED.scope_key, tool = EXCLUDED.tool,
       expires_at = EXCLUDED.expires_at, revoked_at = EXCLUDED.revoked_at, doc = EXCLUDED.doc`,
      [g.id, g.tenant, `${g.scope}:${g.scope_key}`, g.tool, g.expires_at, g.revoked_at, JSON.stringify(g)],
    );
  }

  async findGrants(q: GrantQuery): Promise<Grant[]> {
    if (q.scopeKeys.length === 0) return [];
    const r = await this.q(
      `SELECT doc FROM ${this.t.grants} WHERE tool = $1 AND tenant IS NOT DISTINCT FROM $2 AND scope_key = ANY($3)
       AND revoked_at IS NULL AND expires_at > $4 ORDER BY id`,
      [q.tool, q.tenant, q.scopeKeys, q.nowIso],
    );
    return r.rows.map((row) => doc<Grant>(row));
  }

  async revokeGrant(id: string, nowIso: string): Promise<boolean> {
    this.writable();
    const r = await this.q(
      `UPDATE ${this.t.grants} SET revoked_at = $2, doc = jsonb_set(doc, '{revoked_at}', to_jsonb($2::text)) WHERE id = $1 AND revoked_at IS NULL`,
      [id, nowIso],
    );
    return (r.rowCount ?? 0) === 1;
  }

  // ---------------------------------------------------------------- executions

  async putExecution(
    e: Execution,
    options: { leaseMs?: number } = {},
  ): Promise<{ execution: Execution; created: boolean }> {
    this.writable();
    const x = this.t.executions;
    // With a lease length, lease_until comes from the database clock.
    const lease =
      options.leaseMs === undefined
        ? "$4::jsonb"
        : `$4::jsonb || jsonb_build_object('lease_until', ${NOW_MS} + $5::double precision)`;
    const r = await this.q(
      `INSERT INTO ${x} (key, status, consumed_at, doc) VALUES ($1, $2, $3, ${lease}) ON CONFLICT (key) DO NOTHING RETURNING doc`,
      [e.key, e.status, e.consumed_at, JSON.stringify(e), ...(options.leaseMs === undefined ? [] : [options.leaseMs])],
    );
    if (r.rows.length === 1) return { execution: doc<Execution>(r.rows[0]), created: true };
    const cur = await this.getExecution(e.key);
    if (!cur) throw new HitlError("hitl.store_unavailable", "execution vanished between insert and read");
    return { execution: cur, created: false };
  }

  async getExecution(key: string): Promise<Execution | null> {
    const r = await this.q(`SELECT doc FROM ${this.t.executions} WHERE key = $1`, [key]);
    return r.rows[0] ? doc<Execution>(r.rows[0]) : null;
  }

  async takeoverExecution(
    key: string,
    expectedOwner: string | null,
    owner: string,
    leaseMs: number,
    options: { now: number; expired: boolean },
  ): Promise<Execution | null> {
    this.writable();
    // Lease arithmetic on the database clock, so gates with skewed clocks agree.
    const r = await this.q(
      `UPDATE ${this.t.executions}
       SET doc = doc || jsonb_build_object('owner', $3::text, 'lease_until', ${NOW_MS} + $4::double precision)
       WHERE key = $1 AND status = 'consumed' AND (doc->>'owner') IS NOT DISTINCT FROM $2
       AND (NOT $5::boolean OR (doc->>'lease_until') IS NULL OR (doc->>'lease_until')::double precision <= ${NOW_MS})
       RETURNING doc`,
      [key, expectedOwner, owner, leaseMs, options.expired],
    );
    void options.now;
    return r.rows[0] ? doc<Execution>(r.rows[0]) : null;
  }

  async settleExecution(
    key: string,
    o: { ok: boolean; error_type?: string; settled_at: string; owner?: string; lease_expired_by?: number },
  ): Promise<{ execution: Execution; changed: boolean } | null> {
    this.writable();
    const patch = {
      status: "settled",
      ok: o.ok,
      settled_at: o.settled_at,
      ...(o.error_type !== undefined ? { error_type: o.error_type } : {}),
    };
    const r = await this.q(
      `UPDATE ${this.t.executions} SET status = 'settled', doc = doc || $2::jsonb
       WHERE key = $1 AND status = 'consumed' AND ($3::text IS NULL OR doc->>'owner' = $3)
       AND (NOT $4::boolean OR (doc->>'reentrant') = 'true' OR (doc->>'lease_until') IS NULL
            OR (doc->>'lease_until')::double precision <= ${NOW_MS}) RETURNING doc`,
      [key, JSON.stringify(patch), o.owner ?? null, o.lease_expired_by !== undefined],
    );
    if (r.rows.length === 1) return { execution: doc<Execution>(r.rows[0]), changed: true };
    const cur = await this.getExecution(key);
    return cur ? { execution: cur, changed: false } : null;
  }

  async deleteExecution(key: string): Promise<void> {
    this.writable();
    await this.q(`DELETE FROM ${this.t.executions} WHERE key = $1 AND status = 'consumed'`, [key]);
  }

  async dueExecutions(beforeIso: string, limit: number, options?: { now: number }): Promise<Execution[]> {
    // The lease is judged on the database clock.
    const lease =
      options === undefined
        ? ""
        : ` AND ((doc->>'reentrant') = 'true' OR (doc->>'lease_until') IS NULL OR (doc->>'lease_until')::double precision <= ${NOW_MS})`;
    const r = await this.q(
      `SELECT doc FROM ${this.t.executions} WHERE status = 'consumed' AND consumed_at <= $1${lease} ORDER BY consumed_at LIMIT $2`,
      [beforeIso, limit],
    );
    return r.rows.map((row) => doc<Execution>(row));
  }

  // ---------------------------------------------------------------- history

  async appendHistory(entry: HistoryEntry, o: HistoryAppendOptions): Promise<void> {
    const h = this.t.history;
    await this.tx(async (c) => {
      await c.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`viewport_hitl_history:${h}:${entry.scope}`]);
      await c.query(`INSERT INTO ${h} (id, scope, at, doc) VALUES ($1, $2, $3, $4) ON CONFLICT (id) DO NOTHING`, [
        entry.id,
        entry.scope,
        entry.at,
        JSON.stringify(entry),
      ]);
      if (o.retentionMs !== null)
        await c.query(`DELETE FROM ${h} WHERE scope = $1 AND at <= $2`, [entry.scope, o.now - o.retentionMs]);
      await c.query(
        `DELETE FROM ${h} WHERE scope = $1 AND seq NOT IN (SELECT seq FROM ${h} WHERE scope = $1 ORDER BY at DESC, seq DESC LIMIT $2)`,
        [entry.scope, o.maxEntries],
      );
    });
  }

  async readHistory(scope: string): Promise<HistoryEntry[]> {
    const r = await this.q(`SELECT doc FROM ${this.t.history} WHERE scope = $1 ORDER BY at, seq`, [scope]);
    return r.rows.map((row) => doc<HistoryEntry>(row));
  }

  // ---------------------------------------------------------------- receipts

  /** Default chain: `<prefix>receipts`; tenant chains: `<prefix>tenant_receipts`. One advisory lock per chain. */
  private async appendReceipt(receipt: Receipt, expectedHead: string | null): Promise<Receipt | Conflict> {
    const tenant = receipt.tenant ?? null;
    return this.tx(async (c) => {
      await c.query("SELECT pg_advisory_xact_lock(hashtext($1))", [
        `viewport_hitl_receipts:${this.t.receipts}:${tenant === null ? "" : `t:${tenant}`}`,
      ]);
      const head =
        tenant === null
          ? await c.query(`SELECT entry_digest FROM ${this.t.receipts} ORDER BY seq DESC LIMIT 1`)
          : await c.query(
              `SELECT entry_digest FROM ${this.t.tenantReceipts} WHERE tenant = $1 ORDER BY seq DESC LIMIT 1`,
              [tenant],
            );
      if (((head.rows[0]?.entry_digest as string | undefined) ?? null) !== expectedHead)
        return { conflict: true as const, current: null };
      if (tenant === null)
        await c.query(`INSERT INTO ${this.t.receipts} (seq, entry_digest, doc) VALUES ($1, $2, $3)`, [
          receipt.seq,
          receipt.entry_digest,
          JSON.stringify(receipt),
        ]);
      else
        await c.query(`INSERT INTO ${this.t.tenantReceipts} (tenant, seq, entry_digest, doc) VALUES ($1, $2, $3, $4)`, [
          tenant,
          receipt.seq,
          receipt.entry_digest,
          JSON.stringify(receipt),
        ]);
      return receipt;
    });
  }

  private async receiptHead(chain: string | null = null): Promise<{ seq: number; digest: string } | null> {
    const r =
      chain === null
        ? await this.q(`SELECT seq, entry_digest FROM ${this.t.receipts} ORDER BY seq DESC LIMIT 1`)
        : await this.q(
            `SELECT seq, entry_digest FROM ${this.t.tenantReceipts} WHERE tenant = $1 ORDER BY seq DESC LIMIT 1`,
            [chain],
          );
    const row = r.rows[0];
    return row ? { seq: Number(row.seq), digest: row.entry_digest as string } : null;
  }

  private async *readReceipts(from?: number | ReceiptReadOptions): AsyncIterable<Receipt> {
    const o = receiptRead(from);
    let next = o.fromSeq;
    let left = o.limit;
    while (left > 0) {
      const page = Math.min(500, left);
      const r =
        o.chain === null
          ? await this.q(`SELECT doc FROM ${this.t.receipts} WHERE seq >= $1 ORDER BY seq LIMIT $2`, [next, page])
          : await this.q(
              `SELECT doc FROM ${this.t.tenantReceipts} WHERE tenant = $1 AND seq >= $2 ORDER BY seq LIMIT $3`,
              [o.chain, next, page],
            );
      for (const row of r.rows) yield doc<Receipt>(row);
      left -= r.rows.length;
      if (r.rows.length < page) return;
      next = doc<Receipt>(r.rows[r.rows.length - 1]).seq + 1;
    }
  }

  private async receiptChains(): Promise<string[]> {
    const r = await this.q(`SELECT DISTINCT tenant FROM ${this.t.tenantReceipts} ORDER BY tenant`);
    return r.rows.map((row) => row.tenant as string);
  }

  /** Drop this store's tables (tests and teardown). */
  async dropTables(): Promise<void> {
    const pool = await this.pool();
    await pool.query(`DROP TABLE IF EXISTS ${Object.values(this.t).join(", ")}`);
  }

  async close(): Promise<void> {
    this.closed = true;
    await this.listening?.catch(() => undefined);
    await this.endListener();
    const pool = this.poolValue ?? (this.ready ? await this.ready.catch(() => undefined) : undefined);
    this.poolValue = undefined;
    this.ready = undefined;
    if (pool && this.ownsPool) await pool.end();
  }
}

const encodeCursor = (at: string, id: string): string => btoa(JSON.stringify([at, id]));
function decodeCursor(c: string): [string, string] {
  try {
    const v = JSON.parse(atob(c)) as unknown;
    if (Array.isArray(v) && typeof v[0] === "string" && typeof v[1] === "string") return [v[0], v[1]];
  } catch {
    // fall through
  }
  throw new HitlError("hitl.cursor_invalid", "invalid list cursor");
}

/** `postgres(process.env.DATABASE_URL)` or `postgres(pool)`. */
export const postgres = (source: string | PgPool, options: PostgresOptions = {}): PostgresStore =>
  new PostgresStore(source, options);
