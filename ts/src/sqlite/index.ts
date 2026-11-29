/**
 * `@viewportai/hitl/sqlite`: durable approvals, limits, grants and receipts in one SQLite file. WAL mode,
 * `BEGIN IMMEDIATE` for every compare-and-set, `UNIQUE(idempotency_key)`. Uses `node:sqlite` when available
 * (Node >= 22.13 unflagged), else the optional peer `better-sqlite3`. Safe across processes sharing the file.
 */

import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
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
import { leaseLive, receiptRead } from "../store/types.js";
import type { Approval, Grant } from "../types.js";

/** The statement surface shared by `node:sqlite` and `better-sqlite3`. */
interface Statement {
  run(...params: unknown[]): { changes: number | bigint };
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
}
/** How long setup retries while another process holds the new database file (WAL switch, schema). */
const SETUP_RETRY_MS = 5_000;
const isBusy = (e: unknown): boolean => {
  const code = String((e as { code?: unknown } | null)?.code ?? "");
  const message = String((e as { message?: unknown } | null)?.message ?? "");
  return /SQLITE_(BUSY|LOCKED)/.test(code) || /database (is|table is) locked|database is busy/i.test(message);
};

export interface SqliteDatabase {
  exec(sql: string): unknown;
  prepare(sql: string): Statement;
  close(): unknown;
}

export interface SqliteOptions {
  /** Use this connection instead of opening `path` (any `node:sqlite` / `better-sqlite3` compatible database). */
  database?: SqliteDatabase;
  /** Force a driver. Default: `node:sqlite` when it loads, else `better-sqlite3`. */
  driver?: "node:sqlite" | "better-sqlite3";
  /** Milliseconds to wait for another process's write lock. Default 5000. */
  busyTimeoutMs?: number;
  /**
   * Open read-only: the file must exist, no migrations run, and every write raises
   * `HitlError("hitl.read_only")`. For dashboards and auditors that must never change the store.
   */
  readonly?: boolean;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS hitl_approvals (
  id TEXT PRIMARY KEY,
  idempotency_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL,
  tenant TEXT,
  tool TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  version INTEGER NOT NULL,
  doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hitl_approvals_status ON hitl_approvals (status, expires_at);
CREATE INDEX IF NOT EXISTS hitl_approvals_requested ON hitl_approvals (requested_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS hitl_limits (
  id TEXT PRIMARY KEY,
  key TEXT NOT NULL,
  amount REAL NOT NULL,
  at REAL NOT NULL,
  state TEXT NOT NULL,
  expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS hitl_limits_key ON hitl_limits (key, at);
CREATE TABLE IF NOT EXISTS hitl_grants (
  id TEXT PRIMARY KEY,
  tenant TEXT,
  scope_key TEXT NOT NULL,
  tool TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hitl_grants_lookup ON hitl_grants (tool, scope_key);
CREATE TABLE IF NOT EXISTS hitl_history (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL,
  at REAL NOT NULL,
  doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hitl_history_scope ON hitl_history (scope, at, seq);
CREATE TABLE IF NOT EXISTS hitl_executions (
  key TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  consumed_at TEXT NOT NULL,
  doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hitl_executions_due ON hitl_executions (status, consumed_at);
CREATE TABLE IF NOT EXISTS hitl_receipts (
  seq INTEGER PRIMARY KEY,
  entry_digest TEXT NOT NULL,
  doc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hitl_taints (
  scope TEXT PRIMARY KEY,
  reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hitl_secrets (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hitl_tenant_receipts (
  tenant TEXT NOT NULL,
  seq INTEGER NOT NULL,
  entry_digest TEXT NOT NULL,
  doc TEXT NOT NULL,
  PRIMARY KEY (tenant, seq)
);
`;

type Listener = (a: Approval) => void;
/** In-process wake-ups for stores sharing one file; other processes are seen by polling. */
const listeners = new Map<string, Map<string, Set<Listener>>>();

async function openDatabase(path: string, driver: SqliteOptions["driver"], readonly: boolean): Promise<SqliteDatabase> {
  if (driver !== "better-sqlite3") {
    try {
      const mod = (await import("node:sqlite")) as unknown as {
        DatabaseSync: new (p: string, o?: Record<string, unknown>) => SqliteDatabase;
      };
      return readonly ? new mod.DatabaseSync(path, { readOnly: true }) : new mod.DatabaseSync(path);
    } catch (e) {
      if (driver === "node:sqlite")
        throw new HitlError("hitl.store_unavailable", "node:sqlite is not available (Node >= 22.13)", { cause: e });
    }
  }
  try {
    const mod = (await import("better-sqlite3")) as unknown as {
      default: new (p: string, o?: Record<string, unknown>) => SqliteDatabase;
    };
    return readonly ? new mod.default(path, { readonly: true, fileMustExist: true }) : new mod.default(path);
  } catch (e) {
    throw new HitlError(
      "hitl.store_unavailable",
      "SQLite needs Node >= 22.13 (node:sqlite) or the better-sqlite3 package: npm install better-sqlite3",
      { cause: e },
    );
  }
}

const parse = <T>(row: unknown): T => JSON.parse((row as { doc: string }).doc) as T;

/** SQLite store. Construct with `sqlite(path)`; the connection opens lazily on first use. */
export class SqliteStore implements HitlStore {
  readonly name = "sqlite";
  readonly receipts: ReceiptStore;
  private db: SqliteDatabase | undefined;
  private opening: Promise<SqliteDatabase> | undefined;
  private readonly stmts = new Map<string, Statement>();

  readonly path: string;
  private readonly options: SqliteOptions;
  constructor(path: string, options: SqliteOptions = {}) {
    this.path = path;
    this.options = options;
    this.receipts = {
      append: (r, head) => this.appendReceipt(r, head),
      head: (chain) => this.receiptHead(chain),
      read: (from) => this.readReceipts(from),
      chains: () => this.receiptChains(),
    };
  }

  private async conn(): Promise<SqliteDatabase> {
    if (this.db) return this.db;
    this.opening ??= (async () => {
      let db = this.options.database;
      if (!db) {
        if (this.path !== ":memory:" && !this.readOnly) mkdirSync(dirname(this.path), { recursive: true });
        try {
          db = await openDatabase(this.path, this.options.driver, this.readOnly);
        } catch (e) {
          if (e instanceof HitlError) throw e;
          throw new HitlError("hitl.store_unavailable", `Could not open ${this.path}`, { cause: e });
        }
      }
      db.exec(`PRAGMA busy_timeout = ${Math.max(0, Math.floor(this.options.busyTimeoutMs ?? 5000))}`);
      if (this.readOnly) {
        db.exec("PRAGMA query_only = ON");
        this.db = db;
        return db;
      }
      // Several processes opening a new file at once contend for the WAL switch and the schema: retry while the
      // database is busy (about 5 s), and on failure close the connection so nothing half-set-up is kept.
      const deadline = Date.now() + SETUP_RETRY_MS;
      for (let delay = 10; ; delay = Math.min(delay * 2, 250)) {
        try {
          if (this.path !== ":memory:") db.exec("PRAGMA journal_mode = WAL");
          // FULL: an approval marked used is on disk before consume returns, so a power loss never lets it run twice.
          db.exec("PRAGMA synchronous = FULL");
          db.exec(SCHEMA);
          break;
        } catch (e) {
          if (isBusy(e) && Date.now() < deadline) {
            await new Promise((r) => setTimeout(r, delay));
            continue;
          }
          if (!this.options.database) {
            try {
              db.close();
            } catch {
              // closing a half-open connection is best effort
            }
          }
          throw new HitlError("hitl.store_unavailable", `Could not set up ${this.path}`, { cause: e });
        }
      }
      this.db = db;
      return db;
    })();
    // A failed open is not cached: the next call tries again.
    this.opening.catch(() => {
      this.opening = undefined;
    });
    return this.opening;
  }

  private st(db: SqliteDatabase, sql: string): Statement {
    let s = this.stmts.get(sql);
    if (!s) {
      s = db.prepare(sql);
      this.stmts.set(sql, s);
    }
    return s;
  }

  /** True when opened with `{ readonly: true }`. */
  get readOnly(): boolean {
    return this.options.readonly === true;
  }

  private writable(): void {
    if (this.readOnly) throw new HitlError("hitl.read_only", `The sqlite store ${this.path} was opened read-only`);
  }

  /** Run `fn` inside `BEGIN IMMEDIATE`: the write lock is taken up front, so read-check-write is atomic. */
  private async tx<T>(fn: (db: SqliteDatabase) => T): Promise<T> {
    this.writable();
    const db = await this.conn();
    db.exec("BEGIN IMMEDIATE");
    try {
      const out = fn(db);
      db.exec("COMMIT");
      return out;
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
  }

  private notify(a: Approval): void {
    for (const fn of listeners.get(this.path)?.get(a.id) ?? []) fn(structuredClone(a));
  }

  async createOrGet(approval: Approval): Promise<{ approval: Approval; created: boolean }> {
    return this.tx((db) => {
      const r = this.st(
        db,
        "INSERT INTO hitl_approvals (id, idempotency_key, status, tenant, tool, requested_at, expires_at, version, doc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (idempotency_key) DO NOTHING",
      ).run(
        approval.id,
        approval.idempotency_key,
        approval.status,
        approval.tenant,
        approval.action.tool,
        approval.requested_at,
        approval.expires_at,
        approval.version,
        JSON.stringify(approval),
      );
      if (Number(r.changes) === 1) return { approval: structuredClone(approval), created: true };
      const row = this.st(db, "SELECT doc FROM hitl_approvals WHERE idempotency_key = ?").get(approval.idempotency_key);
      return { approval: parse<Approval>(row), created: false };
    });
  }

  async get(id: string): Promise<Approval | null> {
    const row = this.st(await this.conn(), "SELECT doc FROM hitl_approvals WHERE id = ?").get(id);
    return row ? parse<Approval>(row) : null;
  }

  async findByKey(key: string): Promise<Approval | null> {
    const row = this.st(await this.conn(), "SELECT doc FROM hitl_approvals WHERE idempotency_key = ?").get(key);
    return row ? parse<Approval>(row) : null;
  }

  async findByKeyPrefix(prefix: string, limit: number): Promise<Approval[]> {
    // A range over the UNIQUE index (BINARY collation compares UTF-8 bytes), then an exact prefix check.
    return this.st(
      await this.conn(),
      "SELECT doc FROM hitl_approvals WHERE idempotency_key >= ? AND idempotency_key < ? ORDER BY requested_at DESC, id DESC LIMIT ?",
    )
      .all(prefix, `${prefix}\u{10FFFF}`, limit)
      .map((r) => parse<Approval>(r))
      .filter((a) => a.idempotency_key.startsWith(prefix));
  }

  async update(next: Approval, expectedVersion: number): Promise<Approval | Conflict> {
    const out = await this.tx((db): Approval | Conflict => {
      if (next.version <= expectedVersion) {
        const cur = this.st(db, "SELECT doc FROM hitl_approvals WHERE id = ?").get(next.id);
        return { conflict: true, current: cur ? parse<Approval>(cur) : null };
      }
      const r = this.st(
        db,
        "UPDATE hitl_approvals SET status = ?, tenant = ?, expires_at = ?, version = ?, doc = ? WHERE id = ? AND version = ?",
      ).run(next.status, next.tenant, next.expires_at, next.version, JSON.stringify(next), next.id, expectedVersion);
      if (Number(r.changes) === 1) return structuredClone(next);
      const cur = this.st(db, "SELECT doc FROM hitl_approvals WHERE id = ?").get(next.id);
      return { conflict: true, current: cur ? parse<Approval>(cur) : null };
    });
    if (!("conflict" in out)) this.notify(out);
    return out;
  }

  async list(query: ApprovalQuery = {}): Promise<Page<Approval>> {
    const where: string[] = [];
    const params: unknown[] = [];
    if (query.status) {
      where.push("status = ?");
      params.push(query.status);
    }
    if (query.tenant !== undefined) {
      const list: readonly (string | null)[] = Array.isArray(query.tenant)
        ? query.tenant
        : [query.tenant as string | null];
      const named = list.filter((t): t is string => t !== null);
      const parts = [
        ...(named.length > 0 ? [`tenant IN (${named.map(() => "?").join(", ")})`] : []),
        ...(list.includes(null) ? ["tenant IS NULL"] : []),
      ];
      where.push(parts.length > 0 ? `(${parts.join(" OR ")})` : "0");
      params.push(...named);
    }
    if (query.tool) {
      where.push("tool = ?");
      params.push(query.tool);
    }
    if (query.cursor) {
      const [at, id] = decodeCursor(query.cursor);
      where.push("(requested_at < ? OR (requested_at = ? AND id < ?))");
      params.push(at, at, id);
    }
    const limit = Math.max(1, Math.min(query.limit ?? 50, 1000));
    const sql = `SELECT doc FROM hitl_approvals ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY requested_at DESC, id DESC LIMIT ?`;
    const rows = (await this.conn()).prepare(sql).all(...params, limit + 1);
    const items = rows.slice(0, limit).map((r) => parse<Approval>(r));
    const last = items[items.length - 1];
    return { items, next: rows.length > limit && last ? encodeCursor(last.requested_at, last.id) : null };
  }

  async dueForExpiry(nowIso: string, limit: number): Promise<Approval[]> {
    return this.st(
      await this.conn(),
      "SELECT doc FROM hitl_approvals WHERE status = 'pending' AND expires_at <= ? ORDER BY expires_at LIMIT ?",
    )
      .all(nowIso, limit)
      .map((r) => parse<Approval>(r));
  }

  async *watch(id: string, signal: AbortSignal): AsyncIterable<Approval> {
    const queue: Approval[] = [];
    let wake: (() => void) | undefined;
    const fn: Listener = (a) => {
      queue.push(a);
      wake?.();
    };
    const byId = listeners.get(this.path) ?? new Map<string, Set<Listener>>();
    listeners.set(this.path, byId);
    const set = byId.get(id) ?? new Set();
    byId.set(id, set);
    set.add(fn);
    const onAbort = () => wake?.();
    signal.addEventListener("abort", onAbort);
    try {
      while (!signal.aborted) {
        if (queue.length === 0) await new Promise<void>((r) => (wake = r));
        wake = undefined;
        while (queue.length > 0) yield queue.shift() as Approval;
      }
    } finally {
      set.delete(fn);
      if (set.size === 0) byId.delete(id);
      signal.removeEventListener("abort", onAbort);
    }
  }

  // ---------------------------------------------------------------- limits

  private usageIn(db: SqliteDatabase, key: string, windowMs: number, now: number): number {
    const row = this.st(
      db,
      "SELECT COALESCE(SUM(amount), 0) AS total FROM hitl_limits WHERE key = ? AND at > ? AND (state = 'committed' OR expires_at > ?)",
    ).get(key, now - windowMs, now) as { total: number };
    return Number(row.total);
  }

  async reserve(input: ReserveInput): Promise<ReserveResult> {
    return this.tx((db) => {
      this.st(db, "DELETE FROM hitl_limits WHERE key = ? AND state = 'reserved' AND expires_at <= ?").run(
        input.key,
        input.now,
      );
      const usage = this.usageIn(db, input.key, input.windowMs, input.now);
      if (usage + input.amount > input.max) return { ok: false as const, usage };
      const id = newId("rsv");
      this.st(
        db,
        "INSERT INTO hitl_limits (id, key, amount, at, state, expires_at) VALUES (?, ?, ?, ?, 'reserved', ?)",
      ).run(id, input.key, input.amount, input.now, input.now + input.ttlMs);
      return { ok: true as const, id };
    });
  }

  async commit(id: string, _now?: number, held?: HeldReservation): Promise<void> {
    this.writable();
    const db = await this.conn();
    if (!held) {
      this.st(db, "UPDATE hitl_limits SET state = 'committed' WHERE id = ?").run(id);
      return;
    }
    // Upsert, so a reservation cleaned after its TTL still counts once committed.
    this.st(
      db,
      "INSERT INTO hitl_limits (id, key, amount, at, state, expires_at) VALUES (?, ?, ?, ?, 'committed', 0) ON CONFLICT (id) DO UPDATE SET state = 'committed'",
    ).run(id, held.key, held.amount, held.at);
  }

  /** A reservation of an unsettled execution never expires (8.64e15 is the largest Date). */
  async hold(id: string): Promise<void> {
    this.writable();
    this.st(await this.conn(), "UPDATE hitl_limits SET expires_at = 8.64e15 WHERE id = ? AND state = 'reserved'").run(
      id,
    );
  }

  async release(id: string): Promise<void> {
    this.writable();
    this.st(await this.conn(), "DELETE FROM hitl_limits WHERE id = ? AND state = 'reserved'").run(id);
  }

  async usage(key: string, windowMs: number, now: number): Promise<number> {
    return this.usageIn(await this.conn(), key, windowMs, now);
  }

  async updateHistory(id: string, event: EventDoc): Promise<boolean> {
    this.writable();
    const db = await this.conn();
    const row = this.st(db, "SELECT doc FROM hitl_history WHERE id = ?").get(id);
    if (!row) return false;
    const entry = { ...parse<HistoryEntry>(row), event };
    this.st(db, "UPDATE hitl_history SET doc = ? WHERE id = ?").run(JSON.stringify(entry), id);
    return true;
  }

  // ---------------------------------------------------------------- history taints

  async taint(scope: string, reason: string): Promise<void> {
    this.writable();
    this.st(
      await this.conn(),
      "INSERT INTO hitl_taints (scope, reason) VALUES (?, ?) ON CONFLICT (scope) DO UPDATE SET reason = excluded.reason",
    ).run(scope, reason);
  }

  async taintedScopes(scopes: readonly string[]): Promise<string[]> {
    if (scopes.length === 0) return [];
    return (await this.conn())
      .prepare(`SELECT scope FROM hitl_taints WHERE scope IN (${scopes.map(() => "?").join(", ")})`)
      .all(...scopes)
      .map((r) => (r as { scope: string }).scope);
  }

  async clearTaint(scope: string): Promise<void> {
    this.writable();
    this.st(await this.conn(), "DELETE FROM hitl_taints WHERE scope = ?").run(scope);
  }

  // ---------------------------------------------------------------- secrets

  async getSecret(name: string): Promise<string | null> {
    this.writable(); // A read-only reader never sees a secret
    const row = this.st(await this.conn(), "SELECT value FROM hitl_secrets WHERE name = ?").get(name) as
      | { value: string }
      | undefined;
    return row ? row.value : null;
  }

  async putSecretIfAbsent(name: string, value: string): Promise<string> {
    return this.tx((db) => {
      this.st(db, "INSERT INTO hitl_secrets (name, value) VALUES (?, ?) ON CONFLICT (name) DO NOTHING").run(
        name,
        value,
      );
      return (this.st(db, "SELECT value FROM hitl_secrets WHERE name = ?").get(name) as { value: string }).value;
    });
  }

  async putSecret(name: string, value: string): Promise<void> {
    this.writable();
    this.st(
      await this.conn(),
      "INSERT INTO hitl_secrets (name, value) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
    ).run(name, value);
  }

  // ---------------------------------------------------------------- grants

  async putGrant(grant: Grant): Promise<void> {
    this.writable();
    this.st(
      await this.conn(),
      "INSERT OR REPLACE INTO hitl_grants (id, tenant, scope_key, tool, expires_at, revoked_at, doc) VALUES (?, ?, ?, ?, ?, ?, ?)",
    ).run(
      grant.id,
      grant.tenant,
      `${grant.scope}:${grant.scope_key}`,
      grant.tool,
      grant.expires_at,
      grant.revoked_at,
      JSON.stringify(grant),
    );
  }

  async findGrants(q: GrantQuery): Promise<Grant[]> {
    if (q.scopeKeys.length === 0) return [];
    const marks = q.scopeKeys.map(() => "?").join(", ");
    return (await this.conn())
      .prepare(
        `SELECT doc FROM hitl_grants WHERE tool = ? AND tenant IS ? AND scope_key IN (${marks}) AND revoked_at IS NULL AND expires_at > ? ORDER BY id`,
      )
      .all(q.tool, q.tenant, ...q.scopeKeys, q.nowIso)
      .map((r) => parse<Grant>(r));
  }

  async revokeGrant(id: string, nowIso: string): Promise<boolean> {
    return this.tx((db) => {
      const row = this.st(db, "SELECT doc FROM hitl_grants WHERE id = ? AND revoked_at IS NULL").get(id);
      if (!row) return false;
      const g = { ...parse<Grant>(row), revoked_at: nowIso };
      this.st(db, "UPDATE hitl_grants SET revoked_at = ?, doc = ? WHERE id = ?").run(nowIso, JSON.stringify(g), id);
      return true;
    });
  }

  // ---------------------------------------------------------------- executions

  async putExecution(e: Execution): Promise<{ execution: Execution; created: boolean }> {
    return this.tx((db) => {
      const r = this.st(
        db,
        "INSERT INTO hitl_executions (key, status, consumed_at, doc) VALUES (?, ?, ?, ?) ON CONFLICT (key) DO NOTHING",
      ).run(e.key, e.status, e.consumed_at, JSON.stringify(e));
      if (Number(r.changes) === 1) return { execution: structuredClone(e), created: true };
      return {
        execution: parse<Execution>(this.st(db, "SELECT doc FROM hitl_executions WHERE key = ?").get(e.key)),
        created: false,
      };
    });
  }

  async getExecution(key: string): Promise<Execution | null> {
    const row = this.st(await this.conn(), "SELECT doc FROM hitl_executions WHERE key = ?").get(key);
    return row ? parse<Execution>(row) : null;
  }

  async takeoverExecution(
    key: string,
    expectedOwner: string | null,
    owner: string,
    leaseMs: number,
    options: { now: number; expired: boolean },
  ): Promise<Execution | null> {
    return this.tx((db) => {
      const row = this.st(db, "SELECT doc FROM hitl_executions WHERE key = ? AND status = 'consumed'").get(key);
      if (!row) return null;
      const e = parse<Execution>(row);
      if ((e.owner ?? null) !== expectedOwner) return null;
      if (options.expired && typeof e.lease_until === "number" && options.now < e.lease_until) return null;
      const next: Execution = { ...e, owner, lease_until: options.now + leaseMs };
      this.st(db, "UPDATE hitl_executions SET doc = ? WHERE key = ? AND status = 'consumed'").run(
        JSON.stringify(next),
        key,
      );
      return next;
    });
  }

  async settleExecution(
    key: string,
    o: { ok: boolean; error_type?: string; settled_at: string; owner?: string; lease_expired_by?: number },
  ): Promise<{ execution: Execution; changed: boolean } | null> {
    return this.tx((db) => {
      const row = this.st(db, "SELECT doc FROM hitl_executions WHERE key = ?").get(key);
      if (!row) return null;
      const e = parse<Execution>(row);
      if (e.status === "settled") return { execution: e, changed: false };
      if (o.owner !== undefined && e.owner !== o.owner) return { execution: e, changed: false };
      if (leaseLive(e, o.lease_expired_by)) return { execution: e, changed: false };
      const next: Execution = {
        ...e,
        status: "settled",
        ok: o.ok,
        settled_at: o.settled_at,
        ...(o.error_type !== undefined ? { error_type: o.error_type } : {}),
      };
      this.st(db, "UPDATE hitl_executions SET status = 'settled', doc = ? WHERE key = ? AND status = 'consumed'").run(
        JSON.stringify(next),
        key,
      );
      return { execution: next, changed: true };
    });
  }

  async deleteExecution(key: string): Promise<void> {
    this.writable();
    this.st(await this.conn(), "DELETE FROM hitl_executions WHERE key = ? AND status = 'consumed'").run(key);
  }

  async dueExecutions(beforeIso: string, limit: number, options?: { now: number }): Promise<Execution[]> {
    return this.st(
      await this.conn(),
      "SELECT doc FROM hitl_executions WHERE status = 'consumed' AND consumed_at <= ? AND (? IS NULL OR json_extract(doc, '$.reentrant') = 1 OR json_extract(doc, '$.lease_until') IS NULL OR json_extract(doc, '$.lease_until') <= ?) ORDER BY consumed_at LIMIT ?",
    )
      .all(beforeIso, options?.now ?? null, options?.now ?? null, limit)
      .map((r) => parse<Execution>(r));
  }

  // ---------------------------------------------------------------- history

  async appendHistory(entry: HistoryEntry, o: HistoryAppendOptions): Promise<void> {
    await this.tx((db) => {
      this.st(db, "INSERT OR IGNORE INTO hitl_history (id, scope, at, doc) VALUES (?, ?, ?, ?)").run(
        entry.id,
        entry.scope,
        entry.at,
        JSON.stringify(entry),
      );
      if (o.retentionMs !== null)
        this.st(db, "DELETE FROM hitl_history WHERE scope = ? AND at <= ?").run(entry.scope, o.now - o.retentionMs);
      this.st(
        db,
        "DELETE FROM hitl_history WHERE scope = ? AND seq NOT IN (SELECT seq FROM hitl_history WHERE scope = ? ORDER BY at DESC, seq DESC LIMIT ?)",
      ).run(entry.scope, entry.scope, o.maxEntries);
    });
  }

  async readHistory(scope: string): Promise<HistoryEntry[]> {
    return this.st(await this.conn(), "SELECT doc FROM hitl_history WHERE scope = ? ORDER BY at, seq")
      .all(scope)
      .map((r) => parse<HistoryEntry>(r));
  }

  // ---------------------------------------------------------------- receipts

  /** The default chain lives in `hitl_receipts`; tenant chains in `hitl_tenant_receipts` keyed by (tenant, seq). */
  private async appendReceipt(receipt: Receipt, expectedHead: string | null): Promise<Receipt | Conflict> {
    const tenant = receipt.tenant ?? null;
    return this.tx((db) => {
      const head = (
        tenant === null
          ? this.st(db, "SELECT entry_digest FROM hitl_receipts ORDER BY seq DESC LIMIT 1").get()
          : this.st(db, "SELECT entry_digest FROM hitl_tenant_receipts WHERE tenant = ? ORDER BY seq DESC LIMIT 1").get(
              tenant,
            )
      ) as { entry_digest: string } | undefined;
      if ((head?.entry_digest ?? null) !== expectedHead) return { conflict: true as const, current: null };
      if (tenant === null)
        this.st(db, "INSERT INTO hitl_receipts (seq, entry_digest, doc) VALUES (?, ?, ?)").run(
          receipt.seq,
          receipt.entry_digest,
          JSON.stringify(receipt),
        );
      else
        this.st(db, "INSERT INTO hitl_tenant_receipts (tenant, seq, entry_digest, doc) VALUES (?, ?, ?, ?)").run(
          tenant,
          receipt.seq,
          receipt.entry_digest,
          JSON.stringify(receipt),
        );
      return receipt;
    });
  }

  private async receiptHead(chain: string | null = null): Promise<{ seq: number; digest: string } | null> {
    const db = await this.conn();
    const row = (
      chain === null
        ? this.st(db, "SELECT seq, entry_digest FROM hitl_receipts ORDER BY seq DESC LIMIT 1").get()
        : this.st(
            db,
            "SELECT seq, entry_digest FROM hitl_tenant_receipts WHERE tenant = ? ORDER BY seq DESC LIMIT 1",
          ).get(chain)
    ) as { seq: number; entry_digest: string } | undefined;
    return row ? { seq: Number(row.seq), digest: row.entry_digest } : null;
  }

  private async *readReceipts(from?: number | ReceiptReadOptions): AsyncIterable<Receipt> {
    const o = receiptRead(from);
    const db = await this.conn();
    let next = o.fromSeq;
    let left = o.limit;
    while (left > 0) {
      const page = Math.min(500, left);
      const rows =
        o.chain === null
          ? this.st(db, "SELECT doc FROM hitl_receipts WHERE seq >= ? ORDER BY seq LIMIT ?").all(next, page)
          : this.st(db, "SELECT doc FROM hitl_tenant_receipts WHERE tenant = ? AND seq >= ? ORDER BY seq LIMIT ?").all(
              o.chain,
              next,
              page,
            );
      for (const r of rows) yield parse<Receipt>(r);
      left -= rows.length;
      if (rows.length < page) return;
      next = (parse<Receipt>(rows[rows.length - 1]).seq as number) + 1;
    }
  }

  private async receiptChains(): Promise<string[]> {
    return this.st(await this.conn(), "SELECT DISTINCT tenant FROM hitl_tenant_receipts ORDER BY tenant")
      .all()
      .map((r) => (r as { tenant: string }).tenant);
  }

  async close(): Promise<void> {
    const db = this.db ?? (this.opening ? await this.opening.catch(() => undefined) : undefined);
    this.stmts.clear();
    this.db = undefined;
    this.opening = undefined;
    if (db && !this.options.database) db.close();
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

/** `sqlite(".viewport/hitl.sqlite")`: approvals, limits, grants and receipts in one file. */
export const sqlite = (path = ".viewport/hitl.sqlite", options: SqliteOptions = {}): SqliteStore =>
  new SqliteStore(path, options);
