import type { EventDoc } from "../invariants/schema.js";
import type { Receipt } from "../receipts/chain.js";
import type { Approval, ApprovalStatus, DecisionRecord, Grant } from "../types.js";

/** Returned instead of the write when compare-and-set fails. `current` is what the store holds now. */
export interface Conflict {
  readonly conflict: true;
  readonly current: Approval | null;
}
export const isConflict = (v: unknown): v is Conflict =>
  typeof v === "object" && v !== null && (v as { conflict?: unknown }).conflict === true;

export interface ApprovalQuery {
  status?: ApprovalStatus;
  /**
   * One tenant or a list (`null` is the tenant-less partition). Stores filter in the query itself, never after
   * fetching, so a reader given a tenant list sees only those tenants. An empty list matches nothing.
   */
  tenant?: string | null | readonly (string | null)[];
  tool?: string;
  limit?: number;
  /** Opaque cursor from a previous page. */
  cursor?: string | null;
}

export interface Page<T> {
  items: T[];
  next: string | null;
}

/** Durable approvals. Every write is compare-and-set on `version`; creation is idempotent by `idempotency_key`. */
export interface ApprovalStore {
  createOrGet(approval: Approval): Promise<{ approval: Approval; created: boolean }>;
  get(id: string): Promise<Approval | null>;
  findByKey(key: string): Promise<Approval | null>;
  /**
   * Approvals whose `idempotency_key` starts with `prefix` (newest first, at most `limit`). Redeem uses it to find
   * the approval of one call (`<adapter>:<scope>:<call_id>:`) whose approver edited the args. Optional for
   * third-party stores: without it, edited args are refused at redeem (fail closed).
   */
  findByKeyPrefix?(prefix: string, limit: number): Promise<Approval[]>;
  /** Write `next` only if the stored version equals `expectedVersion`. `next.version` must be greater. */
  update(next: Approval, expectedVersion: number): Promise<Approval | Conflict>;
  /** Newest first. */
  list(query?: ApprovalQuery): Promise<Page<Approval>>;
  /** Pending approvals whose `expires_at` is at or before `nowIso`. */
  dueForExpiry(nowIso: string, limit: number): Promise<Approval[]>;
  /** Optional push of new versions of one approval (the gate polls otherwise). */
  watch?(id: string, signal: AbortSignal): AsyncIterable<Approval>;
}

export interface ReserveInput {
  key: string;
  amount: number;
  /** Maximum allowed usage in the window, or `Infinity` to record without checking. */
  max: number;
  windowMs: number;
  ttlMs: number;
  now: number;
}
export type ReserveResult = { ok: true; id: string } | { ok: false; usage: number };

/** What an execution remembers of each reservation, so settle can commit it even if the row was cleaned (M1). */
export interface HeldReservation {
  id: string;
  key: string;
  amount: number;
  /** Epoch ms the usage counts at. */
  at: number;
}

/** Sliding-window usage for `limit` rules, with two-phase reservations so concurrent calls cannot overspend. */
export interface LimitStore {
  /** Atomically: if usage(key) + amount <= max, record a reservation. */
  reserve(input: ReserveInput): Promise<ReserveResult>;
  /**
   * Make a reservation count for good. With `held`, a reservation whose row is gone (cleaned after its TTL) is
   * written back as committed (M1: upsert by reservation id), so an executed effect is never forgotten.
   */
  commit(id: string, now: number, held?: HeldReservation): Promise<void>;
  /**
   * Keep a reservation from expiring while its execution is unsettled (M1). Optional: without it the reservation
   * keeps its TTL, and settle and sweep still commit it from the execution record.
   */
  hold?(id: string): Promise<void>;
  release(id: string): Promise<void>;
  /** Committed usage plus live reservations within the window. */
  usage(key: string, windowMs: number, now: number): Promise<number>;
}

export interface GrantQuery {
  tenant: string | null;
  scopeKeys: readonly string[];
  tool: string;
  nowIso: string;
}

/** Remembered approvals ("allow this for the rest of the session"). */
export interface GrantStore {
  putGrant(grant: Grant): Promise<void>;
  findGrants(query: GrantQuery): Promise<Grant[]>;
  revokeGrant(id: string, nowIso: string): Promise<boolean>;
}

/** Which entries `ReceiptStore.read` returns: one chain, from a sequence number, at most `limit` (a page). */
export interface ReceiptReadOptions {
  /** The tenant whose chain to read; `null` or absent: the default (tenant-less) chain. */
  chain?: string | null;
  /** First sequence number. Default 1. The next page starts at the last entry's `seq + 1`. */
  fromSeq?: number;
  /** At most this many entries. Default: to the end of the chain. */
  limit?: number;
}

/**
 * Append-only hash chains, one per tenant (FOUNDATIONS 12.2): a receipt with `tenant` goes on that tenant's chain,
 * one without on the default chain, so tenants never contend on one head. `append` is compare-and-set on the head
 * of the receipt's chain. Implementations accept both `read(fromSeq)` and `read({ chain, fromSeq, limit })`.
 */
export interface ReceiptStore {
  append(receipt: Receipt, expectedHead: string | null): Promise<Receipt | Conflict>;
  /** The head of one chain (default: the tenant-less chain). */
  head(chain?: string | null): Promise<{ seq: number; digest: string } | null>;
  read(from?: number | ReceiptReadOptions): AsyncIterable<Receipt>;
  /** Tenants that have a chain, sorted. */
  chains?(): Promise<string[]>;
}

/** Normalize `read`'s argument. */
export function receiptRead(from?: number | ReceiptReadOptions): {
  chain: string | null;
  fromSeq: number;
  limit: number;
} {
  const o = typeof from === "number" ? { fromSeq: from } : (from ?? {});
  const limit = o.limit === undefined ? Number.POSITIVE_INFINITY : Math.max(0, Math.floor(o.limit));
  return { chain: o.chain ?? null, fromSeq: Math.max(1, Math.floor(o.fromSeq ?? 1)), limit };
}

/** One remembered event for invariant enforcement: only the projection of the paths invariants reference. */
export interface HistoryEntry {
  id: string;
  /** `<tenant or ->|<scope kind>:<key>`, e.g. `acme|thread:t-9`. */
  scope: string;
  /** Epoch ms from the gate's clock. */
  at: number;
  /** A `tool_call` or `approval` event projection: type, tool_name, call_id, status, referenced args. */
  event: EventDoc;
}

export interface HistoryAppendOptions {
  now: number;
  /** Drop entries older than this many ms (null: keep by count only). */
  retentionMs: number | null;
  /** Keep at most this many entries per scope; the oldest are dropped. */
  maxEntries: number;
}

/** Per-scope event history for `after` invariants. Bounded by retention and a per-scope cap. */
export interface HistoryStore {
  /**
   * Replace one entry's event in place (F3: a write-ahead `pending` entry is finalized at settle). Returns false when
   * no entry has that id. Optional: without it the gate appends at settle instead.
   */
  updateHistory?(id: string, event: EventDoc): Promise<boolean>;
  /** Mark a scope's history as incomplete (R4: an append was lost). Optional; the gate also keeps it in process. */
  taint?(scope: string, reason: string): Promise<void>;
  /** Which of these scopes are tainted. */
  taintedScopes?(scopes: readonly string[]): Promise<string[]>;
  /** Clear a taint (an operator action). */
  clearTaint?(scope: string): Promise<void>;
  appendHistory(entry: HistoryEntry, options: HistoryAppendOptions): Promise<void>;
  /** Entries of one scope, oldest first (by `at`, then insertion). */
  readHistory(scope: string): Promise<HistoryEntry[]>;
}

/** One consumed execution (DESIGN D1): what was granted under an execution key and how it settled. */
export interface Execution {
  key: string;
  approval_id: string | null;
  /** Digest of the action that was granted under this key (a re-entry must present the same). */
  action_digest: string;
  /** Limit reservations to commit (ok) or release (failed) at settle. */
  reservations: string[];
  /** The same reservations with what they reserved, to commit even after their row was cleaned (M1). */
  held?: HeldReservation[];
  status: "consumed" | "settled";
  /** The consume holding it (C1): a random id, replaced by a takeover after `lease_until`. */
  owner?: string;
  /** Epoch ms on the gate's clock until which `owner` holds a non-re-entrant key. */
  lease_until?: number;
  /** True for a host-passed execution key: a consume with the same key and action re-grants while unsettled. */
  reentrant?: boolean;
  ok?: boolean;
  error_type?: string;
  consumed_at: string;
  settled_at?: string;
  /** The decision that granted it, so a re-entry returns the same Authorization without re-evaluating. */
  decision: DecisionRecord;
  /** What the `executed` receipt records. */
  action: { tool: string; call_id?: string; args_digest: string; actor_id?: string; tenant?: string };
  /** True when the write-ahead `pending` history entries landed at consume (F3); settle finalizes them in place. */
  wal?: boolean;
  /** Invariant history to append at settle: the scopes and the projected event (ok is added then). */
  history: { scopes: string[]; event: EventDoc } | null;
  [key: string]: unknown;
}

/** Executions by key: put-if-absent at consume, compare-and-set at settle. Shared by every process on the store. */
export interface ExecutionStore {
  /** Insert unless the key exists. Returns the stored record and whether this call created it. */
  /**
   * With `leaseMs`, a store with its own clock (Postgres) sets `lease_until` from that clock (N3); others keep the
   * value the gate computed.
   */
  putExecution(
    execution: Execution,
    options?: { leaseMs?: number },
  ): Promise<{ execution: Execution; created: boolean }>;
  getExecution(key: string): Promise<Execution | null>;
  /**
   * Compare-and-set the holder of an unsettled execution (C1, N2, N3): only when it is `consumed`, its `owner` equals
   * `expectedOwner` (null: has none) and, with `expired`, its lease has run out, set `owner` and
   * `lease_until = now + leaseMs`. "Now" is the store's clock where it has one (Postgres computes and compares in
   * SQL, so gates with skewed clocks agree), else `options.now` (the gate's clock; memory and SQLite are one host).
   * Returns the updated record, or null when the lease is live, another caller won, or it was settled. Renewing is
   * the same call with `expectedOwner === owner` and `expired: false`. Optional for third-party stores: without it,
   * a derived key is never taken over or renewed.
   */
  takeoverExecution?(
    key: string,
    expectedOwner: string | null,
    owner: string,
    leaseMs: number,
    options: { now: number; expired: boolean },
  ): Promise<Execution | null>;
  /**
   * `consumed` to `settled`, once. `changed` is false when it was already settled, or when `owner` is given and is not
   * the execution's current owner (N2: a stale holder never settles the winner's execution); null when unknown.
   */
  settleExecution(
    key: string,
    outcome: {
      ok: boolean;
      error_type?: string;
      settled_at: string;
      owner?: string;
      /**
       * Sweep (R7): settle only if the lease has lapsed by this time (Postgres: its own clock) or the execution is a
       * re-entrant host key, so a takeover between selecting and settling is never recorded unsettled.
       */
      lease_expired_by?: number;
    },
  ): Promise<{ execution: Execution; changed: boolean } | null>;
  /** Remove a `consumed` execution (its consume lost a race). Settled executions are kept. */
  deleteExecution(key: string): Promise<void>;
  /** Unsettled executions consumed at or before `beforeIso`. */
  /**
   * Unsettled executions consumed at or before `beforeIso` whose lease has also run out (N9): `lease_until` absent or
   * at or before `options.now` (Postgres: its own clock). A lease that is being renewed is never swept. Host-key
   * (`reentrant`) executions are not leased and are due by `consumed_at` alone.
   */
  dueExecutions(beforeIso: string, limit: number, options?: { now: number }): Promise<Execution[]>;
}

/** Small named secrets (the redaction key, R1). Optional for third-party stores. */
export interface SecretStore {
  getSecret?(name: string): Promise<string | null>;
  /** Insert unless present; returns the stored value (the first writer's under a race). */
  putSecretIfAbsent?(name: string, value: string): Promise<string>;
  /** Replace (explicit rotation only). */
  putSecret?(name: string, value: string): Promise<void>;
}

/** What `Gate({ store })` takes. `hitl.sqlite()`, `postgres()` and `memory()` implement all of it. */
export interface HitlStore extends ApprovalStore, LimitStore, GrantStore, HistoryStore, ExecutionStore, SecretStore {
  readonly name: string;
  /** Receipts in the same database, when the store offers it. */
  readonly receipts?: ReceiptStore;
  close?(): Promise<void>;
}

/** Does `tenant` pass an `ApprovalQuery.tenant` filter? (For in-memory stores; SQL stores filter in the query.) */
export function tenantMatches(filter: ApprovalQuery["tenant"], tenant: string | null): boolean {
  if (filter === undefined) return true;
  if (Array.isArray(filter)) return (filter as readonly (string | null)[]).includes(tenant);
  return filter === tenant;
}

/** Is a non-re-entrant execution's lease still live at `by`? (Sweep's settle re-check, R7.) */
export function leaseLive(e: Execution, by: number | undefined): boolean {
  return by !== undefined && e.reentrant !== true && typeof e.lease_until === "number" && e.lease_until > by;
}
