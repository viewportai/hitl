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
  tenant?: string | null;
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

/** Sliding-window usage for `limit` rules, with two-phase reservations so concurrent calls cannot overspend. */
export interface LimitStore {
  /** Atomically: if usage(key) + amount <= max, record a reservation. */
  reserve(input: ReserveInput): Promise<ReserveResult>;
  commit(id: string, now: number): Promise<void>;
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

/** An append-only hash chain. `append` is compare-and-set on the chain head. */
export interface ReceiptStore {
  append(receipt: Receipt, expectedHead: string | null): Promise<Receipt | Conflict>;
  head(): Promise<{ seq: number; digest: string } | null>;
  read(fromSeq?: number): AsyncIterable<Receipt>;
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
  status: "consumed" | "settled";
  ok?: boolean;
  error_type?: string;
  consumed_at: string;
  settled_at?: string;
  /** The decision that granted it, so a re-entry returns the same Authorization without re-evaluating. */
  decision: DecisionRecord;
  /** What the `executed` receipt records. */
  action: { tool: string; call_id?: string; args_digest: string; actor_id?: string; tenant?: string };
  /** Invariant history to append at settle: the scopes and the projected event (ok is added then). */
  history: { scopes: string[]; event: EventDoc } | null;
  [key: string]: unknown;
}

/** Executions by key: put-if-absent at consume, compare-and-set at settle. Shared by every process on the store. */
export interface ExecutionStore {
  /** Insert unless the key exists. Returns the stored record and whether this call created it. */
  putExecution(execution: Execution): Promise<{ execution: Execution; created: boolean }>;
  getExecution(key: string): Promise<Execution | null>;
  /** `consumed` to `settled`, once. `changed` is false when it was already settled; null when the key is unknown. */
  settleExecution(
    key: string,
    outcome: { ok: boolean; error_type?: string; settled_at: string },
  ): Promise<{ execution: Execution; changed: boolean } | null>;
  /** Remove a `consumed` execution (its consume lost a race). Settled executions are kept. */
  deleteExecution(key: string): Promise<void>;
  /** Unsettled executions consumed at or before `beforeIso`. */
  dueExecutions(beforeIso: string, limit: number): Promise<Execution[]>;
}

/** What `Gate({ store })` takes. `hitl.sqlite()`, `postgres()` and `memory()` implement all of it. */
export interface HitlStore extends ApprovalStore, LimitStore, GrantStore, HistoryStore, ExecutionStore {
  readonly name: string;
  /** Receipts in the same database, when the store offers it. */
  readonly receipts?: ReceiptStore;
  close?(): Promise<void>;
}
