import { newId } from "@viewportai/core";
import type { EventDoc } from "../invariants/schema.js";
import type { Receipt } from "../receipts/chain.js";
import type { Approval, Grant } from "../types.js";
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
} from "./types.js";
import { leaseLive, receiptRead, tenantMatches } from "./types.js";

const clone = <T>(v: T): T => structuredClone(v);

interface Usage {
  id: string;
  key: string;
  amount: number;
  at: number;
  state: "reserved" | "committed";
  expiresAt: number;
}

class MemoryReceipts implements ReceiptStore {
  private readonly byChain = new Map<string | null, Receipt[]>();
  async append(receipt: Receipt, expectedHead: string | null): Promise<Receipt | Conflict> {
    const chain = receipt.tenant ?? null;
    const items = this.byChain.get(chain) ?? [];
    const head = items[items.length - 1]?.entry_digest ?? null;
    if (head !== expectedHead) return { conflict: true, current: null };
    items.push(clone(receipt));
    this.byChain.set(chain, items);
    return receipt;
  }
  async head(chain: string | null = null): Promise<{ seq: number; digest: string } | null> {
    const items = this.byChain.get(chain) ?? [];
    const last = items[items.length - 1];
    return last ? { seq: last.seq, digest: last.entry_digest } : null;
  }
  async *read(from?: number | ReceiptReadOptions): AsyncIterable<Receipt> {
    const o = receiptRead(from);
    let n = 0;
    for (const r of this.byChain.get(o.chain) ?? []) {
      if (n >= o.limit) return;
      if (r.seq >= o.fromSeq) {
        n++;
        yield clone(r);
      }
    }
  }
  async chains(): Promise<string[]> {
    return [...this.byChain.keys()].filter((k): k is string => k !== null).sort();
  }
}

/** In-process store: approvals, limits, grants and receipts. The default; ideal for tests and single processes. */
export class MemoryStore implements HitlStore {
  readonly name = "memory";
  readonly receipts: ReceiptStore = new MemoryReceipts();
  private readonly approvals = new Map<string, Approval>();
  private readonly byKey = new Map<string, string>();
  private readonly usageLog: Usage[] = [];
  private readonly grants = new Map<string, Grant>();
  private readonly listeners = new Map<string, Set<(a: Approval) => void>>();

  async createOrGet(approval: Approval): Promise<{ approval: Approval; created: boolean }> {
    const existing = this.byKey.get(approval.idempotency_key);
    if (existing) return { approval: clone(this.approvals.get(existing) as Approval), created: false };
    this.approvals.set(approval.id, clone(approval));
    this.byKey.set(approval.idempotency_key, approval.id);
    return { approval: clone(approval), created: true };
  }

  async get(id: string): Promise<Approval | null> {
    const a = this.approvals.get(id);
    return a ? clone(a) : null;
  }

  async findByKey(key: string): Promise<Approval | null> {
    const id = this.byKey.get(key);
    return id ? this.get(id) : null;
  }

  async findByKeyPrefix(prefix: string, limit: number): Promise<Approval[]> {
    return [...this.byKey.entries()]
      .filter(([k]) => k.startsWith(prefix))
      .map(([, id]) => this.approvals.get(id) as Approval)
      .sort((a, b) =>
        a.requested_at === b.requested_at ? (a.id < b.id ? 1 : -1) : a.requested_at < b.requested_at ? 1 : -1,
      )
      .slice(0, limit)
      .map(clone);
  }

  async update(next: Approval, expectedVersion: number): Promise<Approval | Conflict> {
    const cur = this.approvals.get(next.id);
    if (!cur || cur.version !== expectedVersion || next.version <= expectedVersion) {
      return { conflict: true, current: cur ? clone(cur) : null };
    }
    this.approvals.set(next.id, clone(next));
    for (const fn of this.listeners.get(next.id) ?? []) fn(clone(next));
    return clone(next);
  }

  async list(query: ApprovalQuery = {}): Promise<Page<Approval>> {
    const all = [...this.approvals.values()]
      .filter((a) => (query.status ? a.status === query.status : true))
      .filter((a) => tenantMatches(query.tenant, a.tenant))
      .filter((a) => (query.tool ? a.action.tool === query.tool : true))
      .sort((a, b) =>
        a.requested_at === b.requested_at ? (a.id < b.id ? 1 : -1) : a.requested_at < b.requested_at ? 1 : -1,
      );
    const start = query.cursor ? Number(query.cursor) : 0;
    const limit = query.limit ?? 50;
    const items = all.slice(start, start + limit).map(clone);
    return { items, next: start + limit < all.length ? String(start + limit) : null };
  }

  async dueForExpiry(nowIso: string, limit: number): Promise<Approval[]> {
    return [...this.approvals.values()]
      .filter((a) => a.status === "pending" && a.expires_at <= nowIso)
      .slice(0, limit)
      .map(clone);
  }

  async *watch(id: string, signal: AbortSignal): AsyncIterable<Approval> {
    const queue: Approval[] = [];
    let wake: (() => void) | undefined;
    const fn = (a: Approval) => {
      queue.push(a);
      wake?.();
    };
    const set = this.listeners.get(id) ?? new Set();
    set.add(fn);
    this.listeners.set(id, set);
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
      signal.removeEventListener("abort", onAbort);
    }
  }

  private live(key: string, windowMs: number, now: number): number {
    let total = 0;
    for (const u of this.usageLog) {
      if (u.key !== key || u.at <= now - windowMs) continue;
      if (u.state === "committed" || u.expiresAt > now) total += u.amount;
    }
    return total;
  }

  async reserve(input: ReserveInput): Promise<ReserveResult> {
    const usage = this.live(input.key, input.windowMs, input.now);
    if (usage + input.amount > input.max) return { ok: false, usage };
    const id = newId("rsv");
    this.usageLog.push({
      id,
      key: input.key,
      amount: input.amount,
      at: input.now,
      state: "reserved",
      expiresAt: input.now + input.ttlMs,
    });
    return { ok: true, id };
  }

  async commit(id: string, _now?: number, held?: HeldReservation): Promise<void> {
    const u = this.usageLog.find((x) => x.id === id);
    if (u) u.state = "committed";
    else if (held)
      this.usageLog.push({ id, key: held.key, amount: held.amount, at: held.at, state: "committed", expiresAt: 0 });
  }

  async hold(id: string): Promise<void> {
    const u = this.usageLog.find((x) => x.id === id && x.state === "reserved");
    if (u) u.expiresAt = Number.POSITIVE_INFINITY;
  }

  async release(id: string): Promise<void> {
    const i = this.usageLog.findIndex((x) => x.id === id && x.state === "reserved");
    if (i >= 0) this.usageLog.splice(i, 1);
  }

  async usage(key: string, windowMs: number, now: number): Promise<number> {
    return this.live(key, windowMs, now);
  }

  private readonly history = new Map<string, HistoryEntry[]>();
  private readonly executions = new Map<string, Execution>();

  async putExecution(e: Execution): Promise<{ execution: Execution; created: boolean }> {
    const cur = this.executions.get(e.key);
    if (cur) return { execution: clone(cur), created: false };
    this.executions.set(e.key, clone(e));
    return { execution: clone(e), created: true };
  }

  async getExecution(key: string): Promise<Execution | null> {
    const e = this.executions.get(key);
    return e ? clone(e) : null;
  }

  async takeoverExecution(
    key: string,
    expectedOwner: string | null,
    owner: string,
    leaseMs: number,
    options: { now: number; expired: boolean },
  ): Promise<Execution | null> {
    const e = this.executions.get(key);
    if (e?.status !== "consumed" || (e.owner ?? null) !== expectedOwner) return null;
    if (options.expired && typeof e.lease_until === "number" && options.now < e.lease_until) return null;
    const next = { ...e, owner, lease_until: options.now + leaseMs };
    this.executions.set(key, next);
    return clone(next);
  }

  async settleExecution(
    key: string,
    o: { ok: boolean; error_type?: string; settled_at: string; owner?: string; lease_expired_by?: number },
  ): Promise<{ execution: Execution; changed: boolean } | null> {
    const e = this.executions.get(key);
    if (!e) return null;
    if (e.status === "settled") return { execution: clone(e), changed: false };
    if (o.owner !== undefined && e.owner !== o.owner) return { execution: clone(e), changed: false };
    if (leaseLive(e, o.lease_expired_by)) return { execution: clone(e), changed: false };
    const next: Execution = {
      ...e,
      status: "settled",
      ok: o.ok,
      settled_at: o.settled_at,
      ...(o.error_type !== undefined ? { error_type: o.error_type } : {}),
    };
    this.executions.set(key, next);
    return { execution: clone(next), changed: true };
  }

  async deleteExecution(key: string): Promise<void> {
    if (this.executions.get(key)?.status === "consumed") this.executions.delete(key);
  }

  async dueExecutions(beforeIso: string, limit: number, options?: { now: number }): Promise<Execution[]> {
    const now = options?.now;
    return [...this.executions.values()]
      .filter((e) => e.status === "consumed" && e.consumed_at <= beforeIso)
      .filter(
        (e) => now === undefined || e.reentrant === true || typeof e.lease_until !== "number" || e.lease_until <= now,
      )
      .slice(0, limit)
      .map(clone);
  }

  async updateHistory(id: string, event: EventDoc): Promise<boolean> {
    for (const list of this.history.values()) {
      const e = list.find((x) => x.id === id);
      if (e) {
        e.event = clone(event);
        return true;
      }
    }
    return false;
  }

  private readonly taints = new Map<string, string>();
  async taint(scope: string, reason: string): Promise<void> {
    this.taints.set(scope, reason);
  }
  async taintedScopes(scopes: readonly string[]): Promise<string[]> {
    return scopes.filter((s) => this.taints.has(s));
  }
  async clearTaint(scope: string): Promise<void> {
    this.taints.delete(scope);
  }

  async appendHistory(entry: HistoryEntry, o: HistoryAppendOptions): Promise<void> {
    const list = this.history.get(entry.scope) ?? [];
    if (list.some((e) => e.id === entry.id)) return;
    list.push(clone(entry));
    list.sort((a, b) => a.at - b.at);
    const fresh = o.retentionMs === null ? list : list.filter((e) => e.at > o.now - (o.retentionMs as number));
    this.history.set(entry.scope, fresh.slice(Math.max(0, fresh.length - o.maxEntries)));
  }

  async readHistory(scope: string): Promise<HistoryEntry[]> {
    return (this.history.get(scope) ?? []).map(clone);
  }

  private readonly secrets = new Map<string, string>();
  async getSecret(name: string): Promise<string | null> {
    return this.secrets.get(name) ?? null;
  }
  async putSecretIfAbsent(name: string, value: string): Promise<string> {
    if (!this.secrets.has(name)) this.secrets.set(name, value);
    return this.secrets.get(name) as string;
  }
  async putSecret(name: string, value: string): Promise<void> {
    this.secrets.set(name, value);
  }

  async putGrant(grant: Grant): Promise<void> {
    this.grants.set(grant.id, clone(grant));
  }

  async findGrants(q: GrantQuery): Promise<Grant[]> {
    return [...this.grants.values()]
      .filter((g) => g.tenant === q.tenant && g.tool === q.tool && q.scopeKeys.includes(`${g.scope}:${g.scope_key}`))
      .filter((g) => g.revoked_at === null && g.expires_at > q.nowIso)
      .map(clone);
  }

  async revokeGrant(id: string, nowIso: string): Promise<boolean> {
    const g = this.grants.get(id);
    if (!g || g.revoked_at !== null) return false;
    g.revoked_at = nowIso;
    return true;
  }
}

/** `memory()`: the default store. */
export const memory = (): MemoryStore => new MemoryStore();
