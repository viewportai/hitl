import { isoTimestamp } from "@viewportai/core";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { seal } from "../receipts/chain.js";
import type { HitlStore } from "../store/types.js";
import { isConflict } from "../store/types.js";
import type { Approval, Grant } from "../types.js";

export interface StoreContractOptions {
  /** Concurrent writers in race tests. Default 25. */
  writers?: number;
  /** Skip with this reason (e.g. no database configured). */
  skip?: string | false;
  /** Called after each test with the store (drop tables, close). */
  cleanup?: (store: HitlStore) => Promise<void> | void;
}

const T0 = Date.UTC(2026, 10, 25, 10, 0, 0);
let seq = 0;

/** A minimal valid approval record for store tests. */
export function sampleApproval(over: Partial<Approval> = {}): Approval {
  seq++;
  const id = over.id ?? `apr_contract_${Date.now().toString(36)}_${seq}`;
  return {
    id,
    idempotency_key: `key:${id}`,
    status: "pending",
    version: 1,
    tenant: null,
    action: { tool: "issue_refund", args: { amount: 900 } },
    args_digest: `sha256:${"a".repeat(64)}`,
    action_digest: `sha256:${"b".repeat(64)}`,
    decision: { effect: "ask", rules: ["large"], reason: "big", risk: 0, policy_digest: `sha256:${"c".repeat(64)}` },
    requirements: [{ rule: "large", approver: "default", quorum: 1, satisfied: false }],
    reviews: [],
    granted_args: null,
    granted_digest: null,
    requested_at: isoTimestamp(T0 + seq),
    expires_at: isoTimestamp(T0 + 3_600_000),
    on_timeout: "deny",
    decided_at: null,
    decided_by: null,
    use_by: null,
    consumed_at: null,
    message: null,
    edits: false,
    deliveries: [],
    resume: null,
    trace: null,
    bound_paths: [],
    nonce: null,
    superseded_by: null,
    ...over,
  };
}

/**
 * The public conformance suite for stores (DESIGN 8). Registers vitest tests: CAS races with many concurrent
 * writers, idempotent creation, expiry queries, limit reservations under contention, grants, receipt head conflicts
 * and (when the store has it) `watch`. Every built-in store passes it.
 *
 * ```ts
 * storeContract("my store", () => myStore());
 * ```
 */
export function storeContract(
  name: string,
  makeStore: () => HitlStore | Promise<HitlStore>,
  options: StoreContractOptions = {},
): void {
  const writers = options.writers ?? 25;
  const suite = options.skip ? describe.skip : describe;
  suite(`store contract: ${name}${options.skip ? ` (skipped: ${options.skip})` : ""}`, () => {
    let store: HitlStore;
    beforeEach(async () => {
      store = await makeStore();
    });
    afterEach(async () => {
      await options.cleanup?.(store);
    });

    it("creates idempotently by key and reads back unknown fields", async () => {
      const a = sampleApproval({ extra_field: { kept: true } });
      const first = await store.createOrGet(a);
      expect(first.created).toBe(true);
      const second = await store.createOrGet({ ...sampleApproval(), idempotency_key: a.idempotency_key });
      expect(second.created).toBe(false);
      expect(second.approval.id).toBe(a.id);
      expect((await store.get(a.id))?.extra_field).toEqual({ kept: true });
      expect((await store.findByKey(a.idempotency_key))?.id).toBe(a.id);
      expect(await store.get("apr_missing")).toBeNull();
      expect(await store.findByKey("missing")).toBeNull();
    });

    it("takes over an unsettled execution by compare-and-set on its owner (C1)", async () => {
      if (!store.takeoverExecution) return;
      const key = `take:${Date.now()}:${Math.random()}`;
      await store.putExecution({
        key,
        approval_id: null,
        action_digest: "sha256:x",
        reservations: [],
        status: "consumed",
        consumed_at: isoTimestamp(T0),
        owner: "own_a",
        lease_until: 10,
        reentrant: false,
        decision: { effect: "allow", rules: [], risk: 0, policy_digest: "sha256:p" },
        action: { tool: "t", args_digest: "sha256:a" },
        history: null,
      });
      const wins = await Promise.all(
        Array.from({ length: Math.min(writers, 10) }, (_, i) =>
          store.takeoverExecution?.(key, "own_a", `own_${i}`, 60_000, { now: 0, expired: false }),
        ),
      );
      expect(wins.filter((w) => w)).toHaveLength(1);
      expect(await store.takeoverExecution(key, "own_a", "own_z", 1, { now: 0, expired: false })).toBeNull();
      const holder = (await store.getExecution(key))?.owner ?? null;
      // A live lease is never taken over (memory and SQLite judge by the given now; Postgres by its own clock).
      expect(await store.takeoverExecution(key, holder, "own_late", 1, { now: 0, expired: true })).toBeNull();
      const now = await store.getExecution(key);
      expect(typeof now?.lease_until).toBe("number");
      await store.settleExecution(key, { ok: true, settled_at: isoTimestamp(T0) });
      expect(await store.takeoverExecution(key, now?.owner ?? null, "own_y", 1, { now: 0, expired: false })).toBeNull();
    });

    it("keeps named secrets: put-if-absent keeps the first writer's value (R1)", async () => {
      if (!store.getSecret || !store.putSecretIfAbsent) return;
      const name = `redact:${Date.now()}:${Math.random()}`;
      expect(await store.getSecret(name)).toBeNull();
      const wins = await Promise.all(Array.from({ length: 5 }, (_, i) => store.putSecretIfAbsent?.(name, `v${i}`)));
      expect(new Set(wins).size).toBe(1);
      expect(await store.getSecret(name)).toBe(wins[0]);
      await store.putSecret?.(name, "rotated");
      if (store.putSecret) expect(await store.getSecret(name)).toBe("rotated");
    });

    it("records, lists and clears history taints (R4)", async () => {
      if (!store.taint || !store.taintedScopes || !store.clearTaint) return;
      const a = `-|thread:${Date.now()}:${Math.random()}`;
      const b = `${a}-other`;
      await store.taint(a, "hitl.history_lost");
      await store.taint(a, "hitl.history_lost");
      expect(await store.taintedScopes([a, b])).toEqual([a]);
      expect(await store.taintedScopes([])).toEqual([]);
      await store.clearTaint(a);
      expect(await store.taintedScopes([a])).toEqual([]);
    });

    it("finds approvals by idempotency key prefix (exact prefix, newest first, limited)", async () => {
      if (!store.findByKeyPrefix) return;
      const base = `px:${Date.now()}:${Math.random()}:call_1:`;
      const a = (await store.createOrGet(sampleApproval({ idempotency_key: `${base}sha256:aa` }))).approval;
      const b = (await store.createOrGet(sampleApproval({ idempotency_key: `${base}sha256:bb~apr_x` }))).approval;
      await store.createOrGet(sampleApproval({ idempotency_key: `${base.slice(0, -1)}0:sha256:cc` }));
      await store.createOrGet(sampleApproval({ idempotency_key: `${base.replace("px", "py")}sha256:dd` }));
      const found = await store.findByKeyPrefix(base, 10);
      expect(found.map((x) => x.id)).toEqual([b.id, a.id]);
      expect(await store.findByKeyPrefix(base, 1)).toHaveLength(1);
      expect(await store.findByKeyPrefix(`${base}zz`, 10)).toEqual([]);
    });

    it("creates exactly one approval under concurrent createOrGet", async () => {
      const key = `race:${Date.now()}:${Math.random()}`;
      const results = await Promise.all(
        Array.from({ length: writers }, () => store.createOrGet(sampleApproval({ idempotency_key: key }))),
      );
      expect(results.filter((r) => r.created)).toHaveLength(1);
      expect(new Set(results.map((r) => r.approval.id)).size).toBe(1);
    });

    it("compare-and-set: stale versions conflict with the current record", async () => {
      const a = (await store.createOrGet(sampleApproval())).approval;
      const ok = await store.update({ ...a, version: 2, status: "approved" }, 1);
      expect(isConflict(ok)).toBe(false);
      const stale = await store.update({ ...a, version: 2, status: "denied" }, 1);
      expect(isConflict(stale)).toBe(true);
      if (isConflict(stale)) expect(stale.current?.status).toBe("approved");
      const notNewer = await store.update({ ...a, version: 2 }, 2);
      expect(isConflict(notNewer)).toBe(true);
      const missing = await store.update({ ...a, id: "apr_none", version: 2 }, 1);
      expect(isConflict(missing) && missing.current).toBeNull();
    });

    it("exactly one of many concurrent writers wins a CAS race", async () => {
      const a = (await store.createOrGet(sampleApproval())).approval;
      const results = await Promise.all(
        Array.from({ length: writers }, (_, i) =>
          store.update({ ...a, version: 2, status: i % 2 ? "approved" : "denied", decided_by: `w${i}` }, 1),
        ),
      );
      const winners = results.filter((r) => !isConflict(r)) as Approval[];
      expect(winners).toHaveLength(1);
      expect((await store.get(a.id))?.decided_by).toBe(winners[0]?.decided_by);
    });

    it("lists newest first with filters and pages, and finds overdue approvals", async () => {
      const tool = `tool_${Date.now()}_${Math.random().toString(36).slice(2)}`;
      const made: Approval[] = [];
      for (let i = 0; i < 5; i++)
        made.push((await store.createOrGet(sampleApproval({ action: { tool, args: {} } }))).approval);
      const p1 = await store.list({ tool, limit: 2 });
      expect(p1.items.map((x) => x.id)).toEqual([made[4]?.id, made[3]?.id]);
      expect(p1.next).not.toBeNull();
      const p2 = await store.list({ tool, limit: 2, cursor: p1.next });
      expect(p2.items.map((x) => x.id)).toEqual([made[2]?.id, made[1]?.id]);
      const p3 = await store.list({ tool, limit: 2, cursor: p2.next });
      expect(p3.items.map((x) => x.id)).toEqual([made[0]?.id]);
      expect(p3.next).toBeNull();
      const first = made[0] as Approval;
      await store.update({ ...first, version: 2, status: "approved" }, 1);
      expect((await store.list({ tool, status: "pending" })).items).toHaveLength(4);
      expect((await store.list({ tool, tenant: "acme" })).items).toHaveLength(0);
      const due = await store.dueForExpiry(isoTimestamp(T0 + 3_600_000), 1000);
      expect(due.some((d) => d.id === made[1]?.id)).toBe(true);
      expect(due.some((d) => d.id === first.id)).toBe(false);
      expect(await store.dueForExpiry(isoTimestamp(T0), 1000)).toEqual([]);
    });

    it("held reservations outlive their TTL; commit with held upserts a cleaned row (M1)", async () => {
      const key = `held:${Date.now()}:${Math.random()}`;
      const now = T0;
      const a = await store.reserve({ key, amount: 1, max: 5, windowMs: 86_400_000, ttlMs: 1000, now });
      const b = await store.reserve({ key, amount: 1, max: 5, windowMs: 86_400_000, ttlMs: 1000, now });
      if (!a.ok || !b.ok) throw new Error("reserve failed");
      await store.hold?.(a.id);
      const later = now + 60_000;
      // b expired (and a reserve cleans expired rows); a is held.
      await store.reserve({ key, amount: 0, max: 5, windowMs: 86_400_000, ttlMs: 1000, now: later });
      expect(await store.usage(key, 86_400_000, later)).toBe(store.hold ? 1 : 0);
      await store.commit(b.id, later, { id: b.id, key, amount: 1, at: now });
      await store.commit(b.id, later, { id: b.id, key, amount: 1, at: now });
      expect(await store.usage(key, 86_400_000, later)).toBe(store.hold ? 2 : 1);
    });

    it("reserves limits atomically under contention", async () => {
      const key = `limit:${Date.now()}:${Math.random()}`;
      const now = T0;
      const results = await Promise.all(
        Array.from({ length: writers }, () =>
          store.reserve({ key, amount: 1, max: 10, windowMs: 3_600_000, ttlMs: 60_000, now }),
        ),
      );
      const ok = results.filter((r) => r.ok);
      expect(ok).toHaveLength(Math.min(10, writers));
      expect(await store.usage(key, 3_600_000, now)).toBe(Math.min(10, writers));
      const [first, second] = ok as { ok: true; id: string }[];
      await store.release(second?.id as string);
      expect(await store.usage(key, 3_600_000, now)).toBe(Math.min(10, writers) - 1);
      await store.commit(first?.id as string, now);
      // Reservations lapse after their TTL; committed usage stays until it leaves the window.
      expect(await store.usage(key, 3_600_000, now + 120_000)).toBe(1);
      expect(await store.usage(key, 3_600_000, now + 3_600_001)).toBe(0);
      const big = await store.reserve({
        key,
        amount: 5,
        max: 5,
        windowMs: 3_600_000,
        ttlMs: 60_000,
        now: now + 120_000,
      });
      expect(big.ok).toBe(false);
      const unchecked = await store.reserve({
        key,
        amount: 50,
        max: Number.POSITIVE_INFINITY,
        windowMs: 3_600_000,
        ttlMs: 60_000,
        now,
      });
      expect(unchecked.ok).toBe(true);
    });

    it("stores, finds and revokes grants by scope, tool and tenant", async () => {
      const tool = `g_${Date.now()}_${Math.random().toString(36).slice(2)}`;
      const g: Grant = {
        id: `grt_${tool}`,
        tenant: "acme",
        scope: "session",
        scope_key: "s1",
        tool,
        match: "tool",
        action_digest: null,
        approval_id: "apr_1",
        created_at: isoTimestamp(T0),
        expires_at: isoTimestamp(T0 + 1000),
        revoked_at: null,
      };
      await store.putGrant(g);
      const q = { tenant: "acme", scopeKeys: ["session:s1"], tool, nowIso: isoTimestamp(T0) };
      expect((await store.findGrants(q)).map((x) => x.id)).toEqual([g.id]);
      expect(await store.findGrants({ ...q, tenant: null })).toEqual([]);
      expect(await store.findGrants({ ...q, scopeKeys: ["session:s2"] })).toEqual([]);
      expect(await store.findGrants({ ...q, nowIso: isoTimestamp(T0 + 1000) })).toEqual([]);
      expect(await store.revokeGrant(g.id, isoTimestamp(T0))).toBe(true);
      expect(await store.revokeGrant(g.id, isoTimestamp(T0))).toBe(false);
      expect(await store.findGrants(q)).toEqual([]);
    });

    it("appends receipts with compare-and-set on the chain head", async () => {
      const receipts = store.receipts;
      if (!receipts) return;
      const head0 = await receipts.head();
      const r1 = seal(
        { kind: "decision", effect: "allow" },
        head0,
        `rcp_${Math.random().toString(36).slice(2)}`,
        isoTimestamp(T0),
      );
      const results = await Promise.all(
        Array.from({ length: Math.min(writers, 10) }, () => receipts.append(r1, head0?.digest ?? null)),
      );
      expect(results.filter((r) => !isConflict(r))).toHaveLength(1);
      const stale = await receipts.append(
        seal({ kind: "decision" }, head0, "rcp_x", isoTimestamp(T0)),
        head0?.digest ?? null,
      );
      expect(isConflict(stale)).toBe(true);
      const head1 = await receipts.head();
      expect(head1).toEqual({ seq: r1.seq, digest: r1.entry_digest });
      const read: unknown[] = [];
      for await (const r of receipts.read(r1.seq)) read.push(r);
      expect(read).toEqual([r1]);
    });

    it("keeps one chain per tenant: own heads, own sequence, paged reads, no cross-chain reads", async () => {
      const receipts = store.receipts;
      if (!receipts) return;
      const tag = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
      const [a, b] = [`acme-${tag}`, `beta.${tag}/x`];
      const write = async (tenant: string, n: number) => {
        for (let i = 0; i < n; i++) {
          const head = await receipts.head(tenant);
          const r = seal({ kind: "checkpoint", tenant }, head, `rcp_${tenant}_${i}`, isoTimestamp(T0));
          expect(isConflict(await receipts.append(r, head?.digest ?? null))).toBe(false);
        }
      };
      const defaultHead = await receipts.head();
      await Promise.all([write(a, 3), write(b, 2)]);
      expect((await receipts.head(a))?.seq).toBe(3);
      expect((await receipts.head(b))?.seq).toBe(2);
      expect(await receipts.head()).toEqual(defaultHead);
      // A head from another chain is a conflict, never a cross-chain append.
      const wrong = seal({ kind: "checkpoint", tenant: a }, await receipts.head(b), "rcp_wrong", isoTimestamp(T0));
      expect(isConflict(await receipts.append(wrong, (await receipts.head(b))?.digest ?? null))).toBe(true);
      const collect = async (o: Parameters<typeof receipts.read>[0]) => {
        const out: string[] = [];
        for await (const r of receipts.read(o)) out.push(`${r.tenant}:${r.seq}`);
        return out;
      };
      expect(await collect({ chain: a })).toEqual([`${a}:1`, `${a}:2`, `${a}:3`]);
      expect(await collect({ chain: a, fromSeq: 2, limit: 1 })).toEqual([`${a}:2`]);
      expect(await collect({ chain: b, limit: 10 })).toEqual([`${b}:1`, `${b}:2`]);
      expect(await collect({ chain: `nobody-${tag}` })).toEqual([]);
      for (const r of await collect({})) expect(r.startsWith("undefined:")).toBe(true);
      if (receipts.chains) expect(await receipts.chains()).toEqual(expect.arrayContaining([a, b]));
    });

    it("keeps per-scope history ordered and bounded by retention and count", async () => {
      const scope = `-|thread:${Date.now()}:${Math.random()}`;
      const other = `${scope}-other`;
      const opts = { now: T0, retentionMs: null, maxEntries: 3 };
      const ev = (i: number) => ({ type: "tool_call", tool_name: "send", call_id: `c${i}` });
      for (let i = 0; i < 5; i++)
        await store.appendHistory({ id: `h_${scope}_${i}`, scope, at: T0 + i, event: ev(i) }, { ...opts, now: T0 + i });
      await store.appendHistory({ id: `h_${scope}_o`, scope: other, at: T0, event: ev(9) }, opts);
      expect((await store.readHistory(scope)).map((e) => e.event.call_id)).toEqual(["c2", "c3", "c4"]);
      expect((await store.readHistory(other)).map((e) => e.event.call_id)).toEqual(["c9"]);
      await store.appendHistory(
        { id: `h_${scope}_late`, scope, at: T0 + 10_000, event: ev(7) },
        { now: T0 + 10_000, retentionMs: 5_000, maxEntries: 3 },
      );
      expect((await store.readHistory(scope)).map((e) => e.event.call_id)).toEqual(["c7"]);
      expect(await store.readHistory("-|thread:none")).toEqual([]);
    });

    it("puts executions if absent, settles once under races, lists due and deletes only unsettled", async () => {
      const key = `exe:${Date.now()}:${Math.random()}`;
      const exec = (n: number) => ({
        key,
        approval_id: null,
        action_digest: `sha256:${String(n).repeat(64).slice(0, 64)}`,
        reservations: [`rsv_${n}`],
        status: "consumed" as const,
        consumed_at: isoTimestamp(T0),
        decision: {
          effect: "allow" as const,
          rules: ["r"],
          reason: "",
          risk: 0,
          policy_digest: `sha256:${"c".repeat(64)}`,
        },
        action: { tool: "t", args_digest: `sha256:${"a".repeat(64)}` },
        history: null,
      });
      const puts = await Promise.all(Array.from({ length: writers }, (_, i) => store.putExecution(exec(i % 9))));
      expect(puts.filter((p) => p.created)).toHaveLength(1);
      expect(new Set(puts.map((p) => p.execution.action_digest)).size).toBe(1);
      expect((await store.dueExecutions(isoTimestamp(T0), 1000)).some((e) => e.key === key)).toBe(true);
      expect(await store.settleExecution("exe:missing", { ok: true, settled_at: isoTimestamp(T0) })).toBeNull();
      const settles = await Promise.all(
        Array.from({ length: writers }, (_, i) =>
          store.settleExecution(key, {
            ok: i % 2 === 0,
            settled_at: isoTimestamp(T0 + 1),
            ...(i % 2 ? { error_type: "E" } : {}),
          }),
        ),
      );
      expect(settles.filter((s) => s?.changed)).toHaveLength(1);
      const final = await store.getExecution(key);
      expect(final?.status).toBe("settled");
      expect(settles.every((s) => s?.execution.ok === final?.ok)).toBe(true);
      expect((await store.dueExecutions(isoTimestamp(T0 + 10), 1000)).some((e) => e.key === key)).toBe(false);
      await store.deleteExecution(key);
      expect(await store.getExecution(key)).not.toBeNull();
      const other = { ...exec(1), key: `${key}:2` };
      await store.putExecution(other);
      await store.deleteExecution(other.key);
      expect(await store.getExecution(other.key)).toBeNull();
      expect(await store.getExecution("exe:missing")).toBeNull();
    });

    it("pushes new versions to watchers when it supports watch", async () => {
      if (!store.watch) return;
      const a = (await store.createOrGet(sampleApproval())).approval;
      const ac = new AbortController();
      const it = store.watch(a.id, ac.signal)[Symbol.asyncIterator]();
      const next = it.next();
      await new Promise((r) => setTimeout(r, 50));
      await store.update({ ...a, version: 2, status: "approved" }, 1);
      const got = await Promise.race([next, new Promise((r) => setTimeout(() => r("timeout"), 3000))]);
      expect((got as IteratorResult<Approval>).value?.status).toBe("approved");
      ac.abort();
      await it.return?.(undefined);
    });
  });
}
