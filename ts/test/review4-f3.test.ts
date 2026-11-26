import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { Gate } from "../src/gate.js";
import { MemoryStore } from "../src/store/memory.js";

class Outage extends MemoryStore {
  down = false;
  override async appendHistory(...a: Parameters<MemoryStore["appendHistory"]>) {
    if (this.down) throw new Error("db down");
    return super.appendHistory(...a);
  }
  override async updateHistory(...a: Parameters<MemoryStore["updateHistory"]>) {
    if (this.down) throw new Error("db down");
    return super.updateHistory(...a);
  }
  override async taint(...a: Parameters<MemoryStore["taint"]>) {
    if (this.down) throw new Error("db down");
    return super.taint(...a);
  }
}
const policy = {
  rules: { a: { allow: ["record_optout", "send_sms"] } },
  invariants: [
    {
      name: "no sms after opt-out",
      each: { tool: "send_sms" },
      not_after: { tool: "record_optout" },
      same: { "$.args.customer": "$.args.customer" },
    },
    { name: "welcome first", each: { tool: "send_promo" }, after: { tool: "send_welcome" }, same: "$.args.customer" },
  ],
};
const ctx = { context: { thread_id: "t1" } };
const settle = async (clock: FakeClock, gate: Gate) => {
  for (let i = 0; i < 20; i++) {
    clock.advance(30_000);
    await new Promise((r) => setTimeout(r, 2));
  }
  await gate.idle();
};

describe("F3: write-ahead history (review d2)", () => {
  it("an outage during the effect leaves the opt-out pending, which still blocks the SMS in every worker", async () => {
    const store = new Outage();
    const clock = new FakeClock();
    const g1 = new Gate(policy, { store, clock, ids: new SequentialIds() });
    const o = await g1.authorize({ tool: "record_optout", args: { customer: "c1" }, call_id: "o1", ...ctx });
    store.down = true; // the outage starts while the effect runs
    await o.succeeded();
    await settle(clock, g1);
    store.down = false;
    const g2 = new Gate(policy, { store, clock });
    expect((await g1.authorize({ tool: "send_sms", args: { customer: "c1" }, call_id: "s1", ...ctx })).status).toBe(
      "denied",
    );
    expect((await g2.authorize({ tool: "send_sms", args: { customer: "c1" }, call_id: "s2", ...ctx })).status).toBe(
      "denied",
    );
    expect((await g2.authorize({ tool: "send_sms", args: { customer: "c2" }, call_id: "s3", ...ctx })).status).toBe(
      "allowed",
    );
    const [entry] = await store.readHistory("-|thread:t1");
    expect(entry?.event).toMatchObject({ tool_name: "record_optout", pending: true });
  });

  it("a settled entry is finalized in place; a pending one never satisfies an after precondition", async () => {
    const store = new Outage();
    const clock = new FakeClock();
    const gate = new Gate({ ...policy, rules: { a: { allow: ["send_welcome", "send_promo"] } } }, { store, clock });
    const w = await gate.authorize({ tool: "send_welcome", args: { customer: "c1" }, call_id: "w1", ...ctx });
    // Still running: the promo must wait.
    expect((await gate.authorize({ tool: "send_promo", args: { customer: "c1" }, call_id: "p1", ...ctx })).status).toBe(
      "denied",
    );
    await w.succeeded();
    const history = await store.readHistory("-|thread:t1");
    expect(history).toHaveLength(1);
    expect(history[0]?.event).toMatchObject({ tool_name: "send_welcome", ok: true });
    expect(history[0]?.event.pending).toBeUndefined();
    expect((await gate.authorize({ tool: "send_promo", args: { customer: "c1" }, call_id: "p2", ...ctx })).status).toBe(
      "allowed",
    );
  });

  it("when even the write-ahead entry fails, the taint lands once the outage ends", async () => {
    const store = new Outage();
    const clock = new FakeClock();
    const g1 = new Gate(policy, { store, clock });
    store.down = true;
    const o = await g1.authorize({ tool: "record_optout", args: { customer: "c1" }, call_id: "o1", ...ctx });
    await o.succeeded();
    // A long outage: the history append's retries are exhausted (hitl.history_lost) and the first taint writes fail.
    for (let i = 0; i < 40; i++) {
      clock.advance(1000);
      await new Promise((r) => setTimeout(r, 2));
    }
    expect(await store.taintedScopes(["-|thread:t1"])).toEqual([]);
    store.down = false;
    await settle(clock, g1);
    expect(await store.taintedScopes(["-|thread:t1"])).toEqual(["-|thread:t1"]);
    const g2 = new Gate(policy, { store, clock });
    expect((await g2.authorize({ tool: "send_sms", args: { customer: "c9" }, call_id: "s1", ...ctx })).code).toBe(
      "hitl.history_unavailable",
    );
  });
});

describe("clearPendingHistory: the operator remedy for pending history (review round 5)", () => {
  it("finalizes a stuck pending entry as abandoned and records the operator action", async () => {
    const store = new Outage();
    const clock = new FakeClock();
    const gate = new Gate(policy, { store, clock, receipts: true });
    const o = await gate.authorize({ tool: "record_optout", args: { customer: "c1" }, call_id: "o1", ...ctx });
    store.down = true;
    await o.succeeded();
    await settle(clock, gate);
    store.down = false;
    const key = o.executionKey as string;
    expect(await gate.clearPendingHistory(key, { by: "ops:dana" })).toBe(1);
    const [entry] = await store.readHistory("-|thread:t1");
    expect(entry?.event).toMatchObject({ ok: false, abandoned: true });
    expect(entry?.event.pending).toBeUndefined();
    expect(await gate.clearPendingHistory(key, { by: "ops:dana" })).toBe(0);
    await expect(gate.clearPendingHistory("nope", { by: "x" })).rejects.toMatchObject({
      code: "hitl.unknown_execution",
    });
    expect(await gate.clearPendingHistory("orphan", { by: "x", scopes: ["-|thread:t1"] })).toBe(0);
    const kinds: string[] = [];
    for await (const r of store.receipts.read()) kinds.push(`${r.kind}:${(r as { action?: unknown }).action ?? ""}`);
    expect(kinds).toContain("operator_action:history.clear_pending");
  });

  it("refuses explicit scopes outside the caller's tenant (round 6 low)", async () => {
    const store = new Outage();
    const gate = new Gate(policy, { store, clock: new FakeClock(), receipts: true });
    for (const scopes of [["acme|thread:t1"], ["-|thread:t1", "acme|thread:t1"], ["-|x|thread:t1"]])
      await expect(gate.clearPendingHistory("orphan", { by: "x", scopes })).rejects.toMatchObject({
        code: "hitl.tenant_mismatch",
      });
    await expect(
      gate.clearPendingHistory("orphan", { by: "x", tenant: "acme", scopes: ["-|thread:t1"] }),
    ).rejects.toMatchObject({ code: "hitl.tenant_mismatch" });
    expect(await gate.clearPendingHistory("orphan", { by: "x", tenant: "acme", scopes: ["acme|thread:t1"] })).toBe(0);
    const tenants: unknown[] = [];
    for await (const r of store.receipts.read({ chain: "acme" } as never))
      tenants.push((r as { tenant?: unknown }).tenant);
    expect(tenants).toContain("acme");
  });
});
