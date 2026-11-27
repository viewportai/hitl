import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { PolicyError } from "../src/errors.js";
import { Gate } from "../src/gate.js";
import { lintPolicy } from "../src/policy/lint.js";
import { Policy } from "../src/policy/policy.js";
import { MemoryStore } from "../src/store/memory.js";
import { inbox } from "./helpers.js";

const thread = (call: string, extra: Record<string, unknown> = {}) => ({
  call_id: call,
  context: { thread_id: "t1" },
  ...extra,
});

function gateWith(invariants: unknown[], options: ConstructorParameters<typeof Gate>[1] = {}) {
  const clock = new FakeClock(Date.UTC(2026, 10, 25, 10));
  const store = new MemoryStore();
  const gate = new Gate(
    { rules: { everything: { allow: "*" } }, invariants },
    { store, clock, ids: new SequentialIds(), ...options },
  );
  return { gate, clock, store };
}

describe("invariants at runtime", () => {
  it("own approvals satisfy approval selectors; explain names the invariant", async () => {
    const { gate } = gateWith([
      {
        name: "approval before send",
        each: { tool: "send" },
        after: { approval: { tool: "send", status: ["approved", "allowed"] } },
        same: "$.call_id",
      },
    ]);
    const a = await gate.authorize({ tool: "send", ...thread("c1") });
    expect(a.status).toBe("allowed");
    const d = await gate.evaluate({ tool: "send", ...thread("c2") });
    expect(d.explain()).toContain("invariant:approval before send");
  });

  it("fails closed without a scope key, with an unresolved by, and without facts", async () => {
    const { gate } = gateWith([
      { name: "one charge", each: { tool: "charge" }, limit: { max: 1, by: "$.args.booking" } },
      { name: "after lookup", each: { tool: "refund" }, after: { tool: "lookup" }, same: "$.args.order" },
    ]);
    expect((await gate.authorize({ tool: "charge", args: { booking: "B" } })).decision.rules).toEqual([
      "invariant:one charge",
    ]);
    expect((await gate.authorize({ tool: "charge", ...thread("c1") })).decision.reason).toContain(
      "$.args.booking resolves nothing",
    );
    expect((await gate.authorize({ tool: "refund", args: { order: "O" } })).status).toBe("denied");
    const pure = Policy.fromObject({
      invariants: [{ name: "n", each: { tool: "x" }, limit: { max: 5 } }],
      rules: { x: "allow" },
    });
    expect(pure.evaluate({ tool: "x" }).effect).toBe("deny");
  });

  it("limit invariants reserve, so concurrent calls cannot overshoot", async () => {
    const { gate } = gateWith([{ name: "three sends", each: { tool: "send" }, limit: { max: 3 } }]);
    const results = await Promise.all(
      Array.from({ length: 10 }, (_, i) => gate.authorize({ tool: "send", ...thread(`c${i}`) })),
    );
    expect(results.filter((r) => r.granted)).toHaveLength(3);
    for (const r of results) await r.succeeded();
    expect((await gate.authorize({ tool: "send", ...thread("late") })).status).toBe("denied");
  });

  it("per windows follow the injected clock", async () => {
    const { gate, clock } = gateWith([
      { name: "one export per day", each: { tool: "export" }, limit: { max: 1, per: "24h" } },
    ]);
    await (await gate.authorize({ tool: "export", ...thread("e1") })).succeeded();
    clock.advance(23 * 3_600_000);
    expect((await gate.authorize({ tool: "export", ...thread("e2") })).status).toBe("denied");
    clock.advance(3_600_000);
    // The window start is inclusive (now - per <= at): exactly 24h later e1 still counts.
    expect((await gate.authorize({ tool: "export", ...thread("e3") })).status).toBe("denied");
    clock.advance(1);
    expect((await gate.authorize({ tool: "export", ...thread("e4") })).status).toBe("allowed");
  });

  it("effect ask: a human may approve, and the approval lets the call over the limit", async () => {
    const ch = inbox("terminal");
    const { gate } = gateWith([{ name: "one export", each: { tool: "export" }, limit: { max: 1 }, effect: "ask" }], {
      channels: [ch],
    });
    await (await gate.authorize({ tool: "export", ...thread("e1") })).succeeded();
    const p = await gate.authorize({ tool: "export", ...thread("e2") }, { wait: false });
    expect(p.status).toBe("pending");
    expect(p.decision.rules).toEqual(["invariant:one export"]);
    await gate.respond(p.approval?.id as string, approve({ by: "terminal:dana" }));
    expect((await gate.authorize({ tool: "export", ...thread("e2") }, { wait: false })).status).toBe("approved");
  });

  it("history is bounded per scope and only keeps referenced args", async () => {
    const { gate, store } = gateWith(
      [{ name: "after lookup", each: { tool: "refund" }, after: { tool: "lookup" }, same: "$.args.order" }],
      { invariants: { maxEntries: 2 } },
    );
    for (const o of ["O1", "O2", "O3"])
      await (await gate.authorize({ tool: "lookup", args: { order: o, secret: "x" }, ...thread(o) })).succeeded();
    const history = await store.readHistory("-|thread:t1");
    expect(history.map((h) => (h.event.args as { order: string }).order)).toEqual(["O2", "O3"]);
    expect(JSON.stringify(history)).not.toContain("secret");
    expect((await gate.authorize({ tool: "refund", args: { order: "O1" }, ...thread("r1") })).status).toBe("denied");
    expect((await gate.authorize({ tool: "refund", args: { order: "O3" }, ...thread("r2") })).status).toBe("allowed");
  });

  it("consume re-checks with fresh history", async () => {
    const ch = inbox("terminal");
    const clock = new FakeClock();
    const gate = new Gate(
      {
        rules: { pay: { ask: "pay" }, other: { allow: "*" } },
        invariants: [
          { name: "no pay after cancel", each: { tool: "pay" }, not_after: { tool: "cancel" }, same: "$.args.b" },
        ],
      },
      { clock, channels: [ch] },
    );
    const p = await gate.authorize({ tool: "pay", args: { b: "B1" }, ...thread("p1") }, { wait: false });
    await gate.respond(p.approval?.id as string, approve({ by: "terminal:dana" }));
    await (await gate.authorize({ tool: "cancel", args: { b: "B1" }, ...thread("x1") })).succeeded();
    const run = await gate.authorize({ tool: "pay", args: { b: "B1" }, ...thread("p1") }, { wait: false });
    expect(run.status).toBe("denied");
    expect(run.decision.rules).toContain("invariant:no pay after cancel");
  });

  it("load errors and lint warnings", () => {
    expect(() =>
      Policy.fromObject({ invariants: [{ name: "r", each: { tool: "a" }, followed_by: { tool: "b" } }] }),
    ).toThrow(PolicyError);
    const p = Policy.fromObject({
      invariants: [{ name: "loose", each: { tool: "send" }, after: { approval: { status: "approved" } } }],
    });
    expect(lintPolicy(p).map((f) => f.code)).toContain("invariant.uncorrelated");
  });
});
