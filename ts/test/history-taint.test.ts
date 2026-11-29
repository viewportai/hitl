import { FakeClock } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { Gate } from "../src/gate.js";
import type { Receipt } from "../src/receipts/chain.js";
import { SqliteStore } from "../src/sqlite/index.js";
import { SQLITE_DRIVER } from "./sqlite-driver.js";

describe("lost invariant history fails closed", () => {
  it("a tainted scope denies with hitl.history_unavailable, in this and other processes, until an operator clears it", async () => {
    const clock = new FakeClock();
    const store = new SqliteStore(":memory:", { driver: SQLITE_DRIVER });
    const policy = {
      rules: { sends: { allow: "send" } },
      invariants: [
        { name: "once per customer", each: { tool: "send" }, not_after: { tool: "send" }, same: "$.args.to" },
      ],
    };
    const gate = new Gate(policy, { store, clock, receipts: true });
    const inner = store.appendHistory.bind(store);
    let broken = true;
    store.appendHistory = async (e, o) => {
      if (broken) throw new Error("disk full");
      return inner(e, o);
    };
    const send = (to: string, call: string, thread = "t1", tenant = "acme") => ({
      tool: "send",
      args: { to },
      call_id: call,
      tenant,
      context: { thread_id: thread },
    });
    const a = await gate.authorize(send("x", "c1"));
    await a.succeeded();
    for (let i = 0; i < 10; i++) {
      for (let j = 0; j < 20; j++) await Promise.resolve();
      clock.advance(1000);
    }
    await gate.idle();
    broken = false;
    // Without the lost event, "x" would look like a first send: it must not be allowed.
    const again = await gate.authorize(send("x", "c2"));
    expect(again.status).toBe("denied");
    expect(again.code).toBe("hitl.history_unavailable");
    // Another process on the same store sees the taint too; another thread is unaffected.
    const other = new Gate(policy, { store, clock });
    expect((await other.authorize(send("y", "c3"))).code).toBe("hitl.history_unavailable");
    expect((await other.authorize(send("x", "c4", "t2"))).status).toBe("allowed");
    await gate.clearHistoryTaint("acme|thread:t1", { by: "ops:dana" });
    expect((await other.authorize(send("z", "c5"))).status).toBe("allowed");
    const chain: Receipt[] = [];
    for await (const r of store.receipts.read({ chain: "acme" })) chain.push(r);
    expect(chain.find((r) => r.kind === "operator_action")).toMatchObject({
      action: "history.clear_taint",
      target: "acme|thread:t1",
      by: "ops:dana",
    });
    await store.close();
  });
});
