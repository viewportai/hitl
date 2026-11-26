import { FakeClock } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { Gate } from "../src/gate.js";
import { MemoryStore } from "../src/store/memory.js";

describe("N9: sweep never records a renewed execution as unsettled", () => {
  it("a derived key that keeps renewing is not swept; once its lease lapses, it is", async () => {
    const clock = new FakeClock();
    const store = new MemoryStore();
    const gate = new Gate({ send: "allow" }, { store, clock });
    const auth = await gate.authorize({ tool: "send", args: {}, call_id: "c1" }, { adapter: "x" });
    for (let i = 0; i < 6; i++) {
      clock.advance(4 * 60_000);
      expect(await auth.renew()).toBe(true);
    }
    // 24 minutes after consume, past the 15 minute reservation TTL, but the lease is live.
    expect(await gate.sweep()).toBe(0);
    clock.advance(6 * 60_000);
    expect(await gate.sweep()).toBe(1);
    expect((await store.getExecution(auth.executionKey as string))?.error_type).toBe("hitl.unsettled");
  });
});

describe("R7: a takeover between sweep's select and settle is not recorded unsettled", () => {
  it("sweep's settle re-checks the lease", async () => {
    const clock = new FakeClock();
    const store = new MemoryStore();
    const gate = new Gate({ send: "allow" }, { store, clock });
    const action = { tool: "send", args: {}, call_id: "c1" };
    await gate.authorize(action, { adapter: "x" });
    clock.advance(20 * 60_000);
    const due = store.dueExecutions.bind(store);
    let winner: Awaited<ReturnType<Gate["authorize"]>> | undefined;
    store.dueExecutions = async (...a) => {
      const rows = await due(...a);
      winner = await gate.authorize(action, { adapter: "x" });
      return rows;
    };
    expect(await gate.sweep()).toBe(0);
    expect(winner?.granted).toBe(true);
    await winner?.succeeded();
    expect((await store.getExecution(winner?.executionKey as string))?.ok).toBe(true);
  });
});
