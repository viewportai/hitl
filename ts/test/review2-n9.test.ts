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
