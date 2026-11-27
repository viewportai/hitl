import { FakeClock } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import type { HitlError } from "../src/errors.js";
import { Gate } from "../src/gate.js";
import { MemoryStore } from "../src/store/memory.js";

describe("invariant history append is retried, then reported lost", () => {
  it("retries with backoff on the clock; a final failure goes to onError and the sink", async () => {
    const clock = new FakeClock();
    const store = new MemoryStore();
    let failures = 10;
    const inner = store.appendHistory.bind(store);
    store.appendHistory = async (e, o) => {
      if (failures-- > 0) throw new Error("disk full");
      return inner(e, o);
    };
    const errors: HitlError[] = [];
    const events: { type: string }[] = [];
    const gate = new Gate(
      {
        rules: { sends: { allow: "send" } },
        invariants: [{ name: "once", each: { tool: "send" }, not_after: { tool: "send" }, same: "$.args.to" }],
      },
      {
        store,
        clock,
        context: { thread_id: "t" },
        onError: (e) => void errors.push(e),
        sink: (e) => void events.push(e as never),
      },
    );
    const a = await gate.authorize({ tool: "send", args: { to: "x" }, call_id: "c1" });
    await a.succeeded();
    for (let i = 0; i < 10; i++) {
      for (let j = 0; j < 20; j++) await Promise.resolve();
      clock.advance(1000);
    }
    await gate.idle();
    expect(errors.map((e) => e.code)).toContain("hitl.history_lost");
    expect(events.map((e) => e.type)).toContain("hitl.history_lost");

    failures = 1;
    errors.length = 0;
    const b = await gate.authorize({ tool: "send", args: { to: "y" }, call_id: "c2" });
    await b.succeeded();
    for (let j = 0; j < 20; j++) await Promise.resolve();
    clock.advance(100);
    await gate.idle();
    expect(errors).toEqual([]);
  });
});
