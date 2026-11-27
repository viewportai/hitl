import { defineTool } from "@viewportai/core";
import { describe, expect, it } from "vitest";
import { webhook } from "../src/webhook/index.js";
import { inbox, testGate } from "./helpers.js";

describe("input bounds and small hardening", () => {
  it("webhooks() bounds bodies in bytes, not UTF-16 units", async () => {
    const { gate } = testGate({ x: "ask" }, { channels: [webhook({ secret: "s" })] });
    const handler = gate.webhooks({ maxBodyBytes: 10 });
    const post = (body: string) => handler(new Request("https://x.test/webhook", { method: "POST", body }));
    expect((await post("éééééé")).status).toBe(413);
    expect((await post("ééééé")).status).not.toBe(413);
  });

  it("args: null is {} (same digest as no args)", async () => {
    const { gate } = testGate({ x: "ask" }, { channels: [inbox()], defaultChannel: "inbox" });
    const a = await gate.authorize({ tool: "x", args: null, call_id: "c1" }, { wait: false });
    const b = await gate.authorize({ tool: "x", call_id: "c1" }, { wait: false });
    expect(a.approval?.id).toBe(b.approval?.id);
    expect(a.approval?.action.args).toEqual({});
  });

  it("limit.by partitions serialize with JCS: key order does not split one partition", async () => {
    const { gate } = testGate({
      rules: { sends: { allow: "send" }, cap: { deny: "send", limit: { max: 1, per: "1h", by: "$.args.to" } } },
    });
    const first = await gate.authorize({ tool: "send", args: { to: { a: 1, b: 2 } }, call_id: "c1" });
    await first.succeeded();
    const second = await gate.authorize({ tool: "send", args: { to: { b: 2, a: 1 } }, call_id: "c2" });
    expect(second.status).toBe("denied");
  });

  it("gate.wrap ignores consume, executionKey and key in per-call attributes", async () => {
    const { gate } = testGate({ x: "allow" });
    const tool = gate.wrap(defineTool({ name: "x", input_schema: { type: "object" }, execute: async () => "ran" }));
    const ctx = { attributes: { hitl: { consume: false, executionKey: "forced", key: "k" } } };
    expect(await tool.execute({}, ctx as never)).toBe("ran");
    await expect(gate.settle("forced", { ok: true })).rejects.toMatchObject({ code: "hitl.unknown_execution" });
  });
});

import { FakeClock } from "@viewportai/core/testing";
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
