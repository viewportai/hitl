import { defineTool } from "@viewportai/core";
import { describe, expect, it } from "vitest";
import { webhook } from "../src/webhook/index.js";
import { inbox, testGate } from "./helpers.js";

describe("request bodies, null args, partition keys and per-call attributes", () => {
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

describe("a resource callback that throws", () => {
  it("denies with hitl.resource_failed (recorded), never runs under a broad allow", async () => {
    const events: { status?: string; reason?: string }[] = [];
    const { gate, store } = testGate(
      {
        rules: {
          refunds: { allow: "issue_refund" },
          vip: { deny: "issue_refund", when: { resource: { glob: "order:VIP*" } } },
        },
      },
      { receipts: true, sink: (e: unknown) => void events.push(e as { status?: string; reason?: string }) } as never,
    );
    let ran = 0;
    const refund = gate.tool({
      name: "issue_refund",
      input_schema: { type: "object", properties: { order: { type: "object" } } },
      resource: (a: { order: { id: string } }) => `order:${a.order.id.trim()}`,
      execute: async () => {
        ran++;
        return "ok";
      },
    });
    await expect(refund({ order: {} } as never)).rejects.toMatchObject({
      authorization: { code: "hitl.resource_failed" },
    });
    expect(ran).toBe(0);
    await expect(refund({ order: { id: "VIP-1" } } as never)).rejects.toThrow();
    expect(ran).toBe(0);
    expect(await refund({ order: { id: "A-1" } } as never)).toBe("ok");
    const receipts: { kind: string; code?: string }[] = [];
    for await (const r of (
      store as unknown as { receipts: { read(): AsyncIterable<{ kind: string; code?: string }> } }
    ).receipts.read())
      receipts.push(r);
    expect(receipts.some((r) => r.code === "hitl.resource_failed")).toBe(true);
    expect(events.some((e) => e.status === "denied" && /resource callback failed/.test(e.reason ?? ""))).toBe(true);
  });
});
