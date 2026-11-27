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
