import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { jsonSchema, tool } from "ai";
import { describe, expect, it } from "vitest";
import { approval as aiApproval } from "../src/ai-sdk/index.js";
import { approve } from "../src/approvers/index.js";
import { Gate } from "../src/gate.js";
import { MemoryStore } from "../src/store/memory.js";
import { inbox } from "./helpers.js";

const policy = {
  approvers: { finance: { channel: "inbox" } },
  rules: { r: { ask: "issue_refund", approver: "finance" } },
};
const action = { tool: "issue_refund", args: { amount: 900 }, call_id: "call_1" };

async function approved(clock = new FakeClock()) {
  const ch = inbox();
  const gate = new Gate(policy, { store: new MemoryStore(), clock, ids: new SequentialIds(), channels: [ch] });
  const p = await gate.authorize(action, { wait: false, adapter: "x", consume: false });
  await gate.respond(p.approval?.id as string, approve({ by: "inbox:dana" }));
  return { gate, clock };
}

describe("one approval, one execution under a derived key", () => {
  it("5 parallel redeems: exactly 1 granted, 4 retryable execution_in_progress", async () => {
    const { gate } = await approved();
    const all = await Promise.all(Array.from({ length: 5 }, () => gate.redeem(action, { adapter: "x" })));
    expect(all.filter((a) => a.granted)).toHaveLength(1);
    const refused = all.filter((a) => !a.granted);
    expect(refused.map((a) => [a.code, a.retryable])).toEqual(Array(4).fill(["hitl.execution_in_progress", true]));
  });

  it("after the lease a takeover is granted once; concurrent takeovers: exactly one wins", async () => {
    const { gate, clock } = await approved();
    const first = await gate.redeem(action, { adapter: "x" });
    expect(first.granted).toBe(true);
    clock.advance(5 * 60_000);
    const takeovers = await Promise.all(Array.from({ length: 4 }, () => gate.redeem(action, { adapter: "x" })));
    expect(takeovers.filter((a) => a.granted)).toHaveLength(1);
    await takeovers.find((a) => a.granted)?.succeeded();
    expect((await gate.redeem(action, { adapter: "x" })).code).toBe("hitl.already_used");
  });

  it("a host-passed execution key stays re-entrant", async () => {
    const { gate } = await approved();
    const a = await gate.redeem(action, { adapter: "x", executionKey: "wf:1" });
    const b = await gate.redeem(action, { adapter: "x", executionKey: "wf:1" });
    expect([a.granted, b.granted]).toEqual([true, true]);
    expect(b.executionKey).toBe("wf:1");
  });

  it("execution keys are tenant-scoped: another tenant's key is unknown", async () => {
    const gate = new Gate({ x: "allow" }, { store: new MemoryStore(), ids: new SequentialIds() });
    const a = await gate.authorize({ tool: "x", tenant: "acme" }, { executionKey: "k1" });
    await expect(gate.settle("k1", { ok: true, tenant: "beta" })).rejects.toMatchObject({
      code: "hitl.unknown_execution",
    });
    await expect(gate.settle("k1", { ok: true })).rejects.toMatchObject({ code: "hitl.unknown_execution" });
    // The same key in another tenant is that tenant's own execution, never a collision.
    const other = await gate.authorize({ tool: "x", tenant: "beta" }, { executionKey: "k1" });
    expect(other.status).toBe("allowed");
    expect(other.executionKey).toBe("k1");
    await a.succeeded();
    expect((await gate.settle("k1", { ok: true, tenant: "beta" })).changed).toBe(true);
    expect(await gate.execution("k1", { tenant: "acme" })).toMatchObject({ key: "k1", action: { tenant: "acme" } });
    expect(await gate.execution("k1", { tenant: "beta" })).toMatchObject({ key: "k1", action: { tenant: "beta" } });
  });

  it("AI SDK: a parallel client replay of one approved call runs the side effect once (review repro a4)", async () => {
    const gate = new Gate(
      { approvers: { finance: { channel: "inbox" } }, rules: { r: { ask: "issueRefund", approver: "finance" } } },
      { store: new MemoryStore(), ids: new SequentialIds(), channels: [inbox()] },
    );
    let refunds = 0;
    const issueRefund = tool({
      description: "refund",
      inputSchema: jsonSchema({ type: "object", properties: { amount: { type: "number" } } }),
      execute: async (args: { amount: number }) => {
        refunds++;
        await new Promise((r) => setTimeout(r, 20));
        return `refunded ${args.amount}`;
      },
    } as never);
    const s = aiApproval(gate, { issueRefund }, { scope: "conversation-1" });
    await s.toolApproval({ toolCall: { toolCallId: "call_1", toolName: "issueRefund", input: { amount: 900 } } });
    for await (const a of gate.pending()) await gate.respond(a.id, approve({ by: "inbox:dana" }));
    const exec = (s.tools.issueRefund as { execute: (a: unknown, o: unknown) => Promise<unknown> }).execute;
    const runs = await Promise.allSettled(
      Array.from({ length: 5 }, () => exec({ amount: 900 }, { toolCallId: "call_1", messages: [] })),
    );
    expect(runs.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(refunds).toBe(1);
    await expect(exec({ amount: 900 }, { toolCallId: "call_1", messages: [] })).rejects.toThrow(/already used/);
  });
});
