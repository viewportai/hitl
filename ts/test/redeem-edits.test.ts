import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { inbox, testGate } from "./helpers.js";

const policy = {
  rules: { large: { ask: "issue_refund", when: { args: { amount: { gt: 10 } } }, edits: true } },
  default: "allow",
};

describe("redeem with an approver's edited args", () => {
  it("redeems the approval whose granted digest matches, once", async () => {
    const ch = inbox();
    const { gate } = testGate(policy, { channels: [ch] });
    const action = { tool: "issue_refund", args: { amount: 900 }, call_id: "c1" };
    const pending = await gate.authorize(action, { wait: false, consume: false, adapter: "x", scope: "s" });
    await gate.respond(pending.approval?.id as string, approve({ by: "inbox:dana", edited_args: { amount: 40 } }));
    const edited = { ...action, args: { amount: 40 } };
    const r = await gate.redeem(edited, { adapter: "x", scope: "s" });
    expect(r.status).toBe("approved");
    expect(r.args).toEqual({ amount: 40 });
    await r.succeeded();
    const again = await gate.redeem(edited, { adapter: "x", scope: "s" });
    expect(again.granted).toBe(false);
    expect(again.code).toBe("hitl.already_used");
  });

  it("args matching neither the action nor the edit are refused without creating anything", async () => {
    const ch = inbox();
    const { gate, store } = testGate(policy, { channels: [ch] });
    const action = { tool: "issue_refund", args: { amount: 900 }, call_id: "c1" };
    const pending = await gate.authorize(action, { wait: false, consume: false, adapter: "x", scope: "s" });
    await gate.respond(pending.approval?.id as string, approve({ by: "inbox:dana", edited_args: { amount: 40 } }));
    const r = await gate.redeem({ ...action, args: { amount: 41 } }, { adapter: "x", scope: "s" });
    expect(r.code).toBe("hitl.not_approved");
    expect((await store.list({})).items).toHaveLength(1);
    expect(ch.requests).toHaveLength(1);
    // The original action still redeems the edit (approved args win).
    const orig = await gate.redeem(action, { adapter: "x", scope: "s" });
    expect(orig.args).toEqual({ amount: 40 });
  });
});

import { tool as oaTool } from "@openai/agents";
import { tool as aiTool } from "ai";
import { z } from "zod";
import { approval as aiApproval } from "../src/ai-sdk/index.js";
import type { ApprovalRequest } from "../src/channel/types.js";
import { tools as oaTools } from "../src/openai-agents/index.js";

const refundPolicy = {
  rules: {
    refunds: { allow: "issue_refund" },
    large: { ask: "issue_refund", when: { args: { amount: { gt: 10 } } }, edits: true },
  },
};

describe("adapter execution wrappers run once with the approver's edited args", () => {
  it("ai-sdk", async () => {
    const ch = inbox();
    const { gate } = testGate(refundPolicy, { channels: [ch] });
    const ran: unknown[] = [];
    const settings = aiApproval(
      gate,
      {
        issue_refund: aiTool({
          description: "Refund",
          inputSchema: z.object({ order_id: z.string(), amount: z.number() }),
          execute: async (args) => {
            ran.push(args);
            return "ok";
          },
        }),
      },
      { scope: "conv-1" },
    );
    const input = { order_id: "A-1", amount: 900 };
    await settings.toolApproval({ toolCall: { toolCallId: "call_1", toolName: "issue_refund", input } });
    const edited = { order_id: "A-1", amount: 40 };
    await gate.respond(
      (ch.requests[0] as ApprovalRequest).approval_id,
      approve({ by: "inbox:dana", edited_args: edited }),
    );
    const exec = settings.tools.issue_refund.execute as (a: unknown, o: unknown) => Promise<unknown>;
    const opts = { toolCallId: "call_1", messages: [] };
    expect(await exec(edited, opts)).toBe("ok");
    await expect(exec(edited, opts)).rejects.toThrow(/already used/);
    expect(ran).toEqual([edited]);
  });

  it("openai-agents", async () => {
    const ch = inbox();
    const { gate } = testGate(refundPolicy, { channels: [ch] });
    const ran: unknown[] = [];
    const [refund] = oaTools(
      gate,
      [
        oaTool({
          name: "issue_refund",
          description: "Refund",
          parameters: z.object({ order_id: z.string(), amount: z.number() }),
          execute: async (args) => {
            ran.push(args);
            return "ok";
          },
        }),
      ],
      { scope: "conv-1" },
    );
    const ctx = {} as never;
    expect(await refund?.needsApproval(ctx, { order_id: "A-1", amount: 900 }, "call_9")).toBe(true);
    const edited = { order_id: "A-1", amount: 40 };
    await gate.respond(
      (ch.requests[0] as ApprovalRequest).approval_id,
      approve({ by: "inbox:dana", edited_args: edited }),
    );
    const call = { type: "function_call", callId: "call_9", name: "issue_refund", arguments: JSON.stringify(edited) };
    expect(await refund?.invoke(ctx, JSON.stringify(edited), { toolCall: call } as never)).toBe("ok");
    expect(String(await refund?.invoke(ctx, JSON.stringify(edited), { toolCall: call } as never))).toMatch(
      /already used/,
    );
    expect(ran).toEqual([edited]);
  });
});
