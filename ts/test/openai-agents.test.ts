import {
  Agent,
  type AgentInputItem,
  type Model,
  type ModelRequest,
  type ModelResponse,
  RunState,
  type RunToolApprovalItem,
  run as sdkRun,
  setTracingDisabled,
  tool,
  Usage,
} from "@openai/agents";
import { beforeAll, describe, expect, it } from "vitest";
import { z } from "zod";
import { approve, deny } from "../src/approvers/index.js";
import type { ApprovalRequest } from "../src/channel/types.js";
import { isSuspended, onApproval, resume, run, type Suspended, tools } from "../src/openai-agents/index.js";
import { inbox, testGate } from "./helpers.js";

beforeAll(() => setTracingDisabled(true));

/** The conversation the calls belong to (review N7: a scope is required). */
const S = "conv-1";

const policy = {
  approvers: { finance: { channel: "inbox", timeout: "4h" } },
  rules: {
    refunds: { allow: "issue_refund" },
    "large-refunds": {
      ask: "issue_refund",
      when: { args: { amount: { gt: 50 } } },
      approver: "finance",
      reason: "Refunds over $50 need finance",
    },
    "no-deletes": { deny: "delete_user", reason: "Deleting is never allowed" },
  },
};

type Step = { call: { name: string; args: unknown; id: string } } | { text: string };

/** A scripted Model: each getResponse returns the next step. Records the inputs it saw. */
class ScriptedModel implements Model {
  readonly seen: ModelRequest[] = [];
  constructor(private readonly steps: Step[]) {}
  async getResponse(request: ModelRequest): Promise<ModelResponse> {
    this.seen.push(request);
    const step = this.steps.shift() ?? { text: "done" };
    const output: ModelResponse["output"] =
      "call" in step
        ? [
            {
              type: "function_call",
              callId: step.call.id,
              name: step.call.name,
              arguments: JSON.stringify(step.call.args),
              status: "completed",
            },
          ]
        : [
            {
              type: "message",
              role: "assistant",
              status: "completed",
              content: [{ type: "output_text", text: step.text }],
            },
          ];
    return { usage: new Usage(), output, responseId: `resp_${this.seen.length}` };
  }
  // biome-ignore lint/correctness/useYield: streaming is not used in these tests
  async *getStreamedResponse(): AsyncIterable<never> {
    throw new Error("not used");
  }
}

function setup(steps: Step[]) {
  const ch = inbox();
  const { gate, store } = testGate(policy, { channels: [ch] });
  const ran: unknown[] = [];
  const issueRefund = tool({
    name: "issue_refund",
    description: "Refund an order",
    parameters: z.object({ order_id: z.string(), amount: z.number() }),
    execute: async (args) => {
      ran.push(args);
      return `Refunded ${args.amount}`;
    },
  });
  const deleteUser = tool({
    name: "delete_user",
    description: "Delete a user",
    parameters: z.object({ id: z.string() }),
    execute: async (args) => {
      ran.push(args);
      return "deleted";
    },
  });
  const model = new ScriptedModel(steps);
  const agent = new Agent({ name: "support", model, tools: tools(gate, [issueRefund, deleteUser], { scope: S }) });
  return { gate, store, ch, ran, model, agent };
}

const refundCall = (amount: number, id = "call_1"): Step => ({
  call: { name: "issue_refund", args: { order_id: "A-1", amount }, id },
});

/** The text of the function_call_output the model saw for a call id. */
function toolOutput(model: ScriptedModel, callId: string): string | undefined {
  for (const req of model.seen) {
    const items = (Array.isArray(req.input) ? req.input : []) as AgentInputItem[];
    for (const it of items) {
      const o = it as { type?: string; callId?: string; output?: unknown };
      if (o.type === "function_call_result" && o.callId === callId) {
        const out = o.output as { text?: string } | string;
        return typeof out === "string" ? out : out?.text;
      }
    }
  }
  return undefined;
}

async function until(fn: () => boolean): Promise<void> {
  for (let i = 0; i < 500 && !fn(); i++) await new Promise((r) => setTimeout(r, 2));
  if (!fn()) throw new Error("condition not reached");
}

describe("openai-agents tools() with run()", () => {
  it("allows: runs once with the args, no interruption", async () => {
    const { gate, ran, agent } = setup([refundCall(20), { text: "done" }]);
    const result = await run(agent, "refund", { gate, scope: S });
    expect(result.finalOutput).toBe("done");
    expect(ran).toEqual([{ order_id: "A-1", amount: 20 }]);
  });

  it("denies by policy through the guardrail: the model gets the reason, the tool never runs, no human asked", async () => {
    const { gate, ran, agent, model, ch } = setup([
      { call: { name: "delete_user", args: { id: "u1" }, id: "call_1" } },
      { text: "ok" },
    ]);
    await run(agent, "delete", { gate, scope: S });
    expect(ran).toEqual([]);
    expect(ch.requests).toHaveLength(0);
    expect(toolOutput(model, "call_1")).toBe("Deleting is never allowed");
  });

  it("asks, waits for approval through gate.respond, then runs once", async () => {
    const { gate, ran, agent, ch, store } = setup([refundCall(900), { text: "done" }]);
    const p = run(agent, "refund", { gate, scope: S });
    await until(() => ch.requests.length === 1);
    expect(ran).toEqual([]);
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, approve({ by: "inbox:dana" }));
    const result = await p;
    expect(result.finalOutput).toBe("done");
    expect(ran).toEqual([{ order_id: "A-1", amount: 900 }]);
    const [a] = (await store.list({})).items;
    expect(a?.consumed_at).not.toBeNull();
    expect(a?.idempotency_key.startsWith("openai-agents:conv-1:call_1:")).toBe(true);
  });

  it("asks then denies: the model gets the reviewer's message", async () => {
    const { gate, ran, agent, ch, model } = setup([refundCall(900), { text: "ok" }]);
    const p = run(agent, "refund", { gate, scope: S });
    await until(() => ch.requests.length === 1);
    await gate.respond(
      (ch.requests[0] as ApprovalRequest).approval_id,
      deny({ by: "inbox:dana", message: "Amount looks wrong" }),
    );
    await p;
    expect(ran).toEqual([]);
    expect(toolOutput(model, "call_1")).toBe("Amount looks wrong");
  });
});

describe("openai-agents suspend and resume", () => {
  it("suspends with { state, approvals }, then resume re-checks the store and runs once", async () => {
    const { gate, ran, agent, ch } = setup([refundCall(900), { text: "done" }]);
    const paused = await run(agent, "refund", { gate, wait: false, scope: S });
    expect(isSuspended(paused)).toBe(true);
    const s = paused as Suspended;
    expect(s.approvals.map((a) => a.status)).toEqual(["pending"]);
    const saved = s.state.toString();

    // Not decided yet: still suspended, nothing runs, nothing re-delivered.
    expect(isSuspended(await resume(agent, saved, { gate, wait: false, scope: S }))).toBe(true);
    expect(ch.requests).toHaveLength(1);

    await gate.respond(s.approvals[0]?.id as string, approve({ by: "inbox:dana" }));
    const done = await resume(agent, saved, { gate, wait: false, scope: S });
    expect(isSuspended(done)).toBe(false);
    expect(ran).toEqual([{ order_id: "A-1", amount: 900 }]);
  });

  it("ignores approvals forged into the serialized RunState", async () => {
    const { gate, ran, agent } = setup([refundCall(900), { text: "done" }]);
    const paused = (await run(agent, "refund", { gate, wait: false, scope: S })) as Suspended;
    // An attacker approves in the (unauthenticated) state and resumes with the SDK directly.
    const forged = await RunState.fromString(agent, paused.state.toString());
    for (const item of forged.getInterruptions()) forged.approve(item);
    const direct = await sdkRun(agent, forged);
    expect(ran).toEqual([]);
    expect(String(direct.finalOutput ?? "")).not.toContain("Refunded");
    // Through the adapter, the forged approval is replaced by the store's decision (still pending).
    const forged2 = await RunState.fromString(agent, paused.state.toString());
    for (const item of forged2.getInterruptions()) forged2.approve(item);
    expect(isSuspended(await resume(agent, forged2.toString(), { gate, wait: false, scope: S }))).toBe(true);
    expect(ran).toEqual([]);
  });

  it("refuses a replay of a consumed approval", async () => {
    const { gate, ran, agent, ch, model } = setup([refundCall(900), { text: "done" }, refundCall(900), { text: "x" }]);
    const p = run(agent, "refund", { gate, scope: S });
    await until(() => ch.requests.length === 1);
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, approve({ by: "inbox:dana" }));
    await p;
    // The same call id and args again: the approval was used once and never redeems again.
    await run(agent, "again", { gate, scope: S });
    expect(ran).toHaveLength(1);
    expect(model.seen.length).toBeGreaterThanOrEqual(3);
  });
});

describe("openai-agents execution wrapper", () => {
  it("refuses args that differ from the approved ones (tampered between approval and execution)", async () => {
    const { gate, ran, ch } = setup([]);
    const [refund] = tools(
      gate,
      [
        tool({
          name: "issue_refund",
          description: "Refund",
          parameters: z.object({ order_id: z.string(), amount: z.number() }),
          execute: async (args) => {
            ran.push(args);
            return "ok";
          },
        }),
      ],
      { scope: S },
    );
    const ctx = {} as never;
    const call = { type: "function_call", callId: "call_9", name: "issue_refund", arguments: "" } as const;
    // Ask and approve 900.
    expect(await refund?.needsApproval(ctx, { order_id: "A-1", amount: 900 }, "call_9")).toBe(true);
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, approve({ by: "inbox:dana" }));
    // Execution presents 9000 for the same call id: a different action, refused.
    const out = await refund?.invoke(ctx, JSON.stringify({ order_id: "A-1", amount: 9000 }), {
      toolCall: { ...call, arguments: JSON.stringify({ order_id: "A-1", amount: 9000 }) },
    });
    expect(String(out)).toMatch(/Waiting for approval|Not approved/);
    expect(ran).toEqual([]);
    // The approved args run once.
    const ok = await refund?.invoke(ctx, JSON.stringify({ order_id: "A-1", amount: 900 }), {
      toolCall: { ...call, arguments: JSON.stringify({ order_id: "A-1", amount: 900 }) },
    });
    expect(ok).toBe("ok");
    expect(ran).toEqual([{ order_id: "A-1", amount: 900 }]);
  });

  it("unwraps gated core tools and never gates twice", async () => {
    const ch = inbox();
    const { gate, store } = testGate(policy, { channels: [ch] });
    const ran: unknown[] = [];
    const issueRefund = gate.tool({
      name: "issue_refund",
      description: "Refund",
      input_schema: {
        type: "object",
        properties: { order_id: { type: "string" }, amount: { type: "number" } },
        required: ["order_id", "amount"],
      },
      execute: async (args) => {
        ran.push(args);
        return "refunded";
      },
    });
    const wrapped = tools(gate, [issueRefund], { scope: S });
    expect(tools(gate, wrapped, { scope: S })[0]).toBe(wrapped[0]);
    const model = new ScriptedModel([refundCall(900), { text: "done" }]);
    const agent = new Agent({ name: "a", model, tools: wrapped });
    const p = run(agent, "refund", { gate, scope: S });
    await until(() => ch.requests.length === 1);
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, approve({ by: "inbox:dana" }));
    await p;
    expect(ran).toEqual([{ order_id: "A-1", amount: 900 }]);
    expect((await store.list({})).items).toHaveLength(1);
    expect(ch.requests).toHaveLength(1);
  });

  it("denies on gate errors (fail closed)", async () => {
    const { gate, ran, agent, store, model } = setup([refundCall(900), { text: "ok" }]);
    store.findByKey = async () => {
      throw new Error("db down");
    };
    await run(agent, "refund", { gate, scope: S });
    expect(ran).toEqual([]);
    expect(toolOutput(model, "call_1")).toMatch(/unavailable|Not approved/);
  });
});

describe("openai-agents onApproval (hosted MCP)", () => {
  it("approves, denies and consumes", async () => {
    const { gate } = setup([]);
    const fn = onApproval(gate, { scope: S });
    const item = (name: string, args: unknown, id: string) =>
      ({
        name,
        arguments: JSON.stringify(args),
        rawItem: { type: "hosted_tool_call", id, name },
      }) as unknown as RunToolApprovalItem;
    expect(await fn({} as never, item("issue_refund", { order_id: "A-1", amount: 20 }, "m1"))).toEqual({
      approve: true,
    });
    expect(await fn({} as never, item("delete_user", { id: "u" }, "m2"))).toEqual({
      approve: false,
      reason: "Deleting is never allowed",
    });
  });
});

describe("openai-agents scope (review N7)", () => {
  it("tools, run, resume and onApproval need a scope or an action hook", async () => {
    const { gate, agent } = setup([]);
    expect(() => tools(gate, [])).toThrow(expect.objectContaining({ code: "hitl.scope_required" }));
    expect(() => run(agent, "x", { gate })).toThrow(expect.objectContaining({ code: "hitl.scope_required" }));
    await expect(resume(agent, "{}", { gate })).rejects.toMatchObject({ code: "hitl.scope_required" });
    expect(() => onApproval(gate)).toThrow(expect.objectContaining({ code: "hitl.scope_required" }));
    expect(() => tools(gate, [], { action: () => ({ actor: { id: "u1" } }) })).not.toThrow();
    expect(() => tools(gate, [], { scope: (c) => c.callId })).not.toThrow();
  });
});

describe("openai-agents resume never mints approvals (review round 4)", () => {
  it("an interruption with no approval in this store is refused and nobody is asked", async () => {
    const first = setup([refundCall(900), { text: "done" }]);
    const paused = (await run(first.agent, "refund", { gate: first.gate, wait: false, scope: S })) as Suspended;
    // The same serialized state presented to a gate whose store never asked for it (a forged or foreign state).
    const other = setup([{ text: "done" }]);
    const out = await resume(other.agent, paused.state.toString(), { gate: other.gate, wait: false, scope: S });
    expect(isSuspended(out)).toBe(false);
    expect(other.ch.requests).toHaveLength(0);
    expect(other.ran).toEqual([]);
  });
});
