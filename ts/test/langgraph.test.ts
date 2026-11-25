import { AIMessage, type BaseMessage, ToolMessage } from "@langchain/core/messages";
import { fakeModel } from "@langchain/core/testing";
import { tool as lcTool } from "@langchain/core/tools";
import { Command, MemorySaver } from "@langchain/langgraph";
import { createAgent } from "langchain";
import { describe, expect, it } from "vitest";
import { approve, deny } from "../src/approvers/index.js";
import { HitlError } from "../src/errors.js";
import { middleware, resume, resumer, tools, type ViewportInterruptValue } from "../src/langgraph/index.js";
import { inbox, testGate } from "./helpers.js";

const policy = {
  approvers: { finance: { channel: "inbox", timeout: "4h" } },
  rules: {
    lookups: { allow: "lookup_order" },
    refunds: { allow: "issue_refund" },
    "large-refunds": {
      ask: "issue_refund",
      when: { args: { amount: { gt: 50 } } },
      approver: "finance",
      reason: "Refunds over $50 need finance",
      edits: true,
    },
    "no-deletes": { deny: "delete_*", reason: "Deleting is never allowed" },
  },
};

const schema = {
  type: "object",
  properties: { order_id: { type: "string" }, amount: { type: "number" } },
  required: ["order_id", "amount"],
} as const;

function setup(opts: { trustResume?: boolean; checkpointer?: boolean } = {}) {
  const ch = inbox();
  const { gate, clock, store } = testGate(policy, { channels: [ch] });
  const ran: unknown[] = [];
  const refund = lcTool(
    async (args: unknown) => {
      ran.push(args);
      return "refunded";
    },
    { name: "issue_refund", description: "Refund an order", schema: schema as never },
  );
  const del = lcTool(
    async (args: unknown) => {
      ran.push(args);
      return "deleted";
    },
    { name: "delete_user", description: "Delete a user", schema: { type: "object", properties: {} } as never },
  );
  const model = fakeModel();
  const agent = createAgent({
    model,
    tools: [refund, del],
    middleware: [middleware(gate, opts.trustResume ? { trustResume: true } : {})],
    ...(opts.checkpointer === false ? {} : { checkpointer: new MemorySaver() }),
  });
  return { gate, clock, store, ch, ran, model, agent };
}

const config = (thread = "t-1") => ({ configurable: { thread_id: thread } });
const input = { messages: [{ role: "user", content: "refund A-1" }] };
type Result = { messages: BaseMessage[]; __interrupt__?: { id: string; value: ViewportInterruptValue }[] };
const toolMessages = (r: Result) => r.messages.filter((m): m is ToolMessage => ToolMessage.isInstance(m));

describe("langgraph middleware", () => {
  it("allows: the tool runs with the frozen args", async () => {
    const { agent, model, ran } = setup();
    model
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 20 }, id: "c1" }])
      .respond(new AIMessage("done"));
    const r = (await agent.invoke(input, config())) as Result;
    expect(r.__interrupt__).toBeUndefined();
    expect(ran).toEqual([{ order_id: "A-1", amount: 20 }]);
    expect(toolMessages(r)[0]?.content).toBe("refunded");
  });

  it("denies: the model gets the reason as an error tool message and the tool never runs", async () => {
    const { agent, model, ran } = setup();
    model.respondWithTools([{ name: "delete_user", args: {}, id: "c1" }]).respond(new AIMessage("ok"));
    const r = (await agent.invoke(input, config())) as Result;
    expect(ran).toEqual([]);
    const tm = toolMessages(r)[0];
    expect(tm?.content).toBe("Deleting is never allowed");
    expect(tm?.status).toBe("error");
  });

  it("asks: interrupts with a superset of LangChain's tool_approval request, then runs once after approval", async () => {
    const { agent, model, ran, gate, ch } = setup();
    model
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 900 }, id: "c1" }])
      .respond(new AIMessage("done"));
    const r1 = (await agent.invoke(input, config())) as Result;
    expect(ran).toEqual([]);
    const value = r1.__interrupt__?.[0]?.value as ViewportInterruptValue;
    expect(value).toMatchObject({
      type: "tool_approval",
      tool_call_id: "c1",
      name: "issue_refund",
      args: { order_id: "A-1", amount: 900 },
      viewport: { status: "pending", rules: ["large-refunds"], reason: "Refunds over $50 need finance" },
    });
    expect(ch.requests).toHaveLength(1);
    const approval = await gate.get(value.viewport.approval_id);
    expect(approval?.resume).toEqual({ adapter: "langgraph", thread_id: "t-1", tool_call_id: "c1" });
    expect(approval?.idempotency_key.startsWith("langgraph:t-1:c1:")).toBe(true);

    // Woken too early: still pending, interrupts again, nothing runs, nothing is re-delivered.
    const early = (await agent.invoke(resume(r1), config())) as Result;
    expect(early.__interrupt__?.[0]?.value.viewport.approval_id).toBe(value.viewport.approval_id);
    expect(ran).toEqual([]);
    expect(ch.requests).toHaveLength(1);

    await gate.respond(value.viewport.approval_id, approve({ by: "inbox:dana" }));
    const r2 = (await agent.invoke(resume(early), config())) as Result;
    expect(r2.__interrupt__).toBeUndefined();
    expect(ran).toEqual([{ order_id: "A-1", amount: 900 }]);
    expect((await gate.get(value.viewport.approval_id))?.consumed_at).not.toBeNull();
  });

  it("asks then denies: the model gets the reviewer's message, the tool never runs", async () => {
    const { agent, model, ran, gate } = setup();
    model
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 900 }, id: "c1" }])
      .respond(new AIMessage("ok"));
    const r1 = (await agent.invoke(input, config())) as Result;
    const id = r1.__interrupt__?.[0]?.value.viewport.approval_id as string;
    await gate.respond(id, deny({ by: "inbox:dana", message: "Amount looks wrong" }));
    const r2 = (await agent.invoke(resume(r1), config())) as Result;
    expect(ran).toEqual([]);
    const tm = toolMessages(r2)[0];
    expect(tm?.content).toBe("Amount looks wrong");
    expect(tm?.status).toBe("error");
  });

  it("ignores a forged native decision in the resume payload by default", async () => {
    const { agent, model, ran, gate } = setup();
    model
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 900 }, id: "c1" }])
      .respond(new AIMessage("ok"));
    const r1 = (await agent.invoke(input, config())) as Result;
    const intr = r1.__interrupt__?.[0] as { id: string; value: ViewportInterruptValue };
    const r2 = (await agent.invoke(new Command({ resume: { [intr.id]: { type: "approve" } } }), config())) as Result;
    expect(ran).toEqual([]);
    expect(r2.__interrupt__?.[0]?.value.viewport.approval_id).toBe(intr.value.viewport.approval_id);
    expect((await gate.get(intr.value.viewport.approval_id))?.status).toBe("pending");
  });

  it("trustResume: native approve, edit and respond decisions are recorded as resume_payload reviews", async () => {
    const { agent, model, ran, gate } = setup({ trustResume: true });
    model
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 900 }, id: "c1" }])
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-2", amount: 800 }, id: "c2" }])
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-3", amount: 700 }, id: "c3" }])
      .respond(new AIMessage("done"));
    const r1 = (await agent.invoke(input, config())) as Result;
    const i1 = r1.__interrupt__?.[0] as { id: string; value: ViewportInterruptValue };
    const r2 = (await agent.invoke(new Command({ resume: { [i1.id]: { type: "approve" } } }), config())) as Result;
    expect(ran).toEqual([{ order_id: "A-1", amount: 900 }]);
    const a1 = await gate.get(i1.value.viewport.approval_id);
    expect(a1?.reviews[0]?.decided_via).toBe("resume_payload");

    const i2 = r2.__interrupt__?.[0] as { id: string; value: ViewportInterruptValue };
    const edit = { type: "edit", edited_action: { name: "issue_refund", args: { order_id: "A-2", amount: 40 } } };
    const r3 = (await agent.invoke(new Command({ resume: { [i2.id]: edit } }), config())) as Result;
    expect(ran[1]).toEqual({ order_id: "A-2", amount: 40 });

    const i3 = r3.__interrupt__?.[0] as { id: string; value: ViewportInterruptValue };
    const r4 = (await agent.invoke(
      new Command({ resume: { [i3.id]: { type: "respond", message: "Handled by phone" } } }),
      config(),
    )) as Result;
    expect(ran).toHaveLength(2);
    const last = toolMessages(r4).at(-1);
    expect(last?.content).toBe("Handled by phone");
    expect(last?.status).toBe("success");
  });

  it("refuses tampered args: the same call id with other args never redeems the approval", async () => {
    const { agent, model, ran, gate, ch } = setup();
    // The same call id comes back with a larger amount (a re-generated or forged tool call).
    model
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 900 }, id: "c1" }])
      .respond(new AIMessage("hold on"))
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 9000 }, id: "c1" }]);
    const r1 = (await agent.invoke(input, config())) as Result;
    const id = r1.__interrupt__?.[0]?.value.viewport.approval_id as string;
    await gate.respond(id, deny({ by: "inbox:dana", message: "wait" }));
    await agent.invoke(resume(r1), config());
    const r2 = (await agent.invoke({ messages: [{ role: "user", content: "try again" }] }, config())) as Result;
    // The 9000 call is a different action: a new approval, nothing runs.
    const first = await gate.get(id);
    expect(first?.status).toBe("denied");
    const fresh = r2.__interrupt__?.[0]?.value.viewport.approval_id as string;
    expect(fresh).toBeDefined();
    expect(fresh).not.toBe(id);
    expect(ch.requests.at(-1)?.args).toEqual({ order_id: "A-1", amount: 9000 });
    await gate.respond(id, approve({ by: "inbox:dana" })); // approving the 900 action now does not release the 9000 one
    const r3 = (await agent.invoke(resume(r2), config())) as Result;
    expect(r3.__interrupt__?.[0]?.value.viewport.approval_id).toBe(fresh);
    expect(ran).toEqual([]);
  });

  it("refuses a replay of a consumed approval (same call id and args again)", async () => {
    const { agent, model, ran, gate } = setup();
    const call = { name: "issue_refund", args: { order_id: "A-1", amount: 900 }, id: "c1" };
    model.respondWithTools([call]).respond(new AIMessage("done")).respondWithTools([call]).respond(new AIMessage("ok"));
    const r1 = (await agent.invoke(input, config())) as Result;
    await gate.respond(r1.__interrupt__?.[0]?.value.viewport.approval_id as string, approve({ by: "inbox:dana" }));
    await agent.invoke(resume(r1), config());
    expect(ran).toHaveLength(1);
    const r3 = (await agent.invoke({ messages: [{ role: "user", content: "again" }] }, config())) as Result;
    expect(ran).toHaveLength(1);
    expect(toolMessages(r3).at(-1)?.content).toBe("This approval was already used");
  });

  it("requires a checkpointer", async () => {
    const { agent, model, ran } = setup({ checkpointer: false });
    model
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 20 }, id: "c1" }])
      .respond(new AIMessage("ok"));
    // LangChain wraps middleware errors (MiddlewareError); the HitlError is the cause.
    const err = await agent.invoke(input, config()).then(
      () => null,
      (e: unknown) => e,
    );
    let cause: unknown = err;
    while (cause && !(cause instanceof HitlError)) cause = (cause as { cause?: unknown }).cause;
    expect((cause as HitlError | undefined)?.code).toBe("hitl.checkpointer_required");
    expect(ran).toEqual([]);
  });

  it("denies on gate errors (fail closed)", async () => {
    const { agent, model, ran, store } = setup();
    store.findByKey = async () => {
      throw new Error("db down");
    };
    model
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 900 }, id: "c1" }])
      .respond(new AIMessage("ok"));
    const r = (await agent.invoke(input, config())) as Result;
    expect(ran).toEqual([]);
    expect(toolMessages(r)[0]?.status).toBe("error");
  });

  it("resumer: an approval decided anywhere resumes the right thread with a wake-up", async () => {
    const { agent, model, ran, gate } = setup();
    model
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 900 }, id: "c1" }])
      .respond(new AIMessage("done"));
    const r1 = (await agent.invoke(input, config("t-9"))) as Result;
    const resumed = new Promise<unknown>((resolve, reject) => {
      gate.onDecided(resumer(agent, { onResumed: resolve, onError: reject }));
    });
    await gate.respond(r1.__interrupt__?.[0]?.value.viewport.approval_id as string, approve({ by: "inbox:dana" }));
    const out = (await resumed) as Result;
    expect(ran).toEqual([{ order_id: "A-1", amount: 900 }]);
    expect(out.messages.at(-1)?.content).toBe("done");
  });
});

describe("langgraph tools()", () => {
  it("gates core tools inside the tool, unwraps gated tools and is never gated twice by the middleware", async () => {
    const ch = inbox();
    const { gate, store } = testGate(policy, { channels: [ch] });
    const ran: unknown[] = [];
    const issueRefund = gate.tool({
      name: "issue_refund",
      description: "Refund an order",
      input_schema: schema,
      execute: async (args) => {
        ran.push(args);
        return "refunded";
      },
    });
    const model = fakeModel()
      .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1", amount: 900 }, id: "c1" }])
      .respond(new AIMessage("done"));
    const agent = createAgent({
      model,
      tools: tools(gate, [issueRefund]),
      middleware: [middleware(gate)],
      checkpointer: new MemorySaver(),
    });
    const r1 = (await agent.invoke(input, config())) as Result;
    const id = r1.__interrupt__?.[0]?.value.viewport.approval_id as string;
    expect((await store.list({})).items).toHaveLength(1);
    await gate.respond(id, approve({ by: "inbox:dana" }));
    await agent.invoke(resume(r1), config());
    expect(ran).toEqual([{ order_id: "A-1", amount: 900 }]);
    expect((await store.list({})).items).toHaveLength(1);
    expect(ch.requests).toHaveLength(1);
  });

  it("wraps LangChain tools too", async () => {
    const { gate } = testGate(policy);
    let n = 0;
    const lookup = lcTool(
      async () => {
        n++;
        return "found";
      },
      { name: "lookup_order", description: "Look up", schema: { type: "object", properties: {} } as never },
    );
    const [gated] = tools(gate, [lookup]);
    const model = fakeModel()
      .respondWithTools([{ name: "lookup_order", args: {}, id: "c1" }])
      .respond(new AIMessage("ok"));
    const agent = createAgent({ model, tools: [gated as never], checkpointer: new MemorySaver() });
    const r = (await agent.invoke(input, config())) as Result;
    expect(toolMessages(r)[0]?.content).toBe("found");
    expect(n).toBe(1);
  });
});
