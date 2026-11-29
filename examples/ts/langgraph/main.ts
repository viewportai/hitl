// A LangChain v1 agent (LangGraph underneath) behind a gate. A scripted model asks for a $900 refund; the gate
// interrupts the graph with LangGraph's own interrupt(), a support lead approves on Slack, and the thread resumes
// from the checkpointer and runs the refund once. No model key: fakeModel replays the tool calls.
import assert from "node:assert/strict";
import { AIMessage, ToolMessage } from "@langchain/core/messages";
import { fakeModel } from "@langchain/core/testing";
import { tool } from "@langchain/core/tools";
import { MemorySaver } from "@langchain/langgraph";
import { Gate } from "@viewportai/hitl";
import { middleware, resumer, type ViewportInterruptValue } from "@viewportai/hitl/langgraph";
import { slack } from "@viewportai/hitl/slack";
import { FakeClock, slackRequest } from "@viewportai/hitl/testing";
import { createAgent } from "langchain";
import { z } from "zod";

const POLICY = `${import.meta.dirname}/policies/support.yaml`;
const SLACK_SIGNING_SECRET = "slack-signing-secret";
const slackCalls: string[] = [];
const fakeSlackApi = async (url: string) => {
  slackCalls.push(url);
  const out = { ok: true, channel: "C0SUPPORT", ts: "1764064800.000200" };
  return { ok: true, status: 200, json: async () => out, text: async () => JSON.stringify(out) };
};

// A scripted model: first it calls issue_refund, then it answers.
const model = fakeModel()
  .respondWithTools([{ name: "issue_refund", args: { order_id: "A-1002", amount: 900 }, id: "call_1" }])
  .respond(new AIMessage("Your refund of $900 is on its way."));

const refunded: unknown[] = [];

// #region agent
const clock = new FakeClock("2026-11-25T10:00:00Z");
const gate = new Gate(POLICY, {
  clock,
  channels: [slack({ token: "your-slack-bot-token", signingSecret: SLACK_SIGNING_SECRET, fetch: fakeSlackApi })],
});

const issueRefund = tool(
  async ({ order_id, amount }) => {
    refunded.push({ order_id, amount });
    return `Refunded $${amount} on ${order_id}`;
  },
  {
    name: "issue_refund",
    description: "Refund an order",
    schema: z.object({ order_id: z.string(), amount: z.number() }),
  },
);

const agent = createAgent({
  model,
  tools: [issueRefund],
  middleware: [middleware(gate)], // one line: every tool call goes through the gate
  checkpointer: new MemorySaver(), // required: the paused thread lives here
});
// #endregion

// #region interrupt
const config = { configurable: { thread_id: "support-7" } };
const first = await agent.invoke({ messages: [{ role: "user", content: "Refund A-1002, it arrived broken" }] }, config);

const pending = first.__interrupt__?.[0]?.value as ViewportInterruptValue;
console.log(`interrupted: ${pending.name}, ${pending.viewport.reason}`);
// interrupted: issue_refund, Refunds over $50 need a support lead
// #endregion
assert.deepEqual(refunded, [], "nothing runs before a human approves");
assert.equal(pending.tool_call_id, "call_1");
assert.deepEqual(pending.args, { order_id: "A-1002", amount: 900 });
assert.equal(slackCalls[0], "https://slack.com/api/chat.postMessage");

// #region resume
// When the approval is decided anywhere (Slack, the CLI, gate.respond), resume the right thread.
const resumed = new Promise((resolve, reject) => {
  gate.onDecided(resumer(agent, { onResumed: resolve, onError: reject }));
});

// The lead presses Approve on the Slack card. Slack signs the callback (simulated here by slackRequest).
const handler = gate.webhooks({ basePath: "/hitl" });
const click = await slackRequest({
  signingSecret: SLACK_SIGNING_SECRET,
  approvalId: pending.viewport.approval_id,
  digest: pending.viewport.action_digest,
  approver: "support-leads", // the card was sent for this approver; the click counts only for it
  userId: "ULEAD",
  now: clock.now(),
});
await handler(click);

const final = (await resumed) as Awaited<ReturnType<typeof agent.invoke>>;
console.log(`agent: ${final.messages.at(-1)?.content}`); // agent: Your refund of $900 is on its way.
// #endregion
assert.deepEqual(refunded, [{ order_id: "A-1002", amount: 900 }], "the refund ran exactly once");
const toolMessage = final.messages.find((m) => ToolMessage.isInstance(m));
assert.equal(toolMessage?.content, "Refunded $900 on A-1002");
assert.equal(final.messages.at(-1)?.content, "Your refund of $900 is on its way.");
const approval = await gate.get(pending.viewport.approval_id);
assert.equal(approval?.decided_by, "slack:ULEAD");
assert.ok(approval?.consumed_at);

console.log("langgraph: ok");
