// The Vercel AI SDK behind a gate. approval() returns the tools and a call-level toolApproval: allowed calls run,
// denied ones return the reason to the model, and asks end the call with a tool-approval-request. After a human
// approves, responses() adds the store's decision to the messages and the next call runs the tool once.
// No key: MockLanguageModelV4 replays a tool call, then text. (TypeScript only; the Python counterpart for a
// model-agnostic toolkit is examples/python/pydantic-ai.)
import assert from "node:assert/strict";
import { type ApprovalRequest, approve, type Channel, Gate } from "@viewportai/hitl";
import { approval, responses } from "@viewportai/hitl/ai-sdk";
import { FakeClock } from "@viewportai/hitl/testing";
import { generateText, type ModelMessage, tool } from "ai";
import { MockLanguageModelV4 } from "ai/test";
import { z } from "zod";

type Step = Awaited<ReturnType<MockLanguageModelV4["doGenerate"]>>;
const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};
const refundCall: Step = {
  content: [
    {
      type: "tool-call",
      toolCallId: "call_1",
      toolName: "issue_refund",
      input: JSON.stringify({ order_id: "A-1002", amount: 900 }),
    },
  ],
  finishReason: { unified: "tool-calls", raw: "tool_calls" },
  usage,
  warnings: [],
};
const answer: Step = {
  content: [{ type: "text", text: "Refund sent." }],
  finishReason: { unified: "stop", raw: "stop" },
  usage,
  warnings: [],
};

const requests: ApprovalRequest[] = [];
const desk: Channel = {
  name: "desk",
  async deliver(request) {
    requests.push(request);
    return {};
  },
};
const refunded: unknown[] = [];

// #region setup
const gate = new Gate(
  {
    approvers: { finance: { channel: "desk", members: ["desk:dana"] } },
    rules: {
      refunds: { allow: "issue_refund" },
      "large-refunds": {
        ask: "issue_refund",
        when: { args: { amount: { gt: 50 } } },
        approver: "finance",
        reason: "Refunds over $50 need finance",
      },
    },
  },
  { channels: [desk], clock: new FakeClock("2026-11-25T10:00:00Z") },
);

const issue_refund = tool({
  description: "Refund an order",
  inputSchema: z.object({ order_id: z.string(), amount: z.number() }),
  execute: async ({ order_id, amount }) => {
    refunded.push({ order_id, amount });
    return `Refunded $${amount} on ${order_id}`;
  },
});

// Tool call ids come from the client, so approvals are scoped to the conversation (or user) they belong to.
const gated = approval(gate, { issue_refund }, { scope: "conversation-42" }); // { tools, toolApproval }
// #endregion

// #region first-call
const messages: ModelMessage[] = [{ role: "user", content: "Refund A-1002, it arrived broken" }];
const first = await generateText({ model: new MockLanguageModelV4({ doGenerate: [refundCall] }), messages, ...gated });
messages.push(...first.response.messages); // ends with a tool-approval-request part
// #endregion
assert.deepEqual(refunded, []);
assert.equal(requests.length, 1);

// #region next-call
await gate.respond(requests[0]?.approval_id as string, approve({ by: "desk:dana" })); // from any channel

const next = await responses(gate, messages, gated); // adds tool-approval-response parts from the store
const second = await generateText({
  model: new MockLanguageModelV4({ doGenerate: [answer] }),
  messages: next,
  ...gated,
});
console.log(`agent: ${second.text}`); // agent: Refund sent.
// #endregion
assert.equal(second.text, "Refund sent.");
assert.deepEqual(refunded, [{ order_id: "A-1002", amount: 900 }]);
const record = await gate.get(requests[0]?.approval_id as string);
assert.ok(record?.consumed_at, "single use");

console.log("ai-sdk: ok");
