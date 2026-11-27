// The OpenAI Agents SDK behind a gate, in suspend mode: the run stops at the approval, its RunState is saved as a
// string (in your database), and after a human approves, a later process resumes it and the refund runs once.
// No key: a scripted Model returns the tool call, then the answer.
import assert from "node:assert/strict";
import {
  Agent,
  type Model,
  type ModelRequest,
  type ModelResponse,
  setTracingDisabled,
  tool,
  Usage,
} from "@openai/agents";
import { type ApprovalRequest, approve, type Channel, Gate } from "@viewportai/hitl";
import { isSuspended, resume, run, tools } from "@viewportai/hitl/openai-agents";
import { FakeClock } from "@viewportai/hitl/testing";
import { z } from "zod";

setTracingDisabled(true);

/** A scripted Model: a function call to issue_refund, then a text answer. */
class ScriptedModel implements Model {
  private step = 0;
  async getResponse(_request: ModelRequest): Promise<ModelResponse> {
    const output: ModelResponse["output"] =
      this.step++ === 0
        ? [
            {
              type: "function_call",
              callId: "call_1",
              name: "issue_refund",
              arguments: JSON.stringify({ order_id: "A-1002", amount: 900 }),
              status: "completed",
            },
          ]
        : [
            {
              type: "message",
              role: "assistant",
              status: "completed",
              content: [{ type: "output_text", text: "Refund sent." }],
            },
          ];
    return { usage: new Usage(), output, responseId: `resp_${this.step}` };
  }
  // biome-ignore lint/correctness/useYield: this example does not stream
  async *getStreamedResponse(): AsyncIterable<never> {
    throw new Error("not used");
  }
}

const requests: ApprovalRequest[] = [];
const desk: Channel = {
  name: "desk",
  async deliver(request) {
    requests.push(request);
    return {};
  },
};
const refunded: unknown[] = [];

// #region agent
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

const issueRefund = tool({
  name: "issue_refund",
  description: "Refund an order",
  parameters: z.object({ order_id: z.string(), amount: z.number() }),
  execute: async ({ order_id, amount }) => {
    refunded.push({ order_id, amount });
    return `Refunded $${amount} on ${order_id}`;
  },
});

// Call ids come from the model's client, so approvals are scoped to the conversation (or user) they belong to.
const SCOPE = "conversation-42";
const agent = new Agent({
  name: "support",
  model: new ScriptedModel(),
  tools: tools(gate, [issueRefund], { scope: SCOPE }),
});
// #endregion

// #region suspend
const paused = await run(agent, "Refund A-1002, it arrived broken", { gate, wait: false, scope: SCOPE });
assert.ok(isSuspended(paused));
const saved = paused.state.toString(); // persist this with paused.approvals[0].id
// #endregion
assert.deepEqual(
  paused.approvals.map((a) => a.status),
  ["pending"],
);
assert.deepEqual(refunded, []);

// #region resume
// Later, after finance approved (Slack, the CLI, or gate.respond), any process resumes the run.
await gate.respond(requests[0]?.approval_id as string, approve({ by: "desk:dana" }));

const done = await resume(agent, saved, { gate, wait: false, scope: SCOPE }); // re-checks every approval in the store
if (isSuspended(done) || !("finalOutput" in done)) throw new Error("still waiting for approval");
console.log(`agent: ${done.finalOutput}`); // agent: Refund sent.
// #endregion
assert.equal(done.finalOutput, "Refund sent.");
assert.deepEqual(refunded, [{ order_id: "A-1002", amount: 900 }]);

// The saved state is untrusted input: resuming it again cannot run the refund twice.
const replay = await resume(agent, saved, { gate, wait: false, scope: SCOPE });
assert.ok(!isSuspended(replay));
assert.equal(refunded.length, 1);

console.log("openai-agents: ok");
