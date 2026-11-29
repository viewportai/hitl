// The Claude Agent SDK behind a gate. hooks() is a PreToolUse hook; tools() wraps your SDK MCP tool handlers so the
// args that run are the args that were approved. With no model and no CLI, this example calls the hook callbacks and
// the handler exactly as the SDK would, in the order it would.
import assert from "node:assert/strict";
import { createSdkMcpServer, type Options, type PreToolUseHookInput, tool } from "@anthropic-ai/claude-agent-sdk";
import { type ApprovalRequest, approve, type Channel, Gate } from "@viewportai/hitl";
import { hooks, tools } from "@viewportai/hitl/claude-agent-sdk";
import { FakeClock } from "@viewportai/hitl/testing";
import { z } from "zod";

const requests: ApprovalRequest[] = [];
const desk: Channel = {
  name: "desk",
  async deliver(request) {
    requests.push(request);
    return {};
  },
};
const refunded: unknown[] = [];

// #region options
const gate = new Gate(
  {
    approvers: { finance: { channel: "desk", members: ["desk:dana"] } },
    rules: {
      refunds: { allow: "mcp__payments__issue_refund" },
      "large-refunds": {
        ask: "mcp__payments__issue_refund",
        when: { args: { amount: { gt: 50 } } },
        approver: "finance",
        reason: "Refunds over $50 need finance",
      },
    },
  },
  { channels: [desk], clock: new FakeClock("2026-11-25T10:00:00Z") },
);

const issueRefund = tool(
  "issue_refund",
  "Refund an order",
  { order_id: z.string(), amount: z.number() },
  async ({ order_id, amount }) => {
    refunded.push({ order_id, amount });
    return { content: [{ type: "text", text: `Refunded $${amount} on ${order_id}` }] };
  },
);
const gatedTools = tools(gate, [issueRefund], { server: "payments" }); // verify and consume right before running
const payments = createSdkMcpServer({ name: "payments", tools: gatedTools });

const options: Options = {
  mcpServers: { payments },
  hooks: hooks(gate, { only: "mcp__payments__*" }), // Read, Bash and friends stay under Claude's own permissions
};
// pass `options` to query({ prompt, options }) as usual
// #endregion

// What the SDK does for one tool call: PreToolUse hook, then (if allowed) the MCP handler with updatedInput.
const [matcher] = options.hooks?.PreToolUse ?? [];
const [preToolUse] = matcher?.hooks ?? [];
assert.ok(preToolUse);
const handler = gatedTools[0]?.handler as typeof issueRefund.handler;
const call = (toolUseId: string, input: Record<string, unknown>): PreToolUseHookInput => ({
  hook_event_name: "PreToolUse",
  session_id: "session-1",
  transcript_path: "/work/transcript.jsonl",
  cwd: "/work",
  permission_mode: "default",
  tool_name: "mcp__payments__issue_refund",
  tool_input: input,
  tool_use_id: toolUseId,
});
type PreToolUseOutput = { hookSpecificOutput?: { permissionDecision?: string; updatedInput?: unknown } };

// #region hook
const input = call("toolu_01", { order_id: "A-1002", amount: 900 });
const decision = preToolUse(input, input.tool_use_id, { signal: AbortSignal.timeout(60_000) }); // the hook waits

await until(() => requests.length === 1); // finance got the request
await gate.respond(requests[0]?.approval_id as string, approve({ by: "desk:dana", digest: requests[0]?.digest }));

const out = ((await decision) as PreToolUseOutput).hookSpecificOutput;
console.log(`hook decision: ${out?.permissionDecision}, input ${JSON.stringify(out?.updatedInput)}`);
// hook decision: allow, input {"amount":900,"order_id":"A-1002"}
// #endregion
assert.equal(out?.permissionDecision, "allow");

// #region handler
// The SDK runs the MCP tool with updatedInput; the wrapper checks it is the approved call and consumes the approval.
const result = await handler(out?.updatedInput as { order_id: string; amount: number }, {});
console.log(`tool ran: ${(result.content[0] as { text: string }).text}`); // tool ran: Refunded $900 on A-1002

// Args changed between the hook and the handler are refused, and the refund never runs.
const swapped = await handler({ order_id: "A-1002", amount: 9000 }, {});
console.log(`swapped args: ${(swapped.content[0] as { text: string }).text}`);
// swapped args: Not approved: the call differs from what was approved
// #endregion
assert.deepEqual(refunded, [{ order_id: "A-1002", amount: 900 }]);
assert.equal(swapped.isError, true);
const approval = await gate.get(requests[0]?.approval_id as string);
assert.ok(approval?.consumed_at, "single use");

// A small refund is allowed by policy without asking anyone.
const small = call("toolu_02", { order_id: "A-1001", amount: 20 });
const smallOut = (
  (await preToolUse(small, small.tool_use_id, { signal: AbortSignal.timeout(1000) })) as PreToolUseOutput
).hookSpecificOutput;
assert.equal(smallOut?.permissionDecision, "allow");
assert.equal(requests.length, 1);

// Tools outside `only` are left to Claude: the hook returns no decision for them.
const bash = { ...call("toolu_03", {}), tool_name: "Bash", tool_input: { command: "ls" } };
assert.deepEqual(await preToolUse(bash, bash.tool_use_id, { signal: AbortSignal.timeout(1000) }), {});

console.log("claude-agent-sdk: ok");

async function until(cond: () => boolean): Promise<void> {
  for (let i = 0; i < 1000 && !cond(); i++) await new Promise((r) => setImmediate(r));
  assert.ok(cond(), "condition never became true");
}
