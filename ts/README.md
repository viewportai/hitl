# @viewportai/hitl

Human approval and policy gates in front of an agent's side effects: YAML policy, approvers on Slack, webhooks, the
terminal or Viewport Console, answers bound to the exact arguments, and hash-chained receipts.

Not yet on npm or PyPI; the first release is planned for December 2026.

I started Viewport in early 2026. These packages are the v0.1 rebuild: small, composable pieces for agents that act, shaped by what I learned leading an agent platform in production.

## Install from source

Clone [viewportai/hitl](https://github.com/viewportai/hitl) next to [viewportai/core](https://github.com/viewportai/core),
then run `make setup` in the hitl checkout. Requires Node 22 or newer. The SQLite store uses `better-sqlite3`, or
Node's built-in `node:sqlite` driver on Node 22.13 or newer.

## Quickstart

With `policies/refunds.yaml` asking a human for refunds over $50:

<!-- include: examples/ts/quickstart/main.ts#quickstart -->
```ts
import { ActionDenied, Gate } from "@viewportai/hitl";
import { fakeApprovals } from "@viewportai/hitl/testing";

const gate = new Gate(`${import.meta.dirname}/policies/refunds.yaml`);

const issueRefund = gate.tool({
  name: "issue_refund",
  input_schema: {
    type: "object",
    properties: { order_id: { type: "string" }, amount: { type: "number" } },
    required: ["order_id", "amount"],
  },
  execute: async ({ order_id, amount }) => `Refunded $${amount} on ${order_id}`,
});

console.log(await issueRefund({ order_id: "A-1001", amount: 20 })); // policy allows it: runs now
```

<!-- include: examples/ts/quickstart/main.ts#ask -->
```ts
try {
  console.log(await issueRefund({ order_id: "A-1002", amount: 900 })); // asks you in the terminal first
} catch (e) {
  if (!(e instanceof ActionDenied)) throw e;
  console.log(e.status, e.message); // your "no", or no terminal to ask: denied
}
```

## Learn more

The [repository README](https://github.com/viewportai/hitl#readme) covers the policy format, channels, framework
adapters (AI SDK, OpenAI Agents, Claude Agent SDK, LangGraph) and durable execution; the
[docs](https://github.com/viewportai/hitl/tree/main/docs) go deeper.
