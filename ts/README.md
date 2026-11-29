# @viewportai/hitl

Human approval and policy gates in front of an agent's side effects: YAML policy, approvers on Slack, webhooks, the
terminal or Viewport Console, answers bound to the exact arguments, and hash-chained receipts.


## Install

```sh
npm install @viewportai/hitl        # or: pnpm add @viewportai/hitl
```

Runtime: Node 22 or later. The SQLite store uses Node's built-in `node:sqlite`; install `better-sqlite3` (13 or newer
on Node 26) and pass `driver: "better-sqlite3"` to use it instead. To build from source, see
https://github.com/viewportai/hitl#from-source.

## Quickstart

Runs with no API key. In an empty folder:

```sh
npm init -y && npm pkg set type=module && npm install @viewportai/hitl
mkdir policies
```

Save the policy as `policies/refunds.yaml`. It allows refunds, denies negative ones and asks a human for refunds over $50:

```yaml
rules:
  refunds: { allow: issue_refund }
  negative-refunds:
    deny: issue_refund
    when: { args: { amount: { lt: 0 } } }
    reason: A refund amount cannot be negative
  large-refunds:
    ask: issue_refund
    when: { args: { amount: { gt: 50 } } }
    reason: Refunds over $50 need a human
```

Save the program as `quickstart.mts`:

<!-- include: examples/ts/quickstart/main.ts#quickstart -->
```ts
import { ActionDenied, Gate } from "@viewportai/hitl";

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

try {
  console.log(await issueRefund({ order_id: "A-1002", amount: 900 })); // asks you in the terminal first
} catch (e) {
  if (!(e instanceof ActionDenied)) throw e;
  console.log(e.status, e.message); // your "no", or no terminal to ask: denied
}
```

Run it with `npx tsx quickstart.mts` (or `node quickstart.mts` on Node 22.18 or later, which strips types itself). With
no terminal attached it prints:

```text
Refunded $20 on A-1001
denied No approver or channel is available for "default"
```

On a terminal, the $900 refund asks you first: answer `a` to approve or `d` to deny.

## CLI

The package installs a `viewport-hitl` command that checks policies, explains decisions, runs policy tests and verifies
receipts. Try it without installing: `npx -p @viewportai/hitl viewport-hitl --help`, for example
`npx -p @viewportai/hitl viewport-hitl check policies`.

## Learn more

The [repository README](https://github.com/viewportai/hitl#readme) covers the policy format, channels, framework
adapters (AI SDK, OpenAI Agents, Claude Agent SDK, LangGraph) and durable execution; the
[docs](https://github.com/viewportai/hitl/tree/main/docs) go deeper.
