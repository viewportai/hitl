# Viewport HITL

[![ci](https://github.com/viewportai/hitl/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/viewportai/hitl/actions/workflows/ci.yml)

Human approval and policy gates in front of an agent's side effects, for teams shipping agents in TypeScript or
Python.

## What it does

You write in YAML what an agent may do alone, what needs a person, and what it may never do. The gate enforces it at
the tool boundary, asks the right people (Slack, a signed webhook, the terminal, Viewport Console or your own
channel), binds each answer to the exact arguments that were approved, and writes a hash-chained receipt for every
step. Errors, timeouts and missing approvers all deny.

```yaml
# policies/refunds.yaml
rules:
  refunds: { allow: issue_refund }
  large-refunds:
    ask: issue_refund
    when: { args: { amount: { gt: 50 } } }
    reason: Refunds over $50 need a human
```

Python:

<!-- include: examples/python/quickstart/main.py#quickstart -->
```python
from viewportai import hitl

gate = hitl.Gate("policies/refunds.yaml")


@gate
def issue_refund(order_id: str, amount: float) -> str:
    return f"Refunded ${amount:g} on {order_id}"


print(issue_refund("A-1001", 20))  # policy allows it: runs now
```

<!-- include: examples/python/quickstart/main.py#ask -->
```python
try:
    print(issue_refund("A-1002", 900))  # asks you in the terminal first
except hitl.ActionDenied as denied:
    print(denied.status, denied.message)  # your "no", or no terminal to ask: denied
```

TypeScript:

<!-- include: examples/ts/quickstart/main.ts#quickstart -->
```ts
import { ActionDenied, Gate } from "@viewportai/hitl";

const gate = new Gate("policies/refunds.yaml");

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

Output of both, run with no terminal attached (as in CI). On a terminal, the $900 refund asks you to approve it
first:

<!-- output: examples/python/quickstart/main.py examples/ts/quickstart/main.ts -->
```text
Refunded $20 on A-1001
denied No approver or channel is available for "default"
quickstart: ok
```

The small refund runs. The large one needs a person, and with nobody to ask, the gate fails closed.

## Install

Not yet on npm or PyPI; the first release lands December 11, 2026. Until then, install from source (next section).
Once published:

```sh
npm install @viewportai/hitl       # Node 22+
pip install viewport-hitl          # Python 3.11+, import: from viewportai import hitl
```

Python extras add optional pieces: `slack`, `postgres`, `sign` (Ed25519 for the Viewport Console channel), `otel`,
and one per framework (`langgraph`, `claude-agent-sdk`, `openai-agents`, `pydantic-ai`). In TypeScript the same
pieces are subpath imports (`@viewportai/hitl/slack`, `@viewportai/hitl/langgraph`, ...) with the frameworks as
optional peer dependencies.

## Getting started in 5 minutes

You need Node 22+ with corepack (for pnpm), Python 3.11+, uv, git and make. No API keys. Until
`@viewportai/core` is published, HITL builds against a `core` checkout next to it:

```sh
mkdir viewport && cd viewport
git clone https://github.com/viewportai/core.git
git clone https://github.com/viewportai/hitl.git
(cd core && make setup-ts build-ts)       # build @viewportai/core for TypeScript
cd hitl
make setup build-ts                       # pnpm install, uv sync, build @viewportai/hitl

uv run --project python python examples/python/quickstart/main.py
(cd examples/ts/quickstart && node --experimental-strip-types main.ts)
```

With no terminal attached, each prints the output above. On a terminal, it first asks you about the $900 refund:
answer `a` to approve or `d` to deny. Then run every example in both languages, or the full gate:

```sh
make examples     # 28 examples, TypeScript and Python, no keys
make check        # lint, strict types, tests, conformance, build, examples, docs
```

## Use cases

- **Refunds over a threshold.** Refunds up to $50 run; larger ones wait for someone on the support desk, and every
  step is verified in the receipt chain: [Python](./examples/python/refund-threshold/main.py),
  [TypeScript](./examples/ts/refund-threshold/main.ts).
- **A campaign send that needs two teams.** Marketing approves on a Slack card, compliance through a signed webhook;
  a forged answer is rejected: [Python](./examples/python/marketing-send/main.py),
  [TypeScript](./examples/ts/marketing-send/main.ts).
- **An agent framework, paused natively.** A LangGraph agent interrupts at the approval and resumes from its
  checkpointer once a lead clicks Approve on Slack: [Python](./examples/python/langgraph/main.py),
  [TypeScript](./examples/ts/langgraph/main.ts). Claude Agent SDK, OpenAI Agents SDK, Vercel AI SDK and Pydantic AI
  have their own examples in [examples/](./examples).
- **Durable runtimes.** A step crashes after its approval was consumed, recovers in another process with the same
  execution key, and is settled exactly once: [Python](./examples/python/durable-settle/main.py),
  [TypeScript](./examples/ts/durable-settle/main.ts).
- **One worker, many tenants.** Two tenants with their own policies and their own receipt chains that verify alone:
  [Python](./examples/python/multi-tenant/main.py), [TypeScript](./examples/ts/multi-tenant/main.ts).

## How it fits with Viewport

Viewport is a set of open-source packages for building agents that act. HITL is the gate in front of side effects.
It is built on Viewport Core and works without the rest; Evals and Console are its closest siblings.

| Package | What it is | With HITL today |
|---|---|---|
| core | Shared runtime: schemas, Matcher, errors, Tool, clock, event sink | HITL is built on it in both languages |
| evals | Declarative evals for agent trajectories | Same `invariant/v1` document; both packages run core's shared invariant vectors |
| hitl | Human approval and policy gates before side effects | This repository |
| context | Progressive skill and context loading | No integration yet |
| daemon | Run and supervise coding agents on your own machines | No integration yet |
| relay | Connect daemons on many machines to one place | No integration yet |
| console | Self-hostable control plane and dashboard | HITL ships a Console channel, tested against a fake Console |

## Docs

- [docs.getviewport.com](https://docs.getviewport.com), and the HITL section at
  [docs.getviewport.com/hitl](https://docs.getviewport.com/hitl).
- The same pages live in [docs/](./docs): [quickstart](./docs/quickstart.mdx),
  [concepts](./docs/concepts/actions-and-policies.mdx), [guides](./docs/guides/langgraph.mdx),
  [reference](./docs/reference/gate-api.mdx). Every code sample there is pulled from a tested example.
- The design, with every decision and review round: [DESIGN.md](./DESIGN.md).

## Background

Viewport started in early 2026. These packages are the v0.1 rebuild: a set of small, composable primitives for
building agents that act, distilled from patterns the author built while leading an agent platform. Viewport HITL
is one of them, designed to work alone or together with the others.

## Status

v0.1, unreleased.

| Area | Status |
|---|---|
| Policy engine (rules, limits, risk, tenant overlays, invariants) | Built |
| Approvals, grants, edits, receipts, CLI | Built |
| Stores: memory, SQLite, Postgres | Built |
| Channels: terminal, Slack, webhook, signed links, Viewport Console | Built |
| Adapters: LangGraph, Claude Agent SDK, OpenAI Agents SDK, Vercel AI SDK (TS), Pydantic AI (Python) | Built |
| Durable execution and multi-tenancy | Built |
| Presentation review (README, docs, first-run check) | In review |
| Mastra adapter, Redis store, timed escalation, approval web page, signed receipt checkpoints | Planned |

## License

Apache-2.0. See [LICENSE](./LICENSE).
