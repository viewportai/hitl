# Viewport HITL

[![ci](https://github.com/viewportai/hitl/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/viewportai/hitl/actions/workflows/ci.yml)

Human approval and policy gates in front of an agent's side effects, for teams shipping agents in TypeScript or
Python.

## What it does

You write in YAML what an agent may do alone, what needs a person, and what it may never do. The gate enforces it at
the tool boundary, asks the right people (Slack, a signed webhook, the terminal, Viewport Console or your own
channel), binds each answer to the exact arguments that were approved, and writes a hash-chained receipt for every
step. Errors, store failures and missing approvers deny; an unanswered approval denies by default.

Save the policy as `policies/refunds.yaml`:

```yaml
# policies/refunds.yaml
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

Python, saved as `quickstart.py` next to the `policies/` folder:

<!-- include: examples/python/quickstart/main.py#quickstart -->
```python
from pathlib import Path

from viewportai import hitl

gate = hitl.Gate(Path(__file__).parent / "policies" / "refunds.yaml")


@gate
def issue_refund(order_id: str, amount: float) -> str:
    return f"Refunded ${amount:g} on {order_id}"


print(issue_refund("A-1001", 20))  # policy allows it: runs now

try:
    print(issue_refund("A-1002", 900))  # asks you in the terminal first
except hitl.ActionDenied as denied:
    print(denied.status, denied.message)  # your "no", or no terminal to ask: denied
```


TypeScript, saved as `quickstart.ts` next to the `policies/` folder:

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

These are the repo's own quickstart files (`examples/*/quickstart/main.*`), so the commands in
[Getting started](#getting-started-in-5-minutes) run exactly this code. To run your own copy, install the packages as
in [Install](#install), then make a new folder with the policy above saved as `policies/refunds.yaml`:

```sh
mkdir my-gate && cd my-gate                          # save policies/refunds.yaml and quickstart.py / .ts here
pip install viewport-hitl && python quickstart.py
npm init -y && npm pkg set type=module && npm install @viewportai/hitl   # TypeScript
node --experimental-strip-types --no-warnings quickstart.ts
```

Output of both, run with no terminal attached (as in CI). On a terminal, the $900 refund asks you to approve it
first:

<!-- output: examples/python/quickstart/main.py examples/ts/quickstart/main.ts -->
```text
Refunded $20 on A-1001
denied No approver or channel is available for "default"
```

The $20 refund matches the `allow` rule and runs. The $900 refund matches the `ask` rule, which goes to the
`default` approver (the terminal); with no terminal attached there is nobody to ask, so the gate fails closed. The
repo's example files then check their own outcome and print `quickstart: ok`.

On a terminal, the same run asks you first. Here one $900 refund is approved and the next is denied with a reason,
which the agent receives:

![The quickstart in a terminal: the $900 refund shows an approval box with the reason, rule and arguments; answering a approves it and the refund runs; on the next run, answering d with a reason denies it](docs/assets/terminal-approval.gif)

The same approval can go to Slack, a signed webhook or Viewport Console instead, where the card shows the policy
reason and the arguments with secrets redacted:

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/console-approval-card-dark.png"><img alt="An issue_refund approval in Viewport Console: amount 900, a redacted card, the policy reason, Approve and Deny" src="docs/assets/console-approval-card-light.png"></picture>

## Install

```sh
npm install @viewportai/hitl        # or: pnpm add @viewportai/hitl
pip install viewport-hitl           # or: uv add viewport-hitl
```

Runtime: Node 22 or later for TypeScript, Python 3.11 or later for Python.

Run a TypeScript file with `npx tsx file.mts` (or `node file.mts` on Node 22.18 or later, which strips types itself).
Both packages install a `viewport-hitl` command: try `npx -p @viewportai/hitl viewport-hitl --help`. The runnable
TypeScript quickstart, with its policy file, is in the [npm README](https://github.com/viewportai/hitl/blob/main/ts/README.md#quickstart).

### From source

To run the repo's examples or work on HITL itself, build from a clone next to a `core` checkout. Building from source
needs Node 22.18 or later (the build tooling needs it). On Node 25 and later corepack is not bundled; `make` falls
back to a pinned corepack from npm automatically (or run `npm install -g corepack` first).

```sh
mkdir viewport && cd viewport
git clone https://github.com/viewportai/core.git
git -C core checkout ed0dabc   # the core version hitl 0.1.0 is tested against
git clone https://github.com/viewportai/hitl.git
(cd core && make setup-ts build-ts)
cd hitl && make setup build-ts
```

The packages under `examples/` depend on `@viewportai/hitl` with `workspace:*`, which links this checkout. To copy an
example out of the repo, change that to `^0.1.0`.

The Python import is `from viewportai import hitl`; prerequisites and a lighter Python-only path are in the next
section.

Python extras add optional pieces: `slack`, `postgres`, `sign` (Ed25519 for the Viewport Console channel), `otel`,
and one per framework (`langgraph`, `claude-agent-sdk`, `openai-agents`, `pydantic-ai`). In TypeScript the same
pieces are subpath imports (`@viewportai/hitl/slack`, `@viewportai/hitl/langgraph`, ...) with the frameworks as
optional peer dependencies.

## Getting started in 5 minutes

To run the examples from a clone (see [From source](#from-source)), you need:

- [uv](https://docs.astral.sh/uv/) (it installs Python 3.11+ for you if needed), git and make (on macOS:
  `xcode-select --install`).
- For TypeScript: Node 22.18 or later to build from source (the build tooling needs it; the runtime needs Node 22),
  with corepack. On Node 25 and later corepack is not bundled; `make` falls back to a pinned corepack from npm
  automatically (or run `npm install -g corepack` first).
- No API keys.

HITL builds against a `core` checkout next to it:

```sh
mkdir viewport && cd viewport
git clone https://github.com/viewportai/core.git
git -C core checkout ed0dabc   # the core version hitl 0.1.0 is tested against
git clone https://github.com/viewportai/hitl.git
cd hitl
```

**Python only** (about 11 MB of dependencies):

```sh
uv run --no-dev --project python python examples/python/quickstart/main.py
```

**Both languages** (the full development setup, about 1.6 GB, because it installs every framework SDK the adapter
tests run against):

```sh
(cd ../core && make setup-ts build-ts)    # build @viewportai/core for TypeScript
make setup build-ts                       # pnpm install, uv sync, build @viewportai/hitl

uv run --project python python examples/python/quickstart/main.py
(cd examples/ts/quickstart && node --experimental-strip-types --no-warnings main.ts)
```

`--experimental-strip-types` runs TypeScript directly on Node 22.6+ (Node 22.18+ needs no flag); `--no-warnings`
hides Node's experimental-feature notice. With no terminal attached, each command prints the output above, then
`quickstart: ok`. On a terminal, the $900 refund asks you first: answer `a` to approve or `d` to deny, then press
Enter at the optional reason prompt.

Then run every example in both languages, or the full gate:

```sh
make examples     # 28 examples, TypeScript and Python, no keys
make check        # lint, strict types, tests, conformance, build, examples, docs
```

**Troubleshooting.** A build or corepack error on an older Node: upgrade to Node 22.18 or later.

## Use cases

Each links a tested example in both languages. Run any of them with
`uv run --project python python examples/python/<name>/main.py` or
`(cd examples/ts/<name> && node --experimental-strip-types --no-warnings main.ts)` after the setup above.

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
- The design: concepts, policy spec, approval lifecycle, security model and scope in [DESIGN.md](./DESIGN.md).

## Status

v0.1.0, released 2026-11-29 on npm and PyPI; see CHANGELOG for known limits.

| Area | Status |
|---|---|
| Policy engine (rules, limits, risk, tenant overlays, invariants) | Built |
| Approvals, grants, edits, receipts, CLI | Built |
| Stores: memory, SQLite, Postgres | Built |
| Channels: terminal, Slack, webhook, signed links, Viewport Console | Built |
| Adapters: LangGraph, Claude Agent SDK, OpenAI Agents SDK, Vercel AI SDK (TS), Pydantic AI (Python) | Built |
| Durable execution and multi-tenancy | Built |
| Mastra adapter, Redis store, timed escalation, approval web page, signed receipt checkpoints | Planned |

## License

Apache-2.0. See [LICENSE](./LICENSE).
