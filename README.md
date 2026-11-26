# Viewport HITL

Human approval and policy gates before agent side effects, for Python and TypeScript.

**Status: In development.** Nothing is published yet: the install lines below work once the first release ships.
Until then, build from this repository (`make setup build`).

You declare in YAML what an agent may do alone, what needs a person, and what it may never do. The gate enforces it
at the tool boundary, asks the right people through the right channel (Slack, a signed webhook, the terminal, your
own), keeps the request durable while it waits, binds the answer to the exact arguments that were approved, and
writes a hash-chained receipt for every step. Everything fails closed.

```sh
pip install viewport-hitl          # Python 3.11+, import: from viewportai import hitl
npm install @viewportai/hitl       # Node 22+
```

Python extras: `slack`, `postgres`, `sign` (Ed25519 for the Viewport Console channel), `otel`, and one per
framework (`langgraph`, `claude-agent-sdk`, `openai-agents`, `pydantic-ai`), e.g. `pip install "viewport-hitl[sign]"`.

## 30-second quickstart

```yaml
# policies/refunds.yaml
rules:
  refunds: { allow: issue_refund }
  large-refunds:
    ask: issue_refund
    when: { args: { amount: { gt: 50 } } }
    reason: Refunds over $50 need a human
```

### Python

<!-- include: examples/python/quickstart/main.py#quickstart -->
```python
from viewportai import hitl

gate = hitl.Gate("policies/refunds.yaml")


@gate
def issue_refund(order_id: str, amount: float) -> str:
    return f"Refunded ${amount:g} on {order_id}"


issue_refund("A-1001", 20)  # policy allows it: runs now
```

The $900 refund asks you in the terminal. With no terminal and no channel configured, the ask fails closed:

<!-- include: examples/python/quickstart/main.py#ask -->
```python
try:
    issue_refund("A-1002", 900)  # asks you in the terminal first
except hitl.ActionDenied as denied:
    print(denied.status, denied.message)  # your "no", or no terminal to ask: denied
```

### TypeScript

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

await issueRefund({ order_id: "A-1001", amount: 20 }); // policy allows it: runs now
```

<!-- include: examples/ts/quickstart/main.ts#ask -->
```ts
try {
  await issueRefund({ order_id: "A-1002", amount: 900 }); // asks you in the terminal first
} catch (e) {
  if (!(e instanceof ActionDenied)) throw e;
  console.log(e.status, e.message); // your "no", or no terminal to ask: denied
}
```

These blocks are copied from [`examples/*/quickstart`](./examples), which `make examples` runs with no API keys;
`make docs` fails if they drift.

## Any agent stack

Each adapter uses the framework's own pause and resume, and checks the approved arguments again right before the
tool runs.

| Stack | Python | TypeScript | Guide |
|---|---|---|---|
| LangGraph / LangChain v1 | `hitl.langgraph.middleware(gate)` | `middleware(gate)` from `@viewportai/hitl/langgraph` | [docs](./docs/guides/langgraph.mdx) |
| Claude Agent SDK | `hitl.claude_agent_sdk.hooks(gate)` | `hooks(gate)` from `@viewportai/hitl/claude-agent-sdk` | [docs](./docs/guides/claude-agent-sdk.mdx) |
| OpenAI Agents SDK | `hitl.openai_agents.tools(gate, [...], scope=...)` | `tools(gate, [...], { scope })` from `@viewportai/hitl/openai-agents` | [docs](./docs/guides/openai-agents.mdx) |
| Vercel AI SDK | | `approval(gate, tools, { scope })` from `@viewportai/hitl/ai-sdk` | [docs](./docs/guides/ai-sdk.mdx) |
| Pydantic AI | `hitl.pydantic_ai.toolset(gate, [...], scope=...)` | | [docs](./docs/guides/pydantic-ai.mdx) |
| Any loop | `@gate`, `gate.authorize(action)` | `gate.tool({...})`, `gate.authorize(action)` | [docs](./docs/concepts/approvals.mdx) |

## Examples

Every example runs end to end with no keys (fakes and a `FakeClock`), in both languages, and asserts its own
outcome:

| Example | Shows |
|---|---|
| [quickstart](./examples/python/quickstart/main.py) | The 30-second gate, failing closed with no approver |
| [refund-threshold](./examples/python/refund-threshold/main.py) | Refunds over $50 wait for a person; receipts verified in code and with the CLI |
| [marketing-send](./examples/python/marketing-send/main.py) | Slack and a signed webhook must both approve; a forged answer is rejected |
| [approval-expires](./examples/python/approval-expires/main.py) | A 4 hour approval expires on a fake clock, in wait and suspend mode |
| [grants-and-edits](./examples/python/grants-and-edits/main.py) | An approver edits the args and grants "always allow"; a deny rule still wins |
| [invariants](./examples/python/invariants/main.py) | One charge per booking, no text without consent |
| [durable-settle](./examples/python/durable-settle/main.py) | A step crashes and recovers in another process; settled once, counted once |
| [multi-tenant](./examples/python/multi-tenant/main.py) | Two tenants, two policies, two receipt chains that verify alone |
| [console-review](./examples/python/console-review/main.py) | Viewport Console: Ed25519-signed reviews, a forged one refused, redacted edits, status pulled both ways |
| [rbac-reviewer](./examples/python/rbac-reviewer/main.py) | Your app decides who may approve (`members: { permission }`); self-approval refused; events in a trace |
| [langgraph](./examples/python/langgraph/main.py), [claude-agent-sdk](./examples/python/claude-agent-sdk/main.py), [openai-agents](./examples/python/openai-agents/main.py), [pydantic-ai](./examples/python/pydantic-ai/main.py), [ai-sdk](./examples/ts/ai-sdk/main.ts) | An agent behind the gate |

TypeScript versions live under [`examples/ts`](./examples/ts).

## Documentation

[Quickstart](./docs/quickstart.mdx) · [Concepts](./docs/concepts/actions-and-policies.mdx) ·
[Durable execution](./docs/concepts/durable-execution.mdx) · [Tenants](./docs/concepts/tenants.mdx) ·
[Guides](./docs/guides/langgraph.mdx) · [Reference](./docs/reference/gate-api.mdx) · CLI:
`viewport-hitl` (Python) and `npx @viewportai/hitl` (TypeScript), see [CLI](./docs/reference/cli.mdx).

## Development

```sh
make setup      # pnpm install and uv sync
make check      # lint, types, tests, conformance, build, examples, docs
```

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md). Questions: hello@getviewport.com.

## License

Apache-2.0. See [LICENSE](./LICENSE).
