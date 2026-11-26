# Viewport HITL: design

Status: approved design for v0.1 (M2), in build (see Build status at the end). Owner of this file: HITL package lead.
Binding context: `../FOUNDATIONS.md` v2, `../CLAUDE.md`. HITL depends only on `core` (FOUNDATIONS 3.1).

Viewport HITL puts a policy and, when needed, a human between an agent and its side effects. You declare in YAML
what an agent may do alone, what needs a person, and what it may never do. HITL enforces it at the tool boundary,
asks the right people through the right channel, survives process restarts while it waits, binds every approval
to the exact arguments that were approved, and writes a tamper-evident receipt for all of it. It plugs into each
agent framework's own interrupt and resume mechanism instead of fighting it.

---

## 1. README quickstarts

### 1.1 Python

```python
from viewportai import hitl

gate = hitl.Gate("policies/refunds.yaml")

@gate
def issue_refund(order_id: str, amount: float) -> str:
    return f"Refunded ${amount} on {order_id}"

issue_refund("A-1001", 20)    # policy allows it: runs now
issue_refund("A-1002", 900)   # asks you in the terminal first; raises hitl.ActionDenied on no
```

```yaml
# policies/refunds.yaml
rules:
  refunds: { allow: issue_refund }
  large-refunds:
    ask: issue_refund
    when: { args: { amount: { gt: 50 } } }
    reason: Refunds over $50 need a human
```

The idiom: a broad `allow`, then narrow `ask` and `deny` rules. The most restrictive matching rule wins, so order
never matters and a broad allow can never mask a narrow deny. Anything no rule mentions is denied.

Same gate, any stack. Each adapter is one line and uses the framework's own pause and resume:

```python
agent = create_agent(model, tools, middleware=[hitl.langgraph.middleware(gate)], checkpointer=saver)  # LangGraph
options = ClaudeAgentOptions(hooks=hitl.claude_agent_sdk.hooks(gate, only="mcp__payments__*"))       # Claude Agent SDK
agent = Agent(name="support", tools=hitl.openai_agents.tools(gate, [issue_refund]))                   # OpenAI Agents SDK
```

No YAML yet? Pass the rules inline; it is the same policy document in shorthand:

```python
gate = hitl.Gate({"lookup_*": "allow", "issue_refund": "ask"})
```

### 1.2 TypeScript

```ts
import { Gate } from "@viewportai/hitl";
import { z } from "zod";

const gate = new Gate("policies/refunds.yaml");

const issueRefund = gate.tool({
  name: "issue_refund",
  input_schema: z.object({ order_id: z.string(), amount: z.number() }),
  execute: async ({ order_id, amount }) => `Refunded $${amount} on ${order_id}`,
});

await issueRefund({ order_id: "A-1001", amount: 20 });   // policy allows it: runs now
await issueRefund({ order_id: "A-1002", amount: 900 });  // asks first; throws ActionDenied on no
```

(`input_schema` matches core's `defineTool`; it accepts any Standard Schema such as zod, or plain JSON Schema.)

```ts
import { middleware } from "@viewportai/hitl/langgraph";
import { hooks } from "@viewportai/hitl/claude-agent-sdk";
import { tools } from "@viewportai/hitl/openai-agents";
import { approval } from "@viewportai/hitl/ai-sdk";

createAgent({ model, tools: [issueRefund], middleware: [middleware(gate)], checkpointer });   // LangGraph
query({ prompt, options: { hooks: hooks(gate, { only: "mcp__payments__*" }) } });            // Claude Agent SDK
new Agent({ name: "support", tools: tools(gate, [issueRefund]) });                           // OpenAI Agents SDK
streamText({ model, ...approval(gate, { issueRefund }) });                                   // Vercel AI SDK
```

What the quickstart shows, and what it hides on purpose:
- Zero config. `new Gate()` / `hitl.Gate()` with no argument loads `policies/*.yaml`. Memory store, no receipts
  file, the terminal as the channel when stdin is a TTY. With no TTY and no channel configured, an `ask` fails
  closed: denied with `hitl.no_approver`.
- The gated function keeps its signature and types. It is also a core `Tool` (`issue_refund.tool`), so the same
  object goes into any adapter. Adapters recognize an already gated tool and unwrap it, so a call is never gated
  twice.
- Plain calls raise on denial (the caller asked for a side effect and did not get it). Inside an agent loop the
  adapters return the denial to the model as the tool result instead, so the agent can adapt.
- The adapter picks wait or suspend mode for its framework (section 5). You only pick a store.
- Agent SDKs with built-in tools (Claude's Read, Grep, Bash) need either policy rules for them or `only=` to gate
  just your tools and leave the rest to the SDK's own permissions. `viewport-hitl init --tools` writes a starter
  policy from an agent's tool list.

### 1.3 Production shape (still short)

```python
gate = hitl.Gate(
    store=hitl.sqlite(".viewport/hitl.sqlite"),             # durable pending approvals, limits, grants
    channels=[hitl.slack(token=..., signing_secret=...)],   # referenced by name from YAML
    receipts=".viewport/receipts.jsonl",                    # hash-chained audit log
)                                                           # policies/*.yaml by convention
app.mount("/hitl", gate.webhooks())                         # Slack buttons and signed links land here
```

```ts
const gate = new Gate({
  store: sqlite(".viewport/hitl.sqlite"),
  channels: [slack({ token, signingSecret })],
  receipts: ".viewport/receipts.jsonl",
});
export const POST = gate.webhooks();                        // a Fetch API (Request) => Promise<Response> handler
```

---

## 2. Core concepts

```
 tool call ──► Action ──► Policy ──► Decision ──┬─ allow ─────────────────────────────► execute ─► Receipt
                                                ├─ deny ──────────────────────────────► refuse  ─► Receipt
                                                └─ ask ─► Approval ─► Approver(s) ─► Channel(s)
                                                              │  pending (durable, survives restarts)
                                                              ▼
                                                  approved ─► execute bound args ─► Receipt
                                                  denied | expired | cancelled ─► refuse ─► Receipt
```

| Concept | What it is | Shape (wire keys snake_case) |
|---|---|---|
| **Action** | A proposed side effect under review. Built by the gate or adapter from a tool call | `{ tool, args, call_id?, actor?, resource?, tenant?, context, risk }` |
| **Policy** | One or more YAML documents: named rules (`allow` / `ask` / `deny` a tool pattern, with Matcher conditions and limits), approver routing, a default | `hitl/policy/v1` |
| **Decision** | The pure output of policy evaluation for one Action | `{ effect: allow\|deny\|ask, rules, reason, risk, requirements, digest }` |
| **Approval** | Durable record of a human decision in progress, bound to an action digest | `hitl/approval/v1`, status `pending\|approved\|denied\|expired\|cancelled` |
| **Approver** | Something that resolves an `ask`: a human via a Channel, code, a chain, a quorum | interface `Approver` |
| **Channel** | Transport that shows a request to people and carries answers back | interface `Channel` (CLI, Slack, webhook, web) |
| **Review** | One answer to an Approval, from a person through a Channel or from a code approver | `{ id, answer: approve\|deny\|escalate, by, at, reason?, message?, edited_args?, remember?, digest }` |
| **Grant** | A remembered approval ("allow this for the rest of the session") | `{ tool, match, scope, expires_at }` |
| **Receipt** | One hash-chained audit entry in canonical JSON | `hitl/receipt/v1` |
| **Gate** | The object users hold: policy + approvers + channels + store + receipts + clock. Stateless itself | class `Gate` |

### 2.1 Action

```yaml
tool: issue_refund
args: { order_id: A-1002, amount: 900 }   # user payload, never transformed
call_id: toolu_01...                      # the framework's tool call id when there is one
actor: { id: "user:42", kind: user, roles: [support] }   # who the agent acts for
resource: "order:A-1002"                  # optional, from a per-tool extractor
tenant: acme                              # optional; partitions stores, grants, limits and policy overlays
context: { env: production, thread_id: t-9 }   # free form, from the gate, adapter or call
risk: 30                                  # computed by named scorers, integer 0..100 (section 3.4)
```

The gate freezes `args` the moment the Action is built: it serializes them with RFC 8785 (JCS) canonical JSON,
computes `args_digest = "sha256:" + hex` (core `jcsDigest`), and from then on works only with the frozen copy.

`action_digest` is what approvals bind to. It covers `tool`, `args_digest`, `actor.id`, `resource`, `tenant`,
`call_id` (or a per-invocation nonce when there is none, so two identical legitimate calls never share one
approval) and the **bound context**: the projection of `context` (and `actor`) onto every path any loaded rule
references. A staging approval therefore never matches a production action, while volatile context keys no rule
reads (trace ids, timestamps) do not break idempotency on resume.

### 2.2 Decision

Decision is a value, never an exception. `effect` is the one field that matters to callers; the rest explains it.

```python
decision = await gate.evaluate(hitl.Action(tool="issue_refund", args={"amount": 900}))
decision.effect        # "ask"
decision.rules         # ("large-refunds",)  every rule that produced the winning effect
decision.reason        # "Refunds over $50 need a human"
decision.requirements  # (Requirement(rule="large-refunds", approver="default", quorum=1),)
decision.explain()     # multi-line trace: each rule, matched / not matched / indeterminate and why
```

`gate.evaluate` is async because it loads facts (limit usage, grants) from the store. The engine underneath is
pure and sync: `policy.evaluate(action, facts=Facts(...))` takes the facts as an argument, does no IO, and is what
policy tests, `explain` and conformance vectors call.

### 2.3 Gate API (both languages)

| Method | Does | Returns |
|---|---|---|
| `evaluate(action)` | Policy only. Async: loads facts, then calls the pure `policy.evaluate(action, facts)` | `Decision` |
| `authorize(action, *, wait=...)` | Full lifecycle: evaluate, create or find the Approval, ask approvers, wait or suspend | `Authorization` (value) |
| `respond(approval_id, review)` | Record one answer (from a channel callback, CLI, test). Compare-and-set, idempotent by `review.id` | `RespondResult` (`accepted`, `duplicate`, `conflict`, `not_found`) |
| `cancel(approval_id, reason)` | Cancel a pending approval | `Approval` |
| `get(approval_id)` / `pending(...)` | Read approvals | `Approval` / async iterator |
| `wrap(tool)` | ToolMiddleware: `(Tool) -> Tool` that authorizes then executes with the bound args | `Tool` |
| `__call__` (Py decorator) / `tool({...})` (TS) | Gate a plain function or define a gated core Tool | gated callable + `.tool` |
| `webhooks()` | Inbound handler for every configured channel (Slack, signed links, webhook replies) | ASGI app (Py) / `(Request) => Promise<Response>` (TS) |
| `sweep()` | Expire overdue approvals and advance escalations. Lazy expiry makes it optional | count |
| `reload()` | Reload policies. Pending approvals are re-evaluated against the new policy when consumed (5.2) | `PolicyInfo` |

`Authorization` is what a caller acts on:

```python
auth = await gate.authorize(action)
auth.granted       # True only for allow, or ask that ended approved
auth.status        # "allowed" | "approved" | "denied" | "expired" | "cancelled" | "pending"
auth.args          # the frozen args to execute with (edited args if an approver edited them)
auth.decision      # the policy Decision
auth.approval      # the Approval, when one was needed
auth.message       # what to tell the model on refusal ("Denied by finance: amount looks wrong")
auth.raise_for_status()   # raises ActionDenied / ApprovalPending when not granted
```

`status == "pending"` only happens with `wait=False` (suspend mode, section 5). In wait mode `authorize` returns a
terminal status.

### 2.4 Errors (FOUNDATIONS section 6)

| Error | Code | When |
|---|---|---|
| `PolicyError(SpecError)` | `hitl.policy_invalid` | YAML fails schema or lint-as-error, with file:line:col |
| `ActionDenied(ViewportError)` | `hitl.denied` | A gated call that must stop the tool was not granted: policy deny, human deny, expiry or cancel. Carries `.authorization`; `.status` says which. Named for the action, since policy denials have no approval |
| `ApprovalPending(ViewportError)` | `hitl.approval_pending` | Suspend mode, raised by gated callables so the host can persist and stop. Adapters catch it and translate to the native interrupt |
| `HitlError(ViewportError)` | `hitl.<reason>` | Misuse or broken world: `hitl.store_unavailable`, `hitl.channel_failed`, `hitl.signature_invalid` |

Outcomes stay values everywhere else: `authorize` never raises for denied or expired, `respond` returns
`conflict` instead of raising when someone already decided.

---

## 3. Policy spec v1 (`hitl/policy/v1`)

### 3.1 Full example

```yaml
# yaml-language-server: $schema=https://getviewport.com/schemas/hitl/policy/v1.json
version: 1
default: deny                       # when no rule matches. Optional; defaults to deny

approvers:                          # named routing. Secrets never live here (section 6)
  finance:
    channel: slack
    to: "#finance-approvals"
    members: ["slack:U01ABC", "slack:U02DEF"]   # who may answer. Omitted: anyone the channel authenticates
    timeout: 4h
  account-owner:
    channel: slack
    to: $.context.account_owner     # dynamic routing: a core JSONPath over the Action

risk: [pii-in-args, amount-at-risk] # named scorers registered in code; summed, clamped 0..100

rules:
  lookups: { allow: ["lookup_*", "list_*"] }
  refunds: { allow: issue_refund }

  large-refunds:
    ask: issue_refund
    when: { args: { amount: { gt: 50 } } }
    approver: finance
    reason: Refunds over $50 need finance sign-off

  daily-refund-budget:
    ask: issue_refund
    limit: { sum: $.args.amount, max: 500, per: 24h, by: $.actor.id }
    approver: finance
    reason: Over the $500 per customer daily refund budget

  close-account:
    ask: close_account
    approver: [account-owner, finance]          # both must approve
    edits: true                                 # approvers may change args (4.4)

  no-prod-deletes:
    deny: "delete_*"
    when: { context: { env: production } }
    unless: { actor: { roles: { contains: sre } } }
    reason: Agents never delete in production

  risky:
    deny: "*"
    when: { risk: { gte: 80 } }
    reason: Risk score too high

tests:                              # optional inline policy tests, run by `viewport-hitl test`
  - action: { tool: issue_refund, args: { amount: 20 }, actor: { id: "user:1" } }
    expect: allow
  - action: { tool: issue_refund, args: { amount: 900 } }
    expect: { effect: ask, rules: [large-refunds] }
```

### 3.2 Rules

`rules` is a map from rule id to rule. Ids are therefore required and unique (core's YAML loader rejects duplicate
keys), and they appear in decisions, receipts, events and spans.

| Key | Meaning |
|---|---|
| `allow` / `ask` / `deny` | Exactly one. The effect, and the tool pattern it applies to: a name, a glob (`"delete_*"`, `"*"`), or a list of either |
| `when` | A core **Matcher** applied as a partial pattern to the Action document `{args, actor, resource, tenant, context, risk}`. Omitted: always |
| `unless` | Matcher over the same document. When it matches, the rule does not apply |
| `limit` | The rule applies only when this Action would exceed the limit (3.5) |
| `reason` | Human sentence shown to approvers and returned to the model on refusal |
| `approver` | `ask` only. A name or a list of names; each is a separate requirement that must be satisfied. Default: `default` (the terminal in development) |
| `quorum`, `timeout`, `on_timeout`, `edits` | `ask` only. Override the approver's defaults. `on_timeout` defaults to `deny` |

The tool pattern is sugar the loader turns into core Matcher operators (`equals`, `glob`, `any_of`) over the
action's `tool`. Everything under `when` and `unless` is plain core Matcher with its existing semantics (`gt`,
`regex`, `contains`, `fields`, `path`, `any_of`, `not`...). The `judge` operator is rejected at load time: policy
evaluation is deterministic and offline.

Shorthand: a mapping of tool pattern to effect (`{"lookup_*": "allow", "issue_refund": "ask"}`, in code or YAML
under `rules:`) expands to one rule per entry, with the pattern as the rule id. A document is shorthand when every
value is a bare effect string.

### 3.3 Combining: most restrictive wins

Every rule is evaluated. The effect is the most restrictive among matching rules: **deny > ask > allow**. If no rule
matches, `default` applies. This is Claude Code's precedence (deny, then ask, then allow) and Cedar's
deny-overrides, and it has three properties first-match-wins lacks:
1. Order does not matter, so files merge safely, and reordering cannot open a hole.
2. A broad allow can never mask a narrow deny. Exceptions are explicit with `unless`.
3. When several `ask` rules match, the approval needs **every** matched rule's requirements (finance for the
   amount and security for production). `Decision.requirements` lists them; quorum applies per requirement.

The idiom this rewards: broad `allow`, narrow `ask` and `deny`. Grants (4.6) can turn `ask` into `allow`; nothing
turns `deny` into anything else.

Merging several files (`policies/*.yaml`): rules and approvers are unioned and a duplicate rule id or approver name
across files is a load error; `risk` scorer lists are unioned; the effective `default` is the most restrictive of
the files' defaults unless the gate sets `default=` explicitly. Tenant overlays (`policies/tenants/<tenant>/*.yaml`)
add rules for actions whose `tenant` matches and follow the same merge, so a tenant can tighten but never loosen
the base policy.

### 3.4 Risk

Risk is a computed integer field on the Action, evaluated before rules so rules can match on it
(`when: { risk: { gte: 80 } }`). Thresholds are just rules: no second mechanism. Contributions come from named
scorers registered in code (`gate.scorer("pii-in-args", fn)` / `@gate.scorer`), each a sync or async function
`(Action) -> int` run with a timeout. A scorer error or timeout scores 100 (fail closed: unknown means risky). The
total clamps to 0..100. Declarative matcher-based scoring is deferred: under deny-overrides it mostly duplicates
rules.

### 3.5 Limits (rate and amount)

Justified because spend caps and send caps ("no more than $500 of refunds per customer per day without a human",
"at most 50 emails an hour") are the most common real policy after allow/deny, and they cannot be expressed
statelessly.

```yaml
limit: { max: 50, per: 1h }                                          # count
limit: { sum: $.args.amount, max: 500, per: 24h, by: $.actor.id }   # amount, partitioned
```

- Window: sliding, exact, over committed usage. `per` is a core Duration (`30s`, `15m`, `1h`, `24h`, `7d`).
- `sum` and `by` are core JSONPath over the Action. A `sum` that is not a finite number is indeterminate (3.6).
- The rule applies when `usage + this_action > max`. Limits are always partitioned by `tenant` when present.
- Accounting is two-phase so concurrency cannot overspend: the gate reserves (compare-and-set in the store) at the
  moment an action is about to execute (immediately for `allow`, at consume for an approval), execution success
  commits, failure or refusal releases, and reservations expire after `reservation_ttl` (default 15m) if the process
  dies. Usage counts toward every limit whose rule matches the action, whichever rule granted it.

### 3.6 Fail-closed semantics

| Situation | Result |
|---|---|
| No rule matches | `default` (`deny` when unset) |
| Policy file invalid, unknown approver, unknown scorer, duplicate rule id or approver name | `PolicyError` at `Gate` construction or `reload()`. Never a runtime allow. A failed `reload()` keeps the old policy |
| A matcher is **indeterminate** (a typed operator on the wrong JSON type, such as `gt` on a string; `sum` not a number; JSON-in-string unparsable) | In a `deny` or `ask` rule: the rule applies, with the reason "indeterminate: args.amount expected a number, got string". In an `allow` rule: the rule does not apply. In `unless`: treated as not matched, so the rule still applies. Core evaluates with Kleene logic, so `not` of indeterminate stays indeterminate |
| A key is missing (`args.amount` absent) | Not a match (plain Matcher semantics). Use `exists: true` to require it. Missing is not indeterminate, so broad rules do not deny every tool that lacks the key. `viewport-hitl check --tools` flags deny/ask rules whose paths match no input schema of the tools they name |
| Args fail the tool's input schema (when the Tool has one) | `deny`, `hitl.invalid_args`, before any rule runs. Policies never reason about malformed input |
| Scorer throws or times out | scores 100 |
| `ask` but no approver or channel is available | `deny`, `hitl.no_approver` |
| Store unreachable | `deny`, `hitl.store_unavailable` |
| Approver returns something unknown | `deny` |
| Timeout | `on_timeout`, default `deny`. `allow` is accepted (veto-style workflows) and flagged by `viewport-hitl check` as fail-open |
| Receipt append fails for an entry written **before** execution (decision, approval) while receipts are configured | `deny` (`receipts.required` defaults to true when receipts are on) |
| Receipt append fails for the `executed` entry (after the side effect, which cannot be undone) | Retried with backoff, then surfaced as `hitl.receipt_lost` to the logger, the sink and the `on_error` hook. The tool result is still returned |

Indeterminate needs a tri-state result from core's Matcher (section 12).

### 3.7 Loading, linting, testing policies

- Locations by convention: `policies/*.yaml` (FOUNDATIONS 7). A path, a folder, a list, an inline dict or object
  (still snake_case), shorthand, or `Policy.parse(yaml_text)` for edge runtimes without a filesystem.
- Loaded with core's YAML loader, validated with the JSON Schema; errors carry file:line:col and "did you mean".
- `viewport-hitl check`: schema plus lint (fail-open timeouts, `allow` rules a `deny` fully covers, `ask` without a
  reachable approver, `default: allow`, deny rules on paths no tool has). `check --tools tools.json` adds
  coverage: tools no rule mentions.
- `viewport-hitl explain --tool issue_refund --args '{"amount": 900}'` prints the decision trace.
- `viewport-hitl who-can allow delete_customer --context env=production` answers "which rules and grants could let
  this through", by evaluating the rule set symbolically over tool patterns and literal conditions. The cheap,
  useful slice of what Cedar's analysis offers.
- `viewport-hitl init --tools <file|module>` writes a starter policy (reads allowed, writes ask, everything named).
- `tests:` blocks and `policies/*.test.yaml` run with `viewport-hitl test` and are collected by the pytest plugin
  and a vitest helper.
- The policy digest (JCS of the merged normalized policy) is recorded on every Decision, approval and receipt.

---

## 4. Approvals

### 4.1 Lifecycle state machine

```
                        create_or_get(idempotency_key)
                                   │
                                   ▼
          ┌────────────────────  pending  ───────────────────┐
          │                   │        │                     │
  every requirement     any deny   now >= expires_at    cancel(reason)
  met (quorum each)     (veto)     and no escalation          │
          │                   │        │                     │
          ▼                   ▼        ▼                     ▼
      approved             denied   expired              cancelled
          │
  consume(action_digest): re-evaluate, reserve limits, mark used once ── execution receipt
```

- `pending` is the only non-terminal status. The status list is exactly FOUNDATIONS' list; single use is a field
  (`consumed_at`), not a status.
- Every transition is a compare-and-set on `version` in the store. Two simultaneous answers cannot both win; the
  loser gets `conflict` with the current approval so the channel can render "Already approved by Dana".
- `respond` is idempotent by `review.id` (Slack action ids, webhook ids, CLI-generated ids). A duplicate returns
  `duplicate`, never a second transition.
- Deny is a veto: one valid deny ends the approval even when quorum is 2.
- Self-approval is refused by default, through **identity resolution**: channel identities (`slack:U01ABC`) and
  actor ids (`user:42`) live in different namespaces, so the gate takes an `identities` resolver
  (`(principal) -> canonical person id | None`, sync or async; a static mapping works too). A review whose resolved
  identity equals the actor's is rejected (`hitl.self_approval`). Without a resolver the check compares raw ids,
  and the docs say plainly that it is then best-effort. Opt out per approver with `self_approval: true`.
- Membership: when an approver lists `members`, a review from anyone else is rejected (`hitl.not_a_member`) and
  recorded on the receipt chain.
- Approved-but-unused approvals have a `use_by`, by default the approver's `timeout` counted from the decision
  (4h for finance above). Consume after `use_by` fails and the action is asked again. It bounds how long a stale
  approval can be redeemed without looping in suspend mode when the resume is slow.
- Escalation (designed now, ships in v0.2): an approver with `escalate: <name>` hands a timed-out step to the next
  approver instead of applying `on_timeout`; the approval stays `pending` with a new `step_deadline`, applied lazily
  on read and by `sweep()`.

### 4.2 Approval record (`hitl/approval/v1`)

```yaml
id: apr_01JDQ7...
idempotency_key: "langgraph:t-9:toolu_01:sha256:9a0b..."
status: pending
version: 3
tenant: acme
action: { tool: issue_refund, args: {...}, call_id: toolu_01, actor: {...}, context: {...}, risk: 30 }
args_digest: sha256:4f1c...
action_digest: sha256:9a0b...
decision: { effect: ask, rules: [large-refunds], reason: "...", policy_digest: sha256:... }
requirements:
  - { rule: large-refunds, approver: finance, quorum: 1, satisfied: false }
reviews:
  - { id: "slack:act_123", answer: approve, by: "slack:U01ABC", at: ..., digest: sha256:9a0b... }
granted_args: null            # set when an approver edited args; bound by granted_digest
granted_digest: null
requested_at: 2026-11-25T10:37:00.123Z
expires_at: 2026-11-25T14:37:00.123Z
decided_at: null
decided_by: null
use_by: null
consumed_at: null
deliveries: [ { channel: slack, ref: "C01:1732530000.000100", at: ... } ]
resume: { adapter: langgraph, thread_id: t-9, interrupt_id: "8f..." }   # what an adapter needs to resume
trace: { traceparent: "00-..." }                                        # links spans across a suspend
```

Unknown fields are preserved (machine record, FOUNDATIONS 1.3). A `redact` hook runs before `action.args` is
persisted or sent to a channel; the digests are always over the unredacted frozen args.

### 4.3 Approvers and reviews

One answer type for people and code: a **Review**.

```ts
interface Review {
  id: string;                          // idempotency: Slack action id, webhook id, generated
  answer: "approve" | "deny" | "escalate";   // escalate: abstain, pass to the next approver in a chain
  by: string;                          // "slack:U01ABC", "cli:dana@host", "auto:kyc-check"
  reason?: string;                     // for the audit trail
  message?: string;                    // for the model, on deny
  edited_args?: unknown;               // approve with edits (4.4)
  remember?: GrantSpec;                // "always allow" (4.6)
  digest: string;                      // the action digest the reviewer saw
}
interface Approver {
  readonly name: string;
  review(request: ApprovalRequest, ctx: ReviewContext): Promise<Review | Deferred>;   // Deferred: a human was notified
}
```

Helpers build reviews: `hitl.approve(by=..., reason=...)`, `hitl.deny(by=..., message=...)` / `approve({ by })`,
`deny({ by, message })`.

Built-ins, all composable and all addressable by name from YAML:

| Approver | Behavior | Ships |
|---|---|---|
| `human(channel, to=..., members=..., timeout=...)` | Delivers through a Channel, returns `Deferred`. What YAML `approvers:` entries construct | v0.1 |
| `auto(fn)` | Code decides (`(request) -> Review`). For business checks that need IO the policy should not do | v0.1 |
| `chain(a, b, ...)` | Asks in order; the first non-`escalate` review wins; all escalate means deny. The Inspect AI approver chain, made durable | v0.1 (in-process steps), v0.2 (timed escalation) |
| `quorum(n, a, b, ...)` | Needs n approvals across the listed approvers; any deny vetoes | v0.1 |

LLM approvers (a model reviewing a tool call) fit the same interface and are left to users and a later version.

### 4.4 Edits

An approver may approve with `edited_args` when the rule allows it (`edits: true`, default false). The gate freezes
and digests the edited args and **re-evaluates the policy on them**:
- `deny`: the approval is denied (nobody can edit an action into one that policy forbids).
- `ask` with requirements the original approval already satisfies: granted.
- `ask` with **new** requirements (the edit triggered a rule routed to someone else): those requirements are added
  and the approval stays `pending` until they are met. An edit never inherits approval it did not earn.
- `allow`: granted.

Execution uses `granted_args`. Adapters pass edited args back through the native field (`updatedInput`, LangGraph
`edited_action`, `ToolApproved(override_args=...)`).

### 4.5 Messages to the model

On refusal adapters return text to the model, not an exception: the reviewer's `message`, else the rule `reason`,
else `"Not approved: <status>"`. Configurable per gate (`deny_message=callable`). Never includes approver identity
unless the template asks for it.

### 4.6 Grants ("always allow")

A review may carry `remember: { scope: session | thread | actor, ttl: 8h, match: exact | tool }`. The gate stores
a Grant; later evaluations in that scope turn a matching `ask` into `allow` with `rules: [grant:<id>]`. Grants never
override `deny` and never bypass limits. This is the portable form of Claude's `updatedPermissions` and OpenAI's
`alwaysApprove`, so "approve for this session" behaves the same on every stack. Grants are revocable
(`gate.grants.revoke(id)`) and partitioned by tenant.

---

## 5. Approval flow: wait vs suspend

Two modes, chosen per gate (`mode=`) and overridable per call. **The adapter picks the mode for its framework; you
only pick a store.**

### 5.1 The two modes

**Wait (inline).** `authorize` creates the approval, delivers it, and awaits a terminal status with a timeout. The
answer can arrive in-process (CLI prompt, fake) or from another process through the shared store (a Slack callback
hits the web server, which calls `gate.respond`). Waiters learn about it through `store.watch(id)`: a push where
the store supports it (Postgres `LISTEN/NOTIFY`, Redis pub/sub), exponential-backoff polling otherwise (memory is
in-process notify). Cancellation: `AbortSignal` in TS, task cancellation in Python; cancelling the wait does not
cancel the approval. Good for CLIs, long-lived workers, and stacks without durable interrupts.

**Suspend (durable).** `authorize(wait=False)` creates the approval, delivers it, and returns `status: "pending"`
immediately. The host persists its own run state and stops. Later, after `gate.respond(...)` recorded a decision,
the host resumes and the gate is asked again for the same action. It finds the same approval through the
**idempotency key**. Nothing waits in memory, so a process can restart, scale to zero, or move between machines.

```
key = "<adapter>:<scope>:<call_id>:<action_digest>"
scope = thread_id (LangGraph) | session_id (Claude) | trace or group id (OpenAI) | approval_id (AI SDK) | caller key
```

Re-execution after resume (LangGraph replays the node, OpenAI re-runs the approval function on the restored state,
Claude re-fires the PreToolUse hook) computes the same key, so `create_or_get` returns the existing approval and
deliveries are not repeated (each delivery is recorded and skipped if present). If the args or bound context
changed between ask and resume, the digest differs, so it is a new approval: an approval can never be redeemed for
a different action. Suspend mode without a framework call id needs a caller-provided `key=`; the gate refuses to
guess (`hitl.key_required`).

### 5.2 Consume: the last check before the side effect

Granting is not the end. Right before execution, in the same place for every mode and adapter, the gate
**consumes** the approval:
1. Recompute the digest of the args about to run; it must equal `granted_digest` or `action_digest`.
2. **Re-evaluate the current policy** against the action with fresh facts. `deny` wins (the policy changed, a limit
   filled, a grant was revoked). New requirements that did not exist when it was approved need their own reviews,
   and the approval returns to `pending`. Policy digest changes are recorded.
3. Reserve limits (3.5).
4. Compare-and-set `consumed_at`. A second consume fails (`hitl.already_used`).

Allowed actions without an approval go through steps 1 to 3 as well, so "check at decision, verify at execution"
holds for everything.

### 5.3 Resuming

The gate fires `on_decided(approval)` hooks after every terminal transition, wherever `respond` ran. The approval's
`resume` field holds what the adapter needs, and each adapter ships a resumer that turns a decided approval into
the framework's resume call (section 7). Resume payloads coming from clients are **not** trusted as decisions by
default (section 10.5).

---

## 6. Channels

```ts
interface Channel {
  readonly name: string;                                            // "slack", "cli", "webhook", "web"
  deliver(request: ApprovalRequest, ctx: DeliveryContext): Promise<Delivery>;   // show the request
  update?(approval: Approval, delivery: Delivery): Promise<void>;  // reflect the final status in place
  prompt?(request: ApprovalRequest, signal: AbortSignal): Promise<Review>;      // interactive (CLI) channels
  receiver?(): Receiver;                                            // inbound callbacks, mounted by gate.webhooks()
}
interface Receiver {
  verify(req: InboundRequest): Promise<Verified | Rejected>;        // signature, timestamp window, replay
  parse(verified: Verified): Promise<Review>;                      // to a Review with a stable id and identity
}
```

`ApprovalRequest` is what a channel renders: approval id, tool, redacted args, args digest (short form), risk, rule
reasons, requester, expiry, allowed answers, whether edits are allowed, and per-approver response links.

| Channel | Delivery | Answers | Verification |
|---|---|---|---|
| `cli()` | Prints a boxed summary with full args and digest | `prompt`: approve / deny / edit (opens `$EDITOR` on JSON) with reason. Identity `cli:$USER@host` | Local TTY only; refuses when stdin is not a TTY |
| `slack(token, signing_secret)` | `chat.postMessage` Block Kit card with Approve / Deny buttons; `update` edits the card on decision | `block_actions` interaction payloads at `gate.webhooks()` | Slack signing: `v0=` HMAC-SHA256 over `v0:{timestamp}:{raw_body}`, 5 minute window, constant-time compare. Identity `slack:<user_id>` checked against `allow` |
| `webhook(url, secret)` | POSTs the request as JSON signed per Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64 HMAC-SHA256>`) | The receiver POSTs a Review back to `gate.webhooks()`, signed the same way | Standard Webhooks both directions; `webhook-id` dedupes replays |
| `web(base_url, secret)` | Sends nothing by itself; produces per-approver signed links other channels (email, chat) can include. The minimal approval page ships in v0.2 | The page posts back to `gate.webhooks()` | Link tokens: HMAC-SHA256 over `{approval_id, approver, action_digest, exp}`, single use via store CAS, short expiry |

Secrets come from code or env (`VIEWPORT_HITL_SLACK_TOKEN`, `VIEWPORT_HITL_SLACK_SIGNING_SECRET`,
`VIEWPORT_HITL_WEBHOOK_SECRET`), never from policy YAML. Channels register by name; YAML refers to the name.
Channel failures surface as `hitl.channel_failed`; an approval that could not be delivered to any channel fails
closed (`deny`, `hitl.no_approver`).

`gate.webhooks()` returns a framework-neutral handler: a Fetch API `(Request) => Promise<Response>` in TS (works in
Next, Hono, Workers, Express via adapter) and an ASGI app in Python (FastAPI/Starlette mount; a plain
`handle(method, path, headers, body)` for anything else). It always reads the raw body before parsing, as signature
verification requires.

---

## 7. Framework integrations

Principle: **use each framework's native pause and resume, and also enforce at execution.** The native hook gives
the right UX (LangGraph interrupt, OpenAI interruptions, Claude defer). The execution wrapper is the security
boundary: it verifies, right before the side effect, that the args about to run digest to an approved, unconsumed
approval, and consumes it. Adapters install both whenever they own the tool definitions.

Each adapter exports the framework's own hook under the framework's own name, plus `tools(gate, tools)` where the
framework has a tool list, plus a resumer.

### 7.1 Summary table (versions verified 2026-11-25)

| Stack | Native mechanism | Exact APIs HITL uses | Durable across restarts | Verified version | Docs |
|---|---|---|---|---|---|
| LangGraph / LangChain v1 (Py) | `interrupt()` inside `AgentMiddleware.wrap_tool_call`, resume with `Command(resume={interrupt_id: value})`, checkpointer | `langchain.agents.middleware.AgentMiddleware.wrap_tool_call/awrap_tool_call(request: ToolCallRequest, handler)`, `langgraph.types.interrupt(value, response_schema=...)`, `Command`, `ToolMessage` short-circuit | Yes (checkpointer: `InMemorySaver`, `SqliteSaver`, `PostgresSaver`) | langgraph 1.2.24, langchain 1.5.2, langgraph-checkpoint 4.3.2 | docs.langchain.com/oss/python/langgraph/interrupts, /oss/python/langchain/human-in-the-loop, /oss/python/langchain/middleware |
| LangGraph / LangChain v1 (JS) | same | `createMiddleware({ name, wrapToolCall })`, `interrupt(value, { responseSchema })`, `Command`, `isInterrupted` | Yes (`MemorySaver`, checkpoint-sqlite, checkpoint-postgres) | @langchain/langgraph 1.7.5, langchain 1.6.8 | docs.langchain.com/oss/javascript/langgraph/interrupts |
| Claude Agent SDK (TS) | PreToolUse hook `permissionDecision: 'defer'` then `resume: sessionId`; or in-process `canUseTool` | `Options.hooks.PreToolUse[{ matcher, hooks, timeout }]`, `hookSpecificOutput.{permissionDecision, permissionDecisionReason, updatedInput}`, `CanUseTool(toolName, input, { signal, toolUseID, suggestions, ... }) => PermissionResult`, result `deferred_tool_use` | Yes with `defer` (one tool call per turn; session persisted on disk) | @anthropic-ai/claude-agent-sdk 0.3.332 | code.claude.com/docs/en/agent-sdk/permissions, /agent-sdk/hooks, /hooks#defer-a-tool-call-for-later |
| Claude Agent SDK (Py) | same | `ClaudeAgentOptions(hooks={"PreToolUse": [HookMatcher(matcher, hooks, timeout)]})`, `can_use_tool(tool_name, input, ToolPermissionContext) -> PermissionResultAllow/Deny`, `ResultMessage.deferred_tool_use` | Yes with `defer` | claude-agent-sdk 0.2.189 | code.claude.com/docs/en/agent-sdk/python |
| OpenAI Agents SDK (TS) | `needsApproval` then `result.interruptions`, `state.approve/reject`, `RunState.toString/fromString`, `run(agent, state)` | `tool({ needsApproval: (runContext, input, callId) => Promise<boolean> })`, `RunToolApprovalItem.rawItem.callId`, `state.reject(item, { message })`, tool input guardrails `defineToolInputGuardrail` | Yes (serialized RunState) | @openai/agents 0.22.0 | openai.github.io/openai-agents-js/guides/human-in-the-loop |
| OpenAI Agents SDK (Py) | same | `function_tool(needs_approval=callable(ctx, args, call_id))`, `ToolApprovalItem.call_id`, `state.approve/reject(item, rejection_message=)`, `RunState.to_string / await RunState.from_string`, `@tool_input_guardrail` | Yes | openai-agents 0.26.0 (approvals since 0.8.0) | openai.github.io/openai-agents-python/human_in_the_loop |
| Vercel AI SDK | call-level `toolApproval` returning `'user-approval'`; call ends with `tool-approval-request` parts; caller appends `tool-approval-response` and calls again | `generateText/streamText/ToolLoopAgent({ toolApproval, experimental_toolApprovalSecret })`, `ToolApprovalStatus`, `useChat().addToolApprovalResponse` | Yes (stateless: state is the message list) | ai 7.0.181 (tool-level `needsApproval` deprecated in v7) | ai-sdk.dev/docs/ai-sdk-core/tools-and-tool-calling |
| Mastra (v0.2) | `requireToolApproval` (agent call option) / `requireApproval` (tool), stream chunk `tool-call-approval`, `approveToolCall/declineToolCall({ runId, toolCallId })` | as listed | Yes (Mastra storage, `recoverResume`) | @mastra/core 1.86.0 | mastra.ai/docs/agents/agent-approval |
| Pydantic AI (Py, v0.2) | deferred tools: `ApprovalRequiredToolset`, run output `DeferredToolRequests`, resume with `DeferredToolResults(approvals={id: ToolApproved / ToolDenied})` | `ApprovalRequiredToolset(approval_required_func)`, `ToolApproved(override_args=)`, `ToolDenied(message=)`, `ctx.tool_call_approved` | Yes (message history) | pydantic-ai-slim 2.74.0 | ai.pydantic.dev/deferred-tools |
| Any loop / plain functions | `gate.wrap(tool)`, `@gate`, `gate.authorize` | core `Tool` / `ToolMiddleware` | Suspend mode | n/a | this doc |

Inspect AI (inspect-ai 0.3.292) is prior art, not an adapter target in v0.1. Its ordered approver chain with
`escalate` and fail-closed default is what `chain()` generalizes, made durable and remote.

### 7.2 LangGraph (`hitl.langgraph`, `@viewportai/hitl/langgraph`)

```python
agent = create_agent(model, tools, middleware=[hitl.langgraph.middleware(gate)], checkpointer=saver)
result = agent.invoke({"messages": [...]}, config, version="v2")   # GraphOutput.interrupts holds pending approvals
# later, after Slack approved it (any process):
agent.invoke(hitl.langgraph.resume(result.interrupts), config)     # Command(resume={interrupt_id: {...}})
```

- `middleware(gate)` is an `AgentMiddleware` implementing `wrap_tool_call` / `awrap_tool_call` (per-call, the mode
  LangChain recommends for new agents). Per call: build Action from `request.tool_call` (`id`, `name`, `args`) and
  `request.runtime` (`config["configurable"]["thread_id"]` becomes `context.thread_id`), `authorize(wait=False)`.
  - allow: `handler(request)` with args swapped for the frozen copy via `request.override(tool_call=...)`.
  - deny: return `ToolMessage(content=auth.message, tool_call_id=..., status="error")` without calling the handler.
  - pending: call `interrupt(value)` where `value` is a superset of LangChain's per-call `tool_approval` request
    (`{"type": "tool_approval", "tool_call_id", "name", "args", "description"}`) plus a `viewport` key with the
    approval id, digest, risk, rules and expiry. `response_schema` is the decision union, so LangGraph validates
    resume values. Existing LangGraph UIs therefore render it.
- On resume LangGraph replays `wrap_tool_call`; the idempotency key (`langgraph:<thread_id>:<tool_call_id>:<digest>`)
  finds the same approval. The resume value is read as: `{"viewport_approval_id": id}` (wake-up, decision read from
  the store, the default) or, with `trust_resume=True`, a native `approve | edit | reject | respond` decision recorded
  as a Review with `decided_via: resume_payload`. LangChain's decision names map to Viewport's: `approve` to
  approve, `edit` to approve with `edited_args`, `reject` to deny with message, `respond` to deny with message
  returned as a normal (non-error) ToolMessage.
- Still pending on resume (woken too early): interrupt again with the same value; LangGraph keeps it pending.
- Parallel tool calls: `create_agent` sends one `Send` per call, so each gated call is its own task with its own
  interrupt id; `resume(interrupts)` builds the id map.
- Custom graphs: `hitl.langgraph.tools(gate, tools)` wraps `BaseTool`s so `interrupt()` fires inside `ToolNode`
  (which re-raises `GraphBubbleUp`). Documented caveat from LangGraph: with several calls inside one bare
  `ToolNode` task, every call in that task replays on resume; the gate's idempotency makes the replays safe but the
  underlying non-gated tools must be idempotent too. Prefer `create_agent` or one `Send` per call.
- `hitl.langgraph.resumer(graph)` registers an `on_decided` hook that resumes the right thread with
  `Command(resume={interrupt_id: {"viewport_approval_id": id}})`, using `approval.resume`.
- Requires a checkpointer; the middleware raises `HitlError("hitl.checkpointer_required")` at first use without one,
  rather than silently waiting in memory.

TS: `middleware(gate)` from `@viewportai/hitl/langgraph` is `createMiddleware({ name: "viewport-hitl", wrapToolCall })`, same behavior.
The per-call request keys are snake_case in both LangChain languages (only batched mode differs), so one wire shape.

### 7.3 Claude Agent SDK (`hitl.claude_agent_sdk`, `@viewportai/hitl/claude-agent-sdk`)

```python
options = ClaudeAgentOptions(hooks=hitl.claude_agent_sdk.hooks(gate, only="mcp__payments__*"))
```

- `hooks(gate, only=None)` returns `{"PreToolUse": [HookMatcher(matcher=..., hooks=[...], timeout=...)]}`. `only`
  (a glob or list) becomes the SDK matcher, so built-in tools outside it stay under Claude's own permissions;
  without `only`, every tool is gated and the policy must cover built-ins (`viewport-hitl init --tools` writes them). PreToolUse is the
  only layer that sees every call (calls approved by allow rules or the permission mode never reach
  `can_use_tool`), so it is the default. Per call: Action from `tool_name`, `tool_input`, `tool_use_id`,
  `session_id` (scope), then `authorize`:
  - allow: `permissionDecision: "allow"` with `updatedInput` = frozen (or edited) args. Note: a hook allow does not
    skip the SDK's own deny rules, which only makes things stricter.
  - deny: `permissionDecision: "deny"` with `permissionDecisionReason` = `auth.message`.
  - pending, suspend mode (default when a durable store is configured): `permissionDecision: "defer"`. The run ends
    with `stop_reason: "tool_deferred"` and `deferred_tool_use`. Resume with `resume=session_id` and no prompt; the
    hook fires again for the same `tool_use_id` and returns the stored decision. `hitl.claude_agent_sdk.resumer()`
    does this and re-passes `permission_mode` (the SDK does not restore it).
  - pending, wait mode (memory store, or `mode="wait"`): the hook awaits the decision. Hook `timeout` is set from
    the approval timeout because SDK defaults differ by doc and source (60s vs 600s).
- Limits we document honestly: `defer` works only when the turn has a single tool call; with several, the SDK
  ignores `defer` with a warning. The adapter detects that case (a second PreToolUse in the same turn before the
  first resolves) and falls back to wait mode for that turn, so it never fails open.
- `can_use_tool(gate)` is offered for users who want Claude's own prompt flow and "always allow" suggestions: it
  waits in process and maps `remember` grants to `updatedPermissions` with destination `session`. The Python SDK
  needs the documented keep-alive PreToolUse hook for `can_use_tool`; the adapter includes it.
- Tools defined with `@tool` / `tool()` through an SDK MCP server are named `mcp__<server>__<tool>`; policies match
  them with globs (`mcp__payments__*`). `hitl.claude_agent_sdk.tools(gate, server_tools)` also wraps the handlers,
  so execution-time digest verification applies to your own tools.

### 7.4 OpenAI Agents SDK (`hitl.openai_agents`, `@viewportai/hitl/openai-agents`)

```python
agent = Agent(name="support", tools=hitl.openai_agents.tools(gate, [issue_refund]))
result = await hitl.openai_agents.run(agent, "Refund A-1002 for $900")   # wait mode: resolves interruptions inline
```

- `tools(gate, tools)` accepts plain functions or `FunctionTool`s and sets, per tool:
  - `needs_approval=callable(ctx, args, call_id)`: `True` when `gate.evaluate(action).effect == "ask"` and no
    decided approval exists for the key. (Note: the SDK forces manual approval when it altered the args during
    validation; the gate then evaluates the args it actually gets.)
  - a tool input guardrail that returns `reject_content(auth.message)` on `deny`, so policy denials never reach a
    human or the tool.
  - an execution wrapper that verifies digest and consumes the approval right before the function runs.
- `run(agent, input, gate=..., **runner_kwargs)` loops: `Runner.run`, for each `result.interruptions` item
  `authorize` (key `openai-agents:<trace or group id>:<call_id>:<digest>`), then `state.approve(item)` or
  `state.reject(item, rejection_message=auth.message)`, and re-runs with `result.to_state()` until no interruptions.
- Suspend mode: `run(..., wait=False)` returns `Suspended(state=result.to_state(), approvals=[...])`. Persist
  `state.to_string()` wherever you like (the approval record can hold a reference). `resume(agent, state_string)`
  restores with `RunState.from_string`, re-checks every pending item against the store (the snapshot is
  unauthenticated per SDK docs), applies approve/reject, and continues.
- TS mirrors it: `tool({ needsApproval })`, `defineToolInputGuardrail`, `state.approve(item)` /
  `state.reject(item, { message })`, `RunState.fromString(agent, str)`.
- Hosted MCP tools: `hostedMcpTool({ requireApproval: "always", onApproval: onApproval(gate) })` (wait mode;
  `onApproval` from `@viewportai/hitl/openai-agents`), or leave `onApproval` unset so they flow through `interruptions` like function tools. Local MCP in Python:
  `MCPServer(require_approval=hitl.openai_agents.require_approval(gate))` (callable form). Local MCP in TS has no
  approval option in 0.22.0: the adapter wraps tools from `getAllMcpTools()` with `needsApproval`.

### 7.5 Vercel AI SDK (`@viewportai/hitl/ai-sdk`)

```ts
const result = await generateText({ model, ...approval(gate, tools) });
```

- `approval(gate, tools)` returns `{ tools, toolApproval, experimental_toolApprovalSecret }`: the tools with
  execution-time verification wrapped around each `execute`, plus the call-level approval option. `toolApproval` is the generic
  function form: allow maps to `'approved'`, deny to `{ type: 'denied', reason }` (the model sees the reason), ask to
  `{ type: 'user-approval', reason }`. Tool-level `needsApproval` is deprecated in v7, so the adapter uses the
  call-level option.
- The SDK is stateless: the call ends with `tool-approval-request` parts and the next call carries
  `tool-approval-response` parts. The adapter keys approvals by `approvalId` and `toolCallId`, and
  `responses(gate, messages)` appends `tool-approval-response` parts for approvals decided through any
  channel. With `useChat`, `addToolApprovalResponse` from the UI is a resume payload: by default the server
  re-checks the store (or the AI SDK signature plus the user's identity when the UI is the channel, via
  `uiChannel()`).
- Provider-executed tools
  ignore `toolApproval` in the SDK; the adapter warns on them at setup.
- To confirm while building: whether `toolApproval` may return a Promise. If it must be sync, the adapter evaluates
  with pre-loaded facts and the execute wrapper stays the authoritative check.

### 7.6 Mastra (`@viewportai/hitl/mastra`, v0.2)

`agent.stream(input, { requireToolApproval: requireToolApproval(gate) })` plus `resumer(agent)` (both from
`@viewportai/hitl/mastra`), which calls `agent.approveToolCall({ runId, toolCallId })` or
`declineToolCall({ runId, toolCallId, reason })` when an approval is decided. `tools(gate, tools)` sets
`requireApproval` and uses `beforeApproval` to reject policy denials before a human sees them.

### 7.7 Pydantic AI (`hitl.pydantic_ai`, v0.2)

`toolset(gate, tools)` returns an `ApprovalRequiredToolset` whose `approval_required_func` asks the gate, wrapping a
toolset whose functions verify digests at execution. Runs end with `DeferredToolRequests`; `hitl.pydantic_ai.results(
gate, requests)` builds `DeferredToolResults(approvals={tool_call_id: ToolApproved(override_args=...) |
ToolDenied(message=...)})` from the store for the next `agent.run(..., deferred_tool_results=...)`.

### 7.8 Plain loops and any other stack

`gate.wrap(tool)` (ToolMiddleware) and `@gate` work anywhere a function runs. For hand-written tool-use loops on
the Anthropic or OpenAI APIs, `authorize(wait=False)` returns `pending` and the loop returns a tool result such as
"awaiting approval apr_..." or stops; the key is built from the provider's tool call id.

---

## 8. Stores

```ts
interface ApprovalStore {
  createOrGet(approval: NewApproval, key: string): Promise<{ approval: Approval; created: boolean }>;
  get(id: string): Promise<Approval | null>;
  findByKey(key: string): Promise<Approval | null>;
  update(id: string, expectedVersion: number, patch: ApprovalPatch): Promise<Approval | Conflict>;   // CAS
  appendReview(id: string, expectedVersion: number, review: Review): Promise<Approval | Conflict | Duplicate>;
  list(query: { status?; scope?; tool?; before?; limit; cursor? }): Promise<Page<Approval>>;
  dueForExpiry(now: Date, limit: number): Promise<Approval[]>;
  watch?(id: string, signal: AbortSignal): AsyncIterable<Approval>;   // optional push
}
interface LimitStore {
  reserve(key: string, window: Window, amount: number, max: number, ttl: Duration, now: Date): Promise<Reservation | Exceeded>;
  commit(reservationId: string): Promise<void>;
  release(reservationId: string): Promise<void>;
  usage(key: string, window: Window, now: Date): Promise<number>;
}
interface GrantStore { put(grant); find(scope, tool, now); revoke(id) }
interface ReceiptStore {
  append(entry: ReceiptEntry, expectedHead: Digest | null): Promise<Receipt | Conflict>;   // CAS on chain head
  head(): Promise<{ seq: number; digest: Digest } | null>;
  read(fromSeq?: number): AsyncIterable<Receipt>;
}
```

One `Store` object usually implements all four (`hitl.sqlite(path)` does). Python mirrors these as `Protocol`s
with async methods.

| Store | Ships | Notes |
|---|---|---|
| `memory()` | v0.1, default | Process-local, in-process notify. Tests and single-process tools |
| `sqlite(path)` | v0.1 | Default path `.viewport/hitl.sqlite`. WAL mode, `BEGIN IMMEDIATE` for CAS, `UNIQUE(idempotency_key)`. Python: stdlib `sqlite3` in a worker thread (no extra dep). TS: `node:sqlite` when available (Node >= 22.13, unflagged), else the optional peer `better-sqlite3` |
| `postgres(dsn)` | v0.1 (pending owner yes, 17.1) | `UPDATE ... WHERE id = $1 AND version = $2`, `INSERT ... ON CONFLICT (idempotency_key) DO NOTHING RETURNING`, `LISTEN/NOTIFY` for `watch` |
| `redis(url)` | v0.2 | Lua scripts for CAS and sliding-window limits, pub/sub for `watch`. Receipts stay in a durable store |
| Files (receipts only) | v0.1 | `receipts="path.jsonl"`: append-only JSONL with an exclusive lock for CAS on the head |

`hitl.testing.store_contract(make_store)` (Py) / `storeContract(makeStore)` (TS) is the public conformance suite
for third-party stores: CAS races with many concurrent writers, idempotency, expiry, limit reservations under
contention, receipt head conflicts.

---

## 9. Receipts, events, spans

### 9.1 Receipts (`hitl/receipt/v1`)

One chain per receipt store. Entry kinds: `decision` (every evaluated action), `approval_requested`,
`approval_response`, `approval_decided`, `executed` (ok or error type). The full lifecycle of any action can be
reconstructed from the chain.

```json
{"$schema":"https://getviewport.com/schemas/hitl/receipt/v1.json","id":"rcp_01JDQ8...","seq":42,
 "kind":"approval_decided","at":"2026-11-25T10:41:12.004Z","approval_id":"apr_01JDQ7...",
 "action":{"tool":"issue_refund","call_id":"toolu_01","args_digest":"sha256:4f1c...","actor_id":"user:42"},
 "policy_digest":"sha256:77aa...","rules":["large-refunds"],"effect":"ask","risk":30,
 "status":"approved","decided_by":"slack:U01ABC",
 "prev_digest":"sha256:5e2d...","entry_digest":"sha256:c0ff..."}
```

- Canonical JSON v1 rules (the `viewport.run_receipt/v1` rules, implemented in core): no floats, snake_case keys,
  sorted keys, minimal escaping. `entry_digest = "sha256:" + sha256(canonical_json(entry without digests) +
  (prev_digest ?? ""))`. This is why receipts store `args_digest` and never raw args: tool args contain floats and
  arbitrary keys that canonical JSON v1 forbids. Args digests use RFC 8785 JCS instead.
- Opt-in `include_args: true` stores redacted args as a JCS string field (`args_jcs`), so the receipt stays
  canonical.
- Money in receipts is `cost_micro_usd` integers; limits record `amount_micro` when the summed field is money
  (declared `unit: usd`), else integer units.
- Optional signer (`Ed25519`, v0.2) writes periodic `checkpoint` entries signing the head digest, so a third party can
  pin the chain.
- `viewport-hitl receipts verify <file|sqlite> [--anchor sha256:...] [--public-key ...]` recomputes every digest,
  checks seq continuity, chain links, checkpoint signatures, and prints the head. Exit code non-zero on any break,
  with the first bad seq. Both languages implement it; conformance vectors pin identical results.

### 9.2 Events to the ambient sink

Every gated action emits one `approval` event (FOUNDATIONS 2.3) to core's ambient sink when it reaches a terminal
outcome, so with Viewport Test installed, trajectories show it with zero config and cases can assert "the $900
refund was asked and approved". Extended additively:

```yaml
- type: approval
  approval_id: apr_01...        # absent when no human was needed
  tool_call_id: evt_3
  call_id: toolu_01
  tool_name: issue_refund
  decision: ask                 # policy effect
  status: approved              # allowed | approved | denied | expired | cancelled
  rules: [large-refunds]
  reason: Refunds over $50 need finance sign-off
  risk: 30
  decided_by: "slack:U01ABC"    # "policy" for allow/deny without a human
  wait_ms: 41230
```

Every API that emits also accepts `sink=` / `onEvent`. In suspend mode the event is emitted when the resumed call
reaches its terminal outcome.

### 9.3 OpenTelemetry

API only, optional (FOUNDATIONS 8.2). `viewport.hitl.gate` span per authorize, child of the active
`execute_tool` span when present, attributes `gen_ai.tool.name`, `gen_ai.tool.call.id`, `viewport.hitl.effect`,
`viewport.hitl.status`, `viewport.hitl.rules`, `viewport.hitl.risk`, `viewport.hitl.approval_id`,
`viewport.hitl.policy_digest`. `viewport.hitl.approval.wait` child span in wait mode. Suspend mode records span
events `viewport.hitl.approval.requested` and, on resume, links the new span to the original trace through the
trace context stored on the approval. `error.type` on failures. Args are never span attributes.

---

## 10. Security model

Threats, in order of how likely they are to hurt someone.

1. **Ungated paths.** The agent reaches the side effect through a tool that was never gated. Mitigation: adapters
   gate every tool by default (opt out per tool, not in); the default policy is `deny`, so an unknown tool is
   denied, not allowed; `viewport-hitl check --tools` lists tools with no matching rule.
2. **TOCTOU between approval and execution.** Args change after approval (mutable dicts, a re-generated tool call,
   a malicious middleware). Mitigation: args frozen at Action creation; approvals bound to `action_digest`; every
   Review carries the digest the approver saw and is rejected if it differs; edited args re-digested and
   re-evaluated with any new requirements enforced; the digest includes the context the policy reads, so a staging
   approval cannot run in production; consume (5.2) recomputes the digest of what is about to run, re-evaluates the
   current policy and marks the approval used with compare-and-set; `use_by` bounds stale approvals.
3. **Replay.** An approval or callback is used twice. Mitigation: single-use approvals (`consumed_at` CAS), response
   ids deduped, Slack 5 minute timestamp window, Standard Webhooks `webhook-id` dedupe, single-use link tokens.
4. **Spoofed callbacks.** Someone POSTs "approve" to the webhook endpoint. Mitigation: every receiver verifies a
   signature over the raw body with a constant-time compare before parsing; identities come from the verified
   payload, never from fields the requester controls; per-approver `members` lists; self-approval refused through identity resolution.
5. **Forged resume payloads.** In LangGraph, whoever can call `graph.invoke(Command(resume=...))` (often a frontend
   via an API server) could send `{"type": "approve"}`. Mitigation: by default the gate treats the resume value only
   as a wake-up and reads the decision from the store, where it arrived through an authenticated channel.
   `trust_resume=True` opts in to accepting native decision payloads (LangGraph Studio, Agent Inbox style UIs) and
   is recorded on receipts as `decided_via: resume_payload`. The same rule applies to OpenAI `RunState` strings,
   which the SDK documents as unauthenticated: the adapter re-checks every approval in the store before applying it.
6. **Prompt injection aimed at the approver.** Tool args crafted to look benign in a summary. Mitigation: channels
   show full args (truncation is labeled with the digest), escape Slack mrkdwn and HTML, never render
   model-written text as instructions or links, and show the rule reason from the policy, not from the model.
7. **Race conditions.** Approve and deny land together, or two workers both execute. Mitigation: CAS transitions,
   deny veto, single consume.
8. **Tampering with history.** Mitigation: hash-chained receipts with policy digest, rule ids and decision
   identities; signed checkpoints; `receipts verify`.
9. **Approval fatigue and floods.** Mitigation: identical pending actions (same key) coalesce into one approval;
   per-actor ask rate limits via `limit` rules on `ask`; grants for repetitive safe actions.
10. **Secrets leakage.** Mitigation: `redact` hook before persistence and delivery; default redaction of obvious
    secrets (FOUNDATIONS 8.3); receipts store digests; args never in logs at info level or in spans.
11. **Clock games.** Mitigation: all time from the injected `Clock`; expiry checked on the server side at transition
    time, not trusted from payloads.

---

## 11. Testing helpers

`viewportai.hitl.testing` / `@viewportai/hitl/testing`. Fakes keep the **real** policy engine and lifecycle and
replace only the humans, the store and the clock, so a test that passes means the policy really decides that way.

The production gate is bound when your module is imported (`@gate`). Tests must not have to rebuild it, so the
fake is **context-local**, the same pattern as core's ambient sink: inside a fake scope every `Gate` keeps its own
policy but answers through the script, a memory store and a `FakeClock`.

```python
def test_large_refund_needs_finance(approvals):           # pytest fixture: a fake scope for this test
    approvals.answer("approve")                            # or {"issue_refund": "deny"}, a list, a callable
    issue_refund("A-1002", 900)                            # the real, production-decorated function
    assert approvals.asked("issue_refund", args={"amount": {"gt": 50}})
    assert approvals.last.rules == ("large-refunds",)

def test_small_refund_never_asks(approvals):
    issue_refund("A-1001", 20)
    assert approvals.allowed("issue_refund")
    assert not approvals.asked()
```

```ts
import { fakeApprovals } from "@viewportai/hitl/testing";

test("large refunds are denied when finance says no", async () => {
  using approvals = fakeApprovals({ answer: "deny" });
  await expect(issueRefund({ order_id: "A-1002", amount: 900 })).rejects.toThrow(ActionDenied);
  expect(approvals).toHaveAsked("issue_refund", { args: { amount: { gt: 50 } } });
});
```

- Outside pytest: `with hitl.testing.fake_approvals(answer="approve") as approvals:` (sync and async). TS: `using`
  (explicit resource management) or `await fakeApprovals.run(opts, fn)`.
- `answer` is an answer string, a sequence consumed in order, a mapping by tool name, or a callable
  `(request) -> Review`. `"timeout"` advances the `FakeClock` past the deadline automatically. `strict=True` fails on
  any ask the script did not expect. `approvals.clock.advance("4h")` drives expiry by hand.
- `asked(...)`, `allowed(...)`, `denied(...)` take a tool and Matcher filters and return a core `MatchResult`:
  truthy when it passes, with a readable `repr` listing what was actually recorded when it fails, so plain `assert`
  reads well. Records: `approvals.requests`, `decisions`, `approvals.items`, `last`.
- Policy-only tests without running a tool: `hitl.testing.decide(policy, action)` and vitest
  `expect(policy).toDecide(action, "ask")`. YAML `tests:` blocks and `policies/*.test.yaml` are collected by the
  pytest plugin and a vitest helper.
- Vitest: `expect.extend(hitlMatchers)` with `toHaveAsked`, `toHaveAllowed`, `toHaveDenied`, `toDecide`.
- An explicit `fake_gate(policy, answer=...)` / `fakeGate({ policy, answer })` exists for code that builds gates
  per test.
- Scripted model fakes per stack (FOUNDATIONS 9) so adapter examples run with no API keys: a LangGraph fake chat
  model that emits a given tool call, an OpenAI Agents fake model, a Claude Agent SDK transport fake.
- `store_contract(make_store)` (section 8) and channel test kits: `slack_request(...)` builds correctly signed Slack
  interaction requests for testing a mounted `gate.webhooks()`.

---

## 12. What HITL needs from core

Aligned with `core/DESIGN.md` (v0.1 design, Nov 25). Already provided there and used as is: sync `match` /
`compileMatcher` with `MatchFailure { path, operator, message }`, the `fields` operator and the mixed-key load
error (which closes a fail-open typo hole for policies), JSONPath subset, RE2, case folding, `loadYaml` with
`locate(path)`, `parse`/`validate`/`defineValidator`, `ViewportError`/`SpecError`/`SpecIssue`, `newId`, `Clock`,
`FakeClock`, `SequentialIds`, `canonicalJson`/`canonicalDigest` (receipt rules), sync SHA-256, `Tool`,
`defineTool`/`@tool`, `ToolMiddleware`, `wrapTool`, `compose`, `emit`, `span`, `ApprovalEvent`.

Asks (proposed additions to core v0.1):

| Ask | Why | Shape proposed |
|---|---|---|
| **Tri-state matching** with Kleene logic | Fail-closed rules (3.6). Deriving it from failure kinds is unsound: `not: { gt: 50 }` on the string `"900"` would pass and an allow rule would match. `not(indeterminate)` must stay indeterminate; `any_of` is true if any is true, else indeterminate if any is indeterminate | `match(spec, value, { tristate: true })` returns `MatchResult` with `outcome: "match" \| "no_match" \| "indeterminate"` and `indeterminate: MatchFailure[]`. Indeterminate = a typed operator applied to the wrong JSON type, or a JSON-in-string parse failure. Missing keys stay `no_match` |
| **RFC 8785 JCS** | Args digests. `canonicalJson(..., { strictKeys: false })` still rejects floats, and tool args have floats. JCS is a published standard, so third parties can verify digests | `jcs(value): string`, `jcsDigest(value): "sha256:<hex>"` (UTF-16 key order and ECMAScript number printing per RFC 8785) |
| **Operator allowlist at compile time** | Reject `judge` in policies at load time with file:line, not at evaluation | `compileMatcher(spec, { at, operators?: Set<string> })` or `compiled.operators` |
| **`glob` operator** | Tool name patterns (`mcp__github__*`); Test can use it for tool names too | `{ glob: "delete_*" }`: `*` any run of characters, `?` one, `[...]` class, anchored, strings only |
| **`Duration`** | Human durations in authored YAML (`timeout: 4h`, `per: 24h`) | `parseDuration("4h") -> ms`, `formatDuration(ms)`, schema `duration/v1` (`^[0-9]+(ms\|s\|m\|h\|d)$`) |
| `ApprovalEvent` additive fields | 9.2 | `call_id`, `rules`, `reason`, `risk`, `wait_ms`, status `allowed` in the generated type |
| `ToolContext.call_id` | Idempotency keys and digests need the framework's tool call id when a middleware runs | field on `ToolContext` |

OTel is out of scope in core, so HITL carries its own tiny optional tracer helper (no-op without
`@opentelemetry/api` / `opentelemetry-api`). HMAC and Ed25519 use WebCrypto in TS (edge safe) and stdlib `hmac` /
the `cryptography` extra in Python.

---

## 13. Module map

```
hitl/
  spec/schemas/hitl/{policy,approval,review,receipt}/v1.json
  spec/conformance/{policy-eval,lifecycle,receipts,signatures}/   # vectors both languages must pass
  ts/src/
    index.ts                 Gate, Action, Decision, Authorization, Approval, Review, errors, types, approve/deny
    policy/                  schema, load, normalize (sugar, shorthand, merge), evaluate (pure), limits, lint, explain, who-can, digest
    approval/                lifecycle (pure state machine), requirements, reviews, consume, grants, idempotency, identities
    approvers/               human, auto, chain, quorum
    channel/                 Channel, Receiver, ApprovalRequest rendering helpers
    store/                   interfaces, memory
    receipts/                chain, writer (file), verify
    crypto/                  hmac, link tokens, standard-webhooks (WebCrypto only: edge safe)
    events.ts otel.ts
    cli/                     viewport-hitl: init, check, explain, who-can, test, pending, approve, deny, receipts verify
    sqlite/  postgres/  redis/                        @viewportai/hitl/{sqlite,postgres,redis}
    cli-channel/ slack/  webhook/  web/                @viewportai/hitl/{cli,slack,webhook,web}  (channels)
    langgraph/  claude-agent-sdk/  openai-agents/  ai-sdk/  mastra/
    testing/                 fakeApprovals, fakeGate, decide, hitlMatchers, storeContract, slackRequest, scripted models
  python/src/viewportai/hitl/
    __init__.py              same public surface; adapters and built-ins reachable lazily as hitl.langgraph, hitl.sqlite...
    policy/ approval/ approvers/ channel.py store/ receipts/ crypto/ events.py otel.py _cli.py
    sqlite.py postgres.py redis.py cli.py slack.py webhook.py web.py
    langgraph.py claude_agent_sdk.py openai_agents.py pydantic_ai.py
    testing.py pytest_plugin.py
```

- Subpaths follow FOUNDATIONS slugs: `@viewportai/hitl/claude-agent-sdk` is `viewportai.hitl.claude_agent_sdk`.
  Every adapter exports the framework's own concept by name (`middleware`, `hooks`, `canUseTool`, `tools`,
  `approval`, `toolset`) plus `resumer`, so TS users write named imports and alias only when mixing adapters.
- The CLI channel is `@viewportai/hitl/cli` (`viewportai.hitl.cli`); the command-line tool is internal and exposed
  only as the `viewport-hitl` binary.
- Python: lazy attribute access (`hitl.langgraph`, `hitl.sqlite`) through module `__getattr__`, plus
  `if TYPE_CHECKING:` imports of every submodule in `__init__.py`, so pyright and mypy strict see them. Optional
  deps load only when used. Extras: `viewport-hitl[slack,postgres,redis,langgraph,claude-agent-sdk,openai-agents,
  pydantic-ai,otel,sign]`. TS SDKs are optional peers.
- Main entry stays small and edge safe: no Node built-ins in `index.ts` (policy file loading is a Node-only helper
  selected by the `node` export condition; edge users pass inline policies or `Policy.parse`).

---

## 14. Parity table

| Concept | Python | TypeScript |
|---|---|---|
| Gate | `hitl.Gate()`, `hitl.Gate("policies/")`, `hitl.Gate(store=..., channels=[...])` | `new Gate()`, `new Gate("policies/")`, `new Gate({ policy, store, channels })` |
| Inline policy | `hitl.Gate({"issue_refund": "ask"})` | `new Gate({ policy: { issue_refund: "ask" } })` |
| Gate a function | `@gate` / `@gate(name=..., resource=...)` | `gate.tool({ name, input_schema, execute })` |
| Middleware | `gate.wrap(tool)` | `gate.wrap(tool)` |
| Evaluate only | `await gate.evaluate(action)`; pure `policy.evaluate(action, facts)` | same |
| Full lifecycle | `await gate.authorize(action, wait=False)` | `await gate.authorize(action, { wait: false })` |
| Answer | `await gate.respond(id, hitl.approve(by="slack:U1"))` | `await gate.respond(id, approve({ by: "slack:U1" }))` |
| Denial error | `hitl.ActionDenied` | `ActionDenied` |
| Policy from text | `hitl.Policy.parse(text)` | `Policy.parse(text)` |
| Stores | `hitl.memory()`, `hitl.sqlite(path)`, `hitl.postgres(dsn)` | `memory()`, `sqlite(path)`, `postgres(dsn)` from subpaths |
| Channels | `hitl.cli()`, `hitl.slack(...)`, `hitl.webhook(...)`, `hitl.web(...)` | same names from subpaths |
| Inbound | `gate.webhooks()` (ASGI) | `gate.webhooks()` (Fetch handler) |
| Test scope | `approvals` fixture, `fake_approvals(...)` | `using approvals = fakeApprovals(...)` |
| Assertions | `assert approvals.asked(...)` | `expect(approvals).toHaveAsked(...)` |
| Options | snake_case kwargs (`deny_message`) | camelCase (`denyMessage`) |
| Wire, YAML, tool `input_schema` | snake_case in both | snake_case in both |

---

## 15. Scope

**v0.1 ships:** policy engine (rules, shorthand, limits, named risk scorers, tenant overlays), lifecycle with
consume, grants, identities, approvers `human`/`auto`/`chain` (in-process)/`quorum`, channels CLI, Slack, webhook,
signed links (`web` primitive without the page), stores memory, SQLite, Postgres (Harrison needs it; pending owner
yes, see 17), file and SQLite receipts with `verify`, adapters LangGraph (Py + TS), Claude Agent SDK (Py + TS),
OpenAI Agents SDK (Py + TS), Vercel AI SDK, testing helpers, CLI.

**Designed now, ships in v0.2:** timed escalation, Redis store, Ed25519 checkpoint signing, the `web` approval page,
Mastra and Pydantic AI adapters, one approval card for several parallel calls (`Channel.deliver` takes a batch),
`ask_human(question, to=...)` for asking a person for input rather than approval (same channels, store and
receipts; the HumanLayer `human_as_tool` idea), `viewport-hitl mcp-proxy` (gate any MCP server with no code changes,
reaching stacks without an adapter), stateless signed approvals for edge deployments where the UI is the channel
(AI SDK `experimental_toolApprovalSecret` style).

**Out of scope:**
- Hosted approval inbox or SaaS.
- LLM approvers, email and Microsoft Teams channels (the interfaces support them; users can write them).
- A general authorization language (Rego, Cedar). HITL policies are Matchers on purpose: readable by the people
  who approve. An `auto` approver can call OPA or Cedar.
- Output guardrails (checking tool results). HITL gates side effects before they happen.
- Gating model calls themselves (prompts). Only tool calls and explicit `authorize` calls.

---

## 16. Deviations from FOUNDATIONS and proposed changes

1. **`approval` event extended** with `call_id`, `rules`, `reason`, `risk`, `wait_ms`, and status `allowed`;
   `approval_id` optional. One event per gated action, including policy-only outcomes, so Test can assert on
   allows and denials too. Additive within trajectory v1. Proposed: update 2.3's example.
2. **`ActionDenied` (`hitl.denied`) replaces the `ApprovalDenied` example** in FOUNDATIONS 6: policy denials have
   no approval, so the name follows the action. `ApprovalPending` (`hitl.approval_pending`) is the second raised
   carrier of an outcome, for the same reason 6 allows one: a gated callable must stop. Proposed: update 6's example.
3. **Decision carries `effect` and all winning `rules`**, not one rule id: several ask rules combine (3.3).
   In YAML the effect is the rule's key (`ask: issue_refund`), so there is no `decision:` key to disagree with.
4. **"Response" is called Review** (`answer` field), to avoid the Fetch `Response` clash in TS and Test's `Verdict`.
5. **Receipts store `args_digest`, not args**, and HITL needs RFC 8785 JCS from core next to canonical JSON v1.
6. **Core asks** (section 12): tri-state Matcher with Kleene logic, RFC 8785 JCS, `glob` operator, operator
   allowlist at compile time, `Duration`, `ToolContext.call_id`, additive `ApprovalEvent` fields. Proposed: add to
   3.1.
7. **Approval single use is a field** (`consumed_at`), keeping FOUNDATIONS' status list unchanged.
8. **`tenant`** joins the Action as a first-class optional field (FOUNDATIONS 2.2 lists actor, resource, context).
9. **TS SQLite** needs Node >= 22.13 for unflagged `node:sqlite`, or the `better-sqlite3` optional peer. FOUNDATIONS
   says Node >= 22. Proposed: keep >= 22 and document the store's requirement.

---

## 17. Open decisions

1. Postgres in v0.1 (recommended, for Harrison) or v0.2. **Decided: v0.1 (packages lead approved, Nov 25; owner can veto).**
2. `viewport-hitl` CLI in both packages (recommended: Python-only shops need `receipts verify` without Node; one
   command set pinned by conformance) or TS only, as the reviewer suggested.
3. `gate.tool({ input_schema })` follows core's `defineTool` key; the reviewer preferred `inputSchema`. Decide once
   with core, for every package.
4. Code-defined rules (`@gate(ask=lambda amount, **_: amount > 50)`, OpenAI `needsApproval` style). Convenient, but
   policies stop being data (no `explain`, `who-can` or digest coverage). Deferred unless the owner wants it.

---

## Review log

**api-designer pass 1 (2026-11-25).** Findings and resolutions:

| Finding | Resolution |
|---|---|
| Quickstart YAML taught complementary `lte`/`gt` rules; examples referenced an undefined `payments` | Rewrote: broad `allow`, narrow `ask`; runnable bodies (1.1, 1.2) |
| `decision:` in YAML vs `Decision.effect` in code | Effect is the rule key (`allow:` / `ask:` / `deny:` a tool pattern); rules are a map keyed by id (3.1, 3.2) |
| Invented TS namespace aliases (`hitlLangGraph`...) | Named imports from subpaths; adapters export framework-native names (1.2, 13) |
| `new Gate("path")` missing in TS; `input` vs core's `input_schema` | Both accept a positional path; `input_schema` per core (open decision 17.3) |
| Already gated tools passed to adapters would double-gate | Adapters detect and unwrap gated tools (1.2) |
| Claude one-liner denies built-in tools under default deny | `only=` filter and `viewport-hitl init --tools` (1.2, 3.7) |
| `evaluate` claimed sync but needs store IO | `gate.evaluate` async; pure `policy.evaluate(action, facts)` (2.2) |
| `Response` type clashes with Fetch; `verdict` clashes with Test | Merged into `Review { answer }` (4.3) |
| `ApprovalDenied` raised for policy denials | `ActionDenied` (`hitl.denied`) (2.4, 16.2) |
| Lazy `hitl.langgraph` invisible to type checkers | `TYPE_CHECKING` imports (13) |
| No zero-arg convention, no inline policy | `Gate()` loads `policies/`; shorthand mapping (1.1, 3.2) |
| `approvers.allow` reads like an effect | Renamed `members` (3.1) |
| Multi-file merge unspecified | Union, duplicates are errors, most restrictive default, tenant overlays only tighten (3.3) |
| No dynamic approver routing | `to: $.context.account_owner` (3.1) |
| Summed matcher risk over-built | Cut; named scorers only (3.4) |
| **Fail-open:** resume grants without re-evaluating | Consume re-evaluates current policy, reserves limits, single use (5.2) |
| **Fail-open:** edits could inherit approval for a different rule | New requirements from an edit must be met (4.4) |
| **Fail-open:** digest excluded context | Digest includes the context the policy reads (2.1) |
| Self-approval compared different id namespaces | `identities` resolver; best-effort documented without it (4.1) |
| Calls without `call_id` coalesce | Per-invocation nonce in wait mode; `key=` required in suspend mode (2.1, 5.1) |
| `use_by` 15m loops in suspend mode | Defaults to the approver timeout from decision (4.1) |
| Receipt failure after execution undefined | Pre-execution entries fail closed; `executed` retried then `hitl.receipt_lost` (3.6) |
| Tests could not swap the import-time gate | Context-local `approvals` fixture / `fakeApprovals` (11) |
| `asked()` returned a bare bool | Returns core `MatchResult` (11) |
| Missing analysis like Cedar / `opa test` | `who-can` query, policy tests (3.7) |
| Scope: Ed25519, timed escalation, web page, Mastra, Pydantic AI over-scoped | Moved to v0.2, designed now (15) |
| Under-scoped: ask_human, tenants, batch cards, reload, mcp-proxy, init | Tenants and reload in v0.1; others designed for v0.2 (15) |
| AI SDK `toolApproval` async support unverified | Kept as a build-time check with a sync fallback (7.5) |
| Code-defined rules (`@gate(ask=...)`) | Deferred, open decision 17.4 |

---

## Build amendments (from the build, Nov 25)

Recorded here because the build found better shapes than the design text; each keeps the security properties.
1. `respond` also returns `rejected` (non-member, self-approval, digest mismatch, already expired). Not an
   exception: the channel renders it.
2. Store CAS is `update(next, expected_version)` with the full record, no `appendReview`/patch shape. Simpler for
   third-party stores and the contract suite covers races.
3. Consume-time re-evaluation is a `decision` receipt with `phase: consume`; the receipt kinds stay those of 9.1.
4. Approvals carry `bound_paths`, `nonce`, `superseded_by`. A stale `use_by` creates a new approval linked through
   `superseded_by`. Exact grants bind a match digest that excludes the call id.
5. `quorum()` in code counts code approvers; a quorum of people is YAML `quorum:` with `members`.
6. An unregistered risk scorer scores 100 at runtime (fail closed); it is a load error when `scorers` is passed to
   the constructor. Link tokens sign JCS-encoded claims so tokens are byte-identical across languages.
7. `who-can` is not in v0.1 (moved to v0.2): it could not be built honestly yet.
8. `authorize(..., consume=False)` is the hook mode used by adapters: decide only; the execution wrapper consumes.

9. Args are validated by core before any middleware when a tool has a JSON Schema `input_schema` (core c0ec5dc):
   a gated tool with bad args raises core's `SpecError` (`core.tool_args_invalid`) before the gate runs.
   `hitl.invalid_args` (deny before any rule) still applies to direct `authorize(..., input_schema=...)` calls.
10. Every timed wait (wait-mode expiry, store polling, scorer timeouts, receipt retries) sleeps on the injected
    `Clock` (`clock.sleep`), so a `FakeClock` drives long-horizon approvals with no real waiting.
11. Adapters, verified against the real SDKs (Nov 25: @langchain/langgraph 1.7.5, langchain 1.6.8,
    @anthropic-ai/claude-agent-sdk 0.3.332, @openai/agents 0.22.0, ai 7.0.182):
    - LangGraph: `createAgent` accepts only LangChain tools, so core or gated tools go through
      `tools(gate, [...])` first (the middleware skips tools that gate themselves). LangChain wraps middleware errors
      in `MiddlewareError`; `hitl.checkpointer_required` is its `cause`. A re-interrupt after an early wake-up gets
      a new interrupt id; `resume()` reads the latest ids. `resumer(graph)` returns an `on_decided` hook.
    - Claude Agent SDK: `defer` is honored only in non-interactive runs with one tool call per turn; otherwise the
      call falls through to Claude's own permission flow. **Wait mode is the default**; `mode: "suspend"` is opt-in
      and falls back to wait when two calls are in flight. Hooks set `onFailure: "block"` (the SDK default lets a
      throwing hook's tool run: fail open). Hook timeout default is 600s in SDK and CLI. The SDK matcher is an exact
      string or unanchored regex, so `only` globs compile to anchored regexes and are re-checked with core `glob`.
      SDK MCP handlers get no `tool_use_id`: `tools(gate, defs, { server })` binds through a ticket keyed by tool
      name and args digest; a call with no matching ticket is refused. Built-in tools have no wrapper, so the hook
      consumes and PostToolUse / PostToolUseFailure settle limits and the `executed` receipt.
    - OpenAI Agents: tool input guardrails run after approval (unless `preApprovalInputGuardrails`), so
      `needsApproval` is true only while an approval is pending and the guardrail refuses anything not granted.
      Approval key scope defaults to `-` plus the call id (`scope` overrides). `onApproval` (hosted MCP) settles on
      approve, so its `executed` receipt records the hand-off.
    - Vercel AI SDK: call-level `toolApproval` exists and may be async; approval keys use `toolCallId` (`approvalId`
      is not visible inside `toolApproval`). `responses()` answers only requests without a tool result, strips
      client-sent approval responses and writes the store's decision. `uiChannel()` moves to v0.2.

12. **Invariants** (additive, packages lead approved; one document shared with Evals `expect.invariants`, schema
    `invariant/v1` owned by core). Policies gain a top-level `invariants:` list of temporal rules enforced before
    each side effect, at authorize and again at consume/redeem with fresh history:
    ```yaml
    invariants:
      - name: one charge per booking
        each: { tool: charge_card }
        limit: { max: 1, by: $.args.booking_id }
      - name: no sms without a grant
        each: { tool: send_sms }
        after: { tool: record_grant }
        same: { $.args.customer_id: $.args.customer_id }
        effect: ask                # default deny
    ```
    Operators `never`, `after`, `not_after`, `limit { max, by?, per?, sum? }`; `same` (string, list or map),
    `scope` (`thread | session | actor | tenant`, default thread), `effect` (`deny | ask`). `followed_by` cannot be
    enforced before the fact: a load error in HITL (`invariant_not_enforceable`), asserted after the run by Evals.
    Decisions name `invariant:<name>`. Fail closed: missing scope key, unresolved `same`/`by` paths (also when both
    sides lack the path), non-numeric `sum`, unavailable history. Limit invariants count through atomic limit
    reservations; `after`/`not_after` read a `HistoryStore` that records only the paths invariants reference,
    bounded per scope (`max_entries`, default 10,000, plus optional retention). Windows: `now - per <= at <= now`.
    HITL counts its own allow and consumed approvals as `allowed`/`approved` approval events, exactly the events it
    emits into trajectories, so Evals and HITL see the same facts. Shared conformance vectors in
    `spec/conformance/invariants/` give the same verdict in both packages.
13. `gate.redeem(action)` redeems an existing approval and never creates one (`hitl.not_approved`); execution
    wrappers use it, so tampered args are refused without notifying approvers. One `approval` event per outcome
    (deduplicated by adapter, scope, tool, call id and status); `tool_call_id` comes from core `currentSpanId()`.


14. Scope cuts found while documenting (v0.1 docs describe only what exists): receipts `include_args` /
    `args_jcs` move to v0.2; `receipts verify --public-key` and signed checkpoints are v0.2 (as planned); timed
    escalation (`escalate:`) is validated and reserved, not active; `init --tools` takes a file, not a module;
    Python `openai_agents.require_approval(gate)` is not built because the SDK's local MCP `require_approval`
    callable never sees args or a call id (pass MCP tools through `tools(gate, ...)` instead), and a Python hosted-MCP
    `on_approval` is v0.2. The CLI one-off form is `npx @viewportai/hitl <command>`; it works from a packed tarball
    once `@viewportai/core` is a published version (today a `link:` dependency).

## Durable execution (Harrison feedback, Nov 25; additive)

Durable runtimes (DBOS, LangGraph, Temporal) run each step at least once and recover in other processes. HITL
therefore never assumes one run is one process. These are additive and built in both languages with conformance.

**D1. Re-entrant consume and settle by id (CR-HITL-1).**
- `authorize(action, consume=True, execution_key=k)` / `{ consume: true, executionKey: k }` (also on `redeem`).
  Consume records an **execution** under `k` in the store, put-if-absent: `{ key, approval_id?, action_digest,
  reservations, status: consumed | settled, ok?, error_type?, consumed_at, settled_at? }`. A later consume with the
  same `k` and the same action digest returns the same granted `Authorization` (`consumed: true`) without reserving
  again or re-checking single use. Same `k` with a different digest: denied `hitl.execution_key_mismatch`. A consumed
  approval redeemed under a different `k`: `hitl.already_used` (unchanged).
- `gate.settle(k, ok=..., error_type=None)` / `settle(k, { ok, errorType })`: idempotent; commits (ok) or releases
  (failed) the reservations recorded under `k`, appends invariant history and writes the `executed` receipt exactly
  once. Works from any process that shares the store. Unknown `k`: `HitlError("hitl.unknown_execution")`.
  `Authorization.succeeded()` / `failed()` call `settle` under the hood; without an explicit key the gate generates
  one, and adapters derive a deterministic key `<adapter>:<scope>:<call_id>:<action_digest>`.
- Unsettled executions keep their reservations until `reservation_ttl`, then `sweep()` releases them and records
  `executed` with `error_type: "hitl.unsettled"`.
- Stores gain execution records (memory, sqlite, postgres); `storeContract` covers put-if-absent races and
  idempotent settle. `hitl.testing.durable_contract(make_gate)` / `durableContract(makeGate)` injects crashes before,
  between and after consume, effect and settle (a fresh gate on the same store models a new process) and asserts:
  the effect is reported granted on recovery, reservations are committed exactly once, exactly one `executed`
  receipt, no leaked reservations.
- Conformance: `spec/conformance/durable/` scenario vectors (ordered steps: authorize/consume with key, crash, new
  gate, consume again, settle, settle again; expected outcomes, usage and receipt kinds).

**At-least-once behaviour of every effectful operation (FOUNDATIONS 12.1).** Each row says what a repeat does and
which key makes it safe. Nothing that must survive a step boundary lives only in a closure: an `Authorization`'s
settle is reachable by `execution_key` from any process.

| Operation | Runs twice | Idempotency key |
|---|---|---|
| `authorize` (evaluate, create approval, deliver) | Same approval returned (`create_or_get`), deliveries recorded and not repeated, decision receipt may repeat (it records an evaluation, not an effect) | `<key or adapter:scope:call_id>:<action_digest>` |
| `authorize(consume=True)` / `redeem` | With a host `execution_key` (a durable identity such as `<workflow_id>:<step_id>`, never client data): the same granted `Authorization`, no second reservation, settle by key. With a key the gate derives: refused `hitl.execution_in_progress` (retryable) while the first consume's lease is live; the holder renews it (`renew` / `keep_alive`, every lease/3 while the tool runs; wrappers do this automatically); after a lapse exactly one caller takes over (CAS on owner); lease time comes from the store's clock (Postgres `clock_timestamp()`); settle is owner-bound, so a stale holder's settle is refused (`hitl.execution_lost`). Settled keys: `hitl.already_used`. Keys are checked against the tenant | `execution_key` |
| `settle` | No-op after the first; commit or release and the `executed` receipt happen once | `execution_key` |
| `respond` | `duplicate`, never a second transition | `review.id` (Slack action id, `webhook-id`, link token id) |
| `cancel` | Returns the terminal approval; no second transition | approval id + CAS `version` |
| `sweep` | Expiry and takeover transitions are CAS; an overdue unsettled execution is settled once with its usage committed (fail closed) and `executed` ok false `hitl.unsettled`; a repeated sweep changes nothing | approval id / execution key + `version` |
| Channel delivery | Skipped when a delivery for that channel is already recorded on the approval | approval id + channel name |
| `on_decided` hooks | At-least-once within the process (retried with backoff on the injected clock, `hook_retry`; Python sync callers retry on a background loop after one inline attempt); hooks must be idempotent; the shipped resumers are (they send a wake-up, the decision is read from the store). A process crash between decision and hook loses the retry in v0.1; a durable outbox retried by `sweep()` is v0.2. Hosts that need it today call `sweep()` and resume from `pending`/`get` | approval id |
| Grant creation (`remember`) | Stored once per review | `review.id` |
| Receipt append | CAS on the chain head; a retried append after a lost ack is detected by entry id | receipt id |
| Approval events to the sink | Deduplicated per (adapter, scope, tool, call id, status) in process; across processes, ids are deterministic when the host seeds them | event id |

Deterministic ids: `Gate(ids=...)` takes core's `IdGenerator`; hosts seed it from their execution identity
(`workflow_id`, `step_id`) so approvals, receipts and events created on a retried step get the same ids.

**Multi-tenancy (FOUNDATIONS 12.2) and CR-HITL-6.** `Action.tenant` partitions approvals, limits, grants, history
and idempotency keys today. CR-HITL-6 completes it: `Gate(policy_resolver=fn)` (`fn(tenant) -> Policy | path |
document`, sync or async) resolves the policy per tenant, cached by policy digest (never by mutable tenant state;
a tenant whose resolver fails is denied, `hitl.policy_unavailable`); receipt chains are keyed by tenant (one head
per tenant, so tenants never serialize on one append), with `receipts verify --chain <tenant>`; channels and events
carry `tenant`. Tested with two tenants on one worker: different policies, independent chains that verify alone, no
cross-tenant reads.

- Superseded by review fix C1 (b7362c9): derived keys are leased, not re-entrant; only host keys are. Original D1 note: when `adapter` and a call id are given, the gate derives the execution key
  `<adapter>:<scope>:<call_id>:<action_digest>` itself, so a framework re-firing the same call before it settles gets
  the same grant (indistinguishable from a crash retry, by design), and a key whose execution is already settled is
  refused (`hitl.already_used`), so a replay after the effect never runs twice. Effects that can run twice across a
  crash should key their own idempotency on `Authorization.execution_key`. `HitlStore` now includes
  `ExecutionStore` (required for third-party stores; unreleased, so not a break). Reviewer signature takes an
  `ApproverRef { name, permission?, members? }`; `Review.eligible_for` records which requirement a reviewer's yes
  satisfies. Webhook reviews are recorded as `webhook:<channel>:<by>`; `inbound_secret` verifies inbound reviews.

**D2. Pending approval event (CR-HITL-3).** At suspension (`wait=False` returning `pending`) the gate emits an
`approval` event with `status: pending`, `approval_id`, `decision: ask`, `rules`, `reason`. The terminal event on
resume carries the same `approval_id`. Dedupe stays per status, so one ask yields at most one `pending` and one
terminal event.

**D3. Reviewer eligibility from the host (CR-HITL-2).** `Gate(reviewer=fn)` / `new Gate({ reviewer })`,
`fn(approver_name, identity, approval) -> bool | Awaitable[bool]`. YAML `members` may be a list (as today) or
`{ permission: "<string>" }`, which is passed to the reviewer (as `approver.permission`). Rules: with a list, a review
needs list membership AND (when set) the reviewer's yes; with a permission, the reviewer decides; a permission with no
`reviewer` configured is a `PolicyError` at construction (never a runtime allow). A reviewer that throws or times
out rejects the review (`hitl.not_a_member`). Self-approval and digest checks stay in HITL and run first.

**D4. Streams (CR-EVALS-2, agreed with Evals).** In trajectories, "approvals" means `approval` events with
`decision: ask` (a human was asked, any status incl. `pending`; count asks by `approval_id`). "Gated" means every
`approval` event. HITL's testing helpers use the same meanings (`asked()` is decision ask).

### Backlog from Harrison (planned; v0.1 builds what fits after D1-D4)
- CR-HITL-4 (v0.1): facts in policy tests (`facts: { usage: {...}, grants: [...] }` in `tests:` blocks) and
  `explain --usage <rule>=<n>`, so `limit` rules are testable offline instead of indeterminate.
- CR-HITL-6 (v0.1, required by FOUNDATIONS 12.2; shape above): `Gate(policy_resolver=fn)` keyed by tenant, cached by policy digest; receipt chains
  keyed by tenant (`receipts verify --chain <tenant>`), so tenants do not serialize on one chain head.
- CR-HITL-7 (v0.1 if time): `gate.previewer(tool, fn)` producing `ApprovalRequest.preview`, bound into the action
  digest so the approver approves what they saw.
- CR-HITL-5 (v0.2): batch approvals (`authorize_many`, one card, one decision, per-action digests and consumes).
- CR-HITL-8 (v0.2): `ask_human` (already designed in section 15).
- CR-HITL-9 (v0.1, measure only): benchmark `gate.sync` against Postgres; add a long-lived loop runner if one
  `asyncio.run` per call is the bottleneck.

## Console requests (console/DESIGN.md 15.3, reviewed Nov 25; approved by the packages lead; all additive, scheduled after D1-D4 and invariants)

| Req | Verdict | Reason and shape |
|---|---|---|
| H1 receipt kind `operator_action` `{ action, target, by }` | Accept | One chain format for gate decisions and operator actions is what auditors want. Additive kind in `hitl/receipt/v1`; `receipts verify` treats it like any entry |
| H2 read-only stores and paged reads | Accept | `sqlite(path, readonly=True)` / `postgres(dsn, readonly=True)`: no migrations, no writes (writes raise `hitl.read_only`); `ReceiptStore.read(from_seq=, limit=)` pages in both languages |
| H3 public Standard Webhooks helpers | Already done | `@viewportai/hitl/crypto` and `viewportai.hitl.crypto` export sign and verify |
| H4 `@viewportai/hitl/console` `consoleChannel()` from `VIEWPORT_HITL_CONSOLE_URL` | Adapt | Ships as a `console` channel. The default approver uses it only by FOUNDATIONS 7 precedence: explicit channels, then `VIEWPORT_HITL_CONSOLE_URL`, then the terminal on a TTY, else fail closed (`hitl.no_approver`). An env var never overrides code |
| H5 Ed25519-verified reviews, `by` namespaced, typed messages | Accept, and generalize now | Security fix in v0.1 for every inbound path: a receiver never trusts a `by` it did not authenticate. `webhook` forces `by` into `webhook:<channel name>:<id>` so a holder of the shared secret cannot impersonate `slack:` members; inbound and outbound secrets are separate options (`secret` and `inbound_secret`, defaulting to the same value). Console reviews verify against Console's Ed25519 public key (WebCrypto in TS, the `[sign]` extra in Python), `by` is forced to `console:<user>`, and every message carries a checked `type` |
| H6 `ApprovalRequest.redacted: boolean`; edits as a patch | Accept the flag, reject the patch for v0.1 | The flag is additive. Patch edits over redacted args would let an approver change fields they cannot see; edits stay full `edited_args`, re-digested and re-evaluated, and are refused when the request was redacted unless the rule opts in (`edits: redacted`). Revisit patches over visible paths in v0.2 |
| H7 status pull both ways | Adapt | Console asks the gate: `gate.webhooks()` serves a signed `GET <base>/approvals/<id>` status. The gate asks Console: optional `Channel.status(delivery)` used by the wait loop and `sweep()`. `on_decided` deliveries retry with backoff on the injected clock instead of firing once |
| H8 tenant filters on store reads | Accept (part of CR-HITL-6) | `list(tenant=...)` / `pending(tenant=...)` filter approvals by tenant (one or a list); receipts are read per tenant chain (`read(chain=tenant, from_seq=, limit=)`). With H2 read-only opening, a Console role sees only the tenants it is given. Filters run in the store query (SQL `WHERE tenant = ANY(...)`), never after fetching |


## Adversarial review round 1 (Nov 25): fixes

Every finding was reproduced in both languages and fixed with a regression test and, where observable at the gate
API, a shared vector. TS commits listed; Python mirrors each with zero conformance divergence.

| Finding | Fix |
|---|---|
| C1 one approval redeemable N times before settle (derived execution keys re-entrant; AI SDK client replays) | Execution records carry `owner`, `lease_until`, `reentrant`. Host-passed `execution_key` stays re-entrant; derived keys are refused `hitl.execution_in_progress` (retryable) while the lease (`execution_lease`, default 5m) is live, then taken over by exactly one caller (`takeover_execution` CAS). Execution keys are checked against the tenant; `settle(key, tenant=)`. (b7362c9) |
| H1 tool grants escalated across rules, approvers and quorum | `Grant.requirements` records the rule x approver pairs satisfied; a grant applies only when every pair of the new decision is in it; rule `grants: false`. (853e1e9) |
| H2 one review satisfied several requirements; web links ignored their approver | Requirements merge per approver (`Requirement.rules`, max quorum); one person (`Review.identity`) counts once per approval toward the first unsatisfied eligible requirement; link reviews count only for `for_approver`; links attach only to the issuing channel's approvers; lint `hitl.shared_secret_quorum` for quorum > 1 on webhook channels. (2dacaa5) |
| H3 `decided_via` trusted from review input | `ReviewInput` keeps only id, answer, by, reason, message, edited_args, remember, digest; `decided_via` only from `RespondOptions.via` / `trusted`. (987eb97) |
| H4 identity resolver failure failed open on self-approval; hang | Resolver error, bad result or timeout (`identities_timeout_ms`, 5s on the clock) rejects the review `hitl.identity_unavailable`. (297db33) |
| M1 limits forgot in-flight effects after the reservation TTL | Reservations of a consumed execution are held until settled (`hold`); `commit` upserts; sweep of an overdue unsettled execution commits usage (fail closed) and records `hitl.unsettled`. (e1901b9) |
| M2 tenant overlays loosened default deny | Result is the most restrictive of base-only (with its default) and base+overlay; overlay `on_timeout: allow` is a load error. (0cc33af) |
| M3 no default secret redaction | Default `redact` masks secret-named keys and token-shaped values with `[redacted]` in deliveries and persisted args; digests stay over the frozen args; `redact: false` opts out. Shared vector suite `redact/`. (0e7a817) |
| M4 client-controlled ids in AI SDK / Pydantic AI | Adapters require `scope` or an `action` hook (`hitl.scope_required`). (60c1767) |
| M5 Claude hook timeout below approver timeouts | Default hook timeout = max policy timeout + 30s; docs no longer claim unverified SDK timeout behavior. (848b3e2) |
| Low | `gate.wrap` ignores per-call consume/key options; byte-bounded streamed webhook bodies (413); `args: null` is `{}`; integers beyond +/-(2^53-1) are `hitl.invalid_args`; JCS partition keys; invariant history writes retry then `hitl.history_lost`; docs say host UIs must pass the digest the reviewer saw. (10de5ee, 2dbbdef) |

New codes: `execution_in_progress`, `identity_unavailable`, `scope_required`, `history_lost`,
`shared_secret_quorum`, `overlay_on_timeout_allow`. New options: `execution_lease`, `identities_timeout_ms`,
`hook_retry`, `status_interval`, `policy_resolver`. New optional store methods: `takeover_execution`, `hold`,
`find_by_key_prefix`.


## Adversarial review round 2 (Nov 25): fixes

| Finding | Fix |
|---|---|
| N1 (high) a remembering reviewer's grant covered requirements others satisfied, incl. quorum > 1 | A grant covers only the requirement the remembering person's own review counted toward, and only quorum-1 requirements (`{rule, approver, quorum: 1}`); raising quorum voids it. (459cce4) |
| N2 lease lapsed during a long effect; stale owner could settle | `renew` / `keep_alive` (wrappers renew every lease/3); settle owner-bound for derived keys (`hitl.execution_lost`). (e417b44) |
| N3 lease expiry on per-process clocks | Postgres does lease arithmetic in SQL on `clock_timestamp()`; stores take `lease_ms`. (806db09) |
| N4 value redaction hid attacker text; missed secrets | Only whole-string credential tokens are masked; masks are `[redacted sha256:<12 hex>]`; wider key list with `_password`/`_secret`/`_token` suffixes; userinfo URLs mask only the password. (6fd6818) |
| N5 greedy assignment deadlock | Maximum bipartite matching of people to requirement slots, deterministic order. (21643ef) |
| N6 shared-secret webhook quorum | A webhook channel is one person; quorum > 1 on a webhook channel is a `PolicyError` (`shared_secret_quorum`). (2b406ad) |
| N7 OpenAI adapter scope | `scope` or `action` required (`hitl.scope_required`). (dec8fd9; Python 08cf021) |
| N8 Claude hook timeout | Wait bounded per call to min(hook timeout, tenant policy timeout) - 10s, then deny `hitl.hook_timeout`. (7437b11) |
| N9 sweep vs takeover | Due executions need both the reservation TTL and a lapsed lease. (0a24e5f) |


## Adversarial review round 3 (Nov 25): fixes

No approval bypass remained; every round 1 and 2 repro fixed in both languages.

| Finding | Fix |
|---|---|
| R1 (high) redaction marker was an unsalted SHA-256 prefix (crackable for low-entropy secrets) | Markers are `[redacted hmac:<12 hex>]` with HMAC-SHA256. Key: explicit `redact_key` / `VIEWPORT_HITL_REDACT_KEY` (production) > a key persisted per store and tenant (`hitl_secrets`, put-if-absent; stable across processes) > a per-gate random key for stores without secret support (warned). Explicit rotation only; the key never leaves the store. Markers never feed digests (digests are over the unredacted frozen args). (29bb1aa) |
| R2 one failed renewal ended keep-alive | Renewal errors retry with backoff until the tracked lease end; stop only on a definite loss. Python runs keep-alive on a background loop so blocking sync tools cannot starve it. (7ddb92d; Python ecafc32) |
| R3 Postgres wait-mode pool deadlock | One shared LISTEN connection per store, fanned out by approval id, reconnecting with backoff while waiters poll. (72ec1dc) |
| R4 history_lost failed open | The affected scopes are tainted (in process and in the store); `after` / `not_after` / limit invariants there deny `hitl.history_unavailable` until `clear_history_taint(scope, by)`, recorded as an operator_action receipt. (5ddbfb3) |
| R5 key-name masking hid free text | Under secret keys only whitespace-free strings up to 512 code points, numbers and booleans are masked; objects are walked; with an input schema, suffix matches apply only to declared keys. (77f1efe) |
| R6 rule-level quorum over a webhook approver | Same `shared_secret_quorum` PolicyError. (710c122) |
| R7 sweep raced a takeover | Sweep settles only after the lease has lapsed (store clock) or for host keys; docs: derived keys settle through the Authorization. (de2bba3) |


## Adversarial review round 4 (Nov 25): fixes

Every earlier repro held except one regression from round 3's R5 rule.

| Finding | Fix |
|---|---|
| F1 (high, regression) secrets containing whitespace under secret keys were shown | Final redaction rules, pinned by vector cases built from every redaction repro of rounds 1-4: exact secret keys (password, authorization, cookie, token, pin, ...) mask any scalar and walk structures; suffix keys (`_password`, `_secret`, `_token`) behave as exact when the tool's input schema declares them, else mask only secret-shaped strings; whole-string credential tokens masked by value; free text containing token-like pieces is shown. (44a6744) |
| F2 store readers could read the HMAC key | Production key: explicit master key (`redact_key` / `VIEWPORT_HITL_REDACT_KEY`), per-tenant keys derived by HMAC, nothing stored. A shared store with the default redactor and no key fails at construction (`hitl.config_invalid`) unless `redact_key: "store"` opts into the persisted dev fallback (warned). Read-only stores refuse secrets. Memory stores use a per-gate key. (68e16b2) |
| F3 taint lost when the outage also blocked the taint write | Write-ahead history: a pending entry per scope is written at consume and finalized at settle; pending counts for `not_after`/limits and never satisfies `after`; failed taint writes retry in the background. (ac0b983) |
| Low: OpenAI forged RunState could mint approval requests | `resume` decides restored interruptions with `create: false`. (cc6f50e) |
| Low: Claude tickets across sessions | Tickets carry their session; an unbound server refuses `hitl.ticket_ambiguous` when identical calls from several sessions wait; `tools(..., session=)` binds per-session servers. (Python 4c56610, TS b0b046e) |
| Low: suffix keys without a schema | Accepted and documented: declare tool input schemas. |


## Redaction guarantee and the review closing rule (packages lead, Nov 25)

- **Guarantee: declared secrets.** A field declared secret is always masked, in every shape (any scalar, and whole
  objects or arrays), in channel deliveries and persisted approvals. Declare it in the tool's input schema
  (`"x-viewport-secret": true`, also honored: `"writeOnly": true`, `"format": "password"`) or in the policy
  (top-level `secrets:` mapping a tool pattern to core JSONPath paths, for example
  `secrets: { "payments_*": ["$.args.card.number", "$.args.cvv"] }`). This is the documented way to guarantee
  masking.
- **Defence in depth: heuristic detection** (secret key names after normalization, name/value pair shapes,
  `NAME=value` strings, whole-string credential tokens). Best effort, documented with the published list of what
  it covers.
- **Review severity from round 6 on:** a finding that is only "heuristic X misses pattern Y" is medium, provided
  declared secrets cover it and the docs say so. Highs stay highs for anything that bypasses a declared secret, an
  approval or a digest, or crosses tenants. The review closes when no high or critical remains under this rule.


## Adversarial review round 5 (Nov 25): fixes

No bypass; every round 1-4 repro fixed.

| Finding | Fix |
|---|---|
| G1 (high, heuristic coverage) camelCase secret keys not masked | Keys normalized (camelCase/PascalCase split, lowercase, non-alphanumeric runs to `_`) before matching; `session_token`, `security_token`, `secret_key`, `signing_key`, `encryption_key`, `master_key`, `private_key_pem` added to the exact list. (b871610, 3d655f1) |
| G2 secrets as name/value data | `[name, value]` pairs, `{name or key, value}` records and `NAME=value` strings use the name's key rules. (b871610) |
| Guarantee | Declared secrets: schema `x-viewport-secret` / `writeOnly` / `format: password` and policy `secrets:` paths, masked in every shape, re-applied after custom redactors. (f50365a) |
| Lows | Master key >= 32 bytes, env value `store` refused (code-only dev mode), equality-oracle caveat documented (1f47110); Claude bound servers take only their own session's tickets (Python 16a6628, TS 058c930); `clear_pending_history` operator remedy with an operator_action receipt (c504f33). |


## Adversarial review round 6 (Nov 25): fixes, under the closing rule

| Finding | Fix |
|---|---|
| H6-3 (critical: approved args differed from executed) Pydantic AI digested `SecretStr` as `**********`, so a swapped card was charged | Adapters digest the validated value that executes (secrets revealed before JCS; non-JSON values refused), re-validate granted args and refuse `hitl.args_unstable` if they change; OpenAI TS binds the SDK-prepared input (feature-detected, peers pinned) and Python parses with the SDK's own function schema, prebuilt tools that could change args are refused. Core fixed `SecretStr` masking before middleware (core f492e12) and double validation (core 820bf83). A shared adapter conformance invariant in both languages proves executed == approved by JCS for every exported adapter, with mutation cases, and fails CI if an adapter lacks a fixture. (Python 409f452, 502ae72, 55c7b04; TS 3880a4e, 6040a3a) |
| H6-1 schema walker missed `$ref`, `anyOf`, maps, tuples | Local `$ref` with cycle guard (unresolvable = secret), any composition branch, if/then/else, properties/patternProperties/additionalProperties/unevaluatedProperties/dependentSchemas, prefixItems/items/contains. (TS eab049c; Python 621c065) |
| H6-2 adapters never passed tool schemas | `secrets_schema` (masking only) on authorize and redeem from every adapter. (Python 0c7b88b; TS 3880a4e) |
| H6-4 declared secrets leaked through reasons | Failure lines for masked paths are rebuilt without values (type only), across reasons, traces, explain, requests, stored approvals, events, receipts. (TS 37c9607) |
| Lows | Master key >= 16 distinct bytes; `clear_pending_history` scopes must match the caller's tenant (`hitl.tenant_mismatch`); docs for the secrets path subset and the custom-redactor caveat. (1975a78, 0e228d5) |
| Shared key (packages lead) | Redaction key decoding, per-tenant derivation (`viewport.redact:` label) and markers come from core (`decodeRedactKey` / `deriveRedactKey` / `redactionMarker`, core ade43ef), one scheme with core's trajectory masking; env `VIEWPORT_REDACT_KEY`, `VIEWPORT_HITL_REDACT_KEY` a deprecated alias. (TS 45b4a23) |

## Build status

Kept current by the HITL package lead. State at d9f2b01 (core 0e86e63), Nov 25: v0.1 complete to the definition of done.

- [x] DESIGN.md approved (api-designer reviewed); build amendments recorded above
- [x] TS core: Gate, consume, grants, edits, approvers, stores (memory, sqlite, postgres), channels (cli, slack, webhook, web, console), crypto, receipts, events, otel, testing, CLI
- [x] Python core: full parity (same SQL tables, wire shapes, codes)
- [x] Invariants (shared `invariant/v1` with Evals, schema in core), history store, write-ahead history
- [x] Durable execution D1-D4 (execution keys, leases, settle, durable_contract, crash vectors via core's harness)
- [x] Multi-tenancy (policy resolver, per-tenant receipt chains, tenant-filtered reads, read-only stores)
- [x] Console H1-H8
- [x] Adapters TS: langgraph, claude-agent-sdk, openai-agents, ai-sdk; Py: langgraph, claude_agent_sdk, openai_agents, pydantic_ai; executed == approved invariant suite per entry point, both languages
- [x] Redaction: declared secrets (guarantee) + documented heuristics; keys from core
- [x] Conformance: 194 cases, TS and Python agree (0 divergence), plus core's invariant/secrets vectors
- [x] Infra: Makefile, hygiene files, CI (shared layout), release-please (manual only)
- [x] Examples: 28 (14 TS, 14 Python), no keys; README quickstarts; docs/ 22 pages; CHANGELOG
- [x] Adversarial review: 7 rounds; round 7 has no critical or high under the closing rule; its mediums fixed
- [x] `make check` green (TS 639 tests 92.1% statements; Python 653 tests 94%)
- [x] Harrison acceptance: green at current HEADs (patches routed through `_work/harrison-diffs/`)
