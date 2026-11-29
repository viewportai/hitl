# Viewport HITL: design

Viewport HITL puts a policy and, when needed, a human between an agent and its side effects. You declare in YAML
what an agent may do alone, what needs a person, and what it may never do. HITL enforces it at the tool boundary,
asks the right people through the right channel, survives process restarts while it waits, binds every approval
to the exact arguments that were approved, and writes a hash-chained receipt for all of it. It plugs into each
agent framework's own interrupt and resume mechanism instead of fighting it.

Two packages implement this one design with the same concepts, names, wire shapes and error codes: `@viewportai/hitl`
(TypeScript) and `viewport-hitl` (Python, `from viewportai import hitl`). Both depend only on Viewport Core. Shared
conformance vectors in `spec/conformance/` pin identical behavior. This document describes the design as built for
v0.1.0 (released 2026-11-29); the user guide is in `docs/`.

---

## 1. Quickstart shape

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
  negative-refunds:
    deny: issue_refund
    when: { args: { amount: { lt: 0 } } }
    reason: A refund amount cannot be negative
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
| `redeem(action)` | The execution-time check: consume an approval that already exists for this exact action; never creates one (`hitl.not_approved`) | `Authorization` |
| `settle(execution_key, ok)` | Commit or release an execution's reservations and write `executed`, once, from any process (section 10) | execution, `changed` |
| `respond(approval_id, review)` | Record one answer (from a channel callback, CLI, test). Compare-and-set, idempotent by `review.id` | `RespondResult` (`accepted`, `duplicate`, `conflict`, `rejected`, `not_found`) |
| `cancel(approval_id, reason)` | Cancel a pending approval | `Approval` |
| `get(approval_id)` / `pending(...)` | Read approvals | `Approval` / async iterator |
| `wrap(tool)` | ToolMiddleware: `(Tool) -> Tool` that authorizes then executes with the bound args | `Tool` |
| `__call__` (Py decorator) / `tool({...})` (TS) | Gate a plain function or define a gated core Tool | gated callable + `.tool` |
| `webhooks()` | Inbound handler for every configured channel (Slack, signed links, webhook replies) | ASGI app (Py) / `(Request) => Promise<Response>` (TS) |
| `sweep()` | Expire overdue approvals, pull missed answers from channels with status, settle overdue executions as unsettled. Lazy expiry makes it optional for expiry alone | count |
| `policy_for(tenant)` | The policy a tenant's actions are evaluated with (section 11) | `Policy` |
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

### 2.4 Errors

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
| `quorum`, `timeout`, `on_timeout` | `ask` only. Override the approver's defaults. `on_timeout` defaults to `deny` |
| `edits` | `ask` only. `true` lets approvers approve edited arguments (4.4); `redacted` also allows it over a redacted request (section 13) |
| `grants` | `false`: approvals for this rule are never remembered and grants never satisfy it (4.6) |

A top-level `secrets:` mapping declares secret argument paths per tool pattern (section 13), and `invariants:` holds
rules over history (section 12).

The tool pattern is sugar the loader turns into core Matcher operators (`equals`, `glob`, `any_of`) over the
action's `tool`. Everything under `when` and `unless` is plain core Matcher with its existing semantics (`gt`,
`regex`, `contains`, `fields`, `path`, `any_of`, `not`...). The `judge` operator is rejected at load time: policy
evaluation is deterministic and offline.

Shorthand: a mapping of tool pattern to effect (`{"lookup_*": "allow", "issue_refund": "ask"}`, in code or YAML
under `rules:`) expands to one rule per entry, with the pattern as the rule id. A document is shorthand when every
value is a bare effect string.

### 3.3 Combining: most restrictive wins

Every rule is evaluated. The effect is the most restrictive among matching rules: **deny > ask > allow**. If no rule
matches, `default` applies. This is deny-overrides, and it has three properties first-match-wins lacks:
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
| A matcher is **indeterminate** (a typed operator on the wrong JSON type, such as `gt` on a string; `sum` not a number; JSON-in-string unparsable) | In a `deny` or `ask` rule: the rule applies, with the reason "indeterminate: args.amount expected a number, got string". In an `allow` rule: the rule does not apply. In `unless`: the rule is indeterminate too, so an `allow` rule does not apply and a `deny` or `ask` rule does (unknown never produces an allow). The same holds for an undecidable tool pattern, and an invariant event that might match counts for `not_after` and satisfies no `after`. Core evaluates with Kleene logic, so `not` of indeterminate stays indeterminate |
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

- Locations by convention: `policies/*.yaml`. A path, a folder, a list, an inline dict or object
  (still snake_case), shorthand, or `Policy.parse(yaml_text)` for edge runtimes without a filesystem.
- Loaded with core's YAML loader, validated with the JSON Schema; errors carry file:line:col and "did you mean".
- `viewport-hitl check`: schema plus lint (fail-open timeouts, `allow` rules a `deny` fully covers, `ask` without a
  reachable approver, `default: allow`, deny rules on paths no tool has). `check --tools tools.json` adds
  coverage: tools no rule mentions.
- `viewport-hitl explain --tool issue_refund --args '{"amount": 900}'` prints the decision trace.
- `viewport-hitl explain ... --usage <rule>=<n>` supplies limit usage, and `tests:` blocks take `facts` (usage,
  grants), so limit rules are testable offline.
- `viewport-hitl init --tools <file>` writes a starter policy (reads allowed, everything else asks, every tool named).
- `tests:` blocks and `policies/*.test.yaml` run with `viewport-hitl test` and are collected by the pytest plugin
  and Vitest matchers.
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
  met (quorum each)     (veto)                               │
          │                   │        │                     │
          ▼                   ▼        ▼                     ▼
      approved             denied   expired              cancelled
          │
  consume(action_digest): re-evaluate, reserve limits, mark used once ── execution receipt
```

- `pending` is the only non-terminal status; single use is a field (`consumed_at`), not a status.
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
- Membership: `members` is a list of channel identities, or `{ permission: "<name>" }`, which hands the decision to
  the host's `reviewer(approver, identity, approval)` function. With a list, a review needs list membership and,
  when a reviewer is set, its yes; with a permission, the reviewer decides, and a permission with no reviewer is a
  `PolicyError` at construction. A reviewer or identity resolver that throws or times out rejects the review
  (`hitl.not_a_member`, `hitl.identity_unavailable`). Rejections are recorded on the receipt chain.
- One person counts once per approval: reviews are assigned to the approval's requirement slots by a maximum
  bipartite matching in a deterministic order, and `Review.eligible_for` records which requirement a yes
  satisfied. A webhook channel counts as one person; a signed link counts only for the approver it was issued to.
- Approved-but-unused approvals have a `use_by`, by default the approver's `timeout` counted from the decision
  (4h for finance above). Consume after `use_by` fails and the action is asked again. It bounds how long a stale
  approval can be redeemed without looping in suspend mode when the resume is slow.
- Timed escalation is not in v0.1: `escalate:` on an approver is validated and reserved (section 19).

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

Unknown fields are preserved (it is a machine record). Redaction (section 13) runs before `action.args` is
persisted or sent to a channel; the digests are always over the unredacted frozen args.

### 4.3 Approvers and reviews

One answer type for people and code: a **Review**.

```ts
interface Review {
  id: string;                          // idempotency: Slack action id, webhook id, generated
  answer: "approve" | "deny" | "escalate";   // escalate: abstain, pass to the next approver in a chain
  by: string;                          // "slack:U01ABC", "terminal:dana@host", "auto:kyc-check"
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

| Approver | Behavior |
|---|---|
| `human(channel, to=...)` | Delivers through a Channel, returns `Deferred`. What YAML `approvers:` entries construct |
| `auto(name, fn)` | Code decides (`(request) -> Review`). For business checks that need IO the policy should not do |
| `chain(name, *approvers)` | Asks in order, in process; the first non-`escalate` review wins; all escalate means deny |
| `quorum(name, n, *approvers)` | Needs n approvals among code approvers; any deny vetoes. A quorum of people is YAML `quorum:` with `members` |

LLM approvers (a model reviewing a tool call) fit the same interface and are left to users and a later version.

### 4.4 Edits

An approver may approve with `edited_args` when the rule allows it (`edits: true`, default false). The gate freezes
and digests the edited args and **re-evaluates the policy on them**:
- `deny`: the approval is denied (nobody can edit an action into one that policy forbids).
- `ask` with requirements the original approval already satisfies: granted.
- `ask` with **new** requirements (the edit triggered a rule routed to someone else): those requirements are added
  and the approval stays `pending` until they are met. An edit never inherits approval it did not earn.
- `allow`: granted.

Over a redacted request, edits are refused unless the rule sets `edits: redacted` (section 13). Execution uses
`granted_args`. Adapters pass edited args back through the native field (`updatedInput`, LangGraph
`edited_action`, `ToolApproved(override_args=...)`).

### 4.5 Messages to the model

On refusal adapters return text to the model, not an exception: the reviewer's `message`, else the rule `reason`,
else `"Not approved: <status>"`. Configurable per gate (`deny_message=callable`). Never includes approver identity
unless the template asks for it.

### 4.6 Grants ("always allow")

A review may carry `remember: { scope: session | thread | actor, ttl: 8h, match: exact | tool }`. The gate stores
a Grant; later evaluations in that scope turn a matching `ask` into `allow` with `rules: [grant:<id>]`. A grant
records the requirement the remembering reviewer's own review satisfied and applies only when every requirement of
the new decision is among those, at quorum 1; raising a quorum voids it. Grants never override `deny`, never bypass
limits, and never replace a call's own approval: a call that has its own approval consumes it (with any edit) even
when a grant would also match. Rules can opt out with `grants: false`. "Approve for this session" therefore behaves
the same on every stack. Grants are revocable (`gate.grants.revoke(id)`) and partitioned by tenant.

---

## 5. Approval flow: wait vs suspend

Two modes, chosen per gate (`mode=`) and overridable per call. **The adapter picks the mode for its framework; you
only pick a store.**

### 5.1 The two modes

**Wait (inline).** `authorize` creates the approval, delivers it, and awaits a terminal status with a timeout. The
answer can arrive in-process (CLI prompt, fake) or from another process through the shared store (a Slack callback
hits the web server, which calls `gate.respond`). Waiters learn about it through `store.watch(id)`: a push where
the store supports it (Postgres `LISTEN/NOTIFY`, in-process notify for memory), exponential-backoff polling on the
gate's clock otherwise, plus status pull from channels that support it (section 6). Cancellation: `AbortSignal` in TS, task cancellation in Python; cancelling the wait does not
cancel the approval. Good for CLIs, long-lived workers, and stacks without durable interrupts.

**Suspend (durable).** `authorize(wait=False)` creates the approval, delivers it, and returns `status: "pending"`
immediately. The host persists its own run state and stops. Later, after `gate.respond(...)` recorded a decision,
the host resumes and the gate is asked again for the same action. It finds the same approval through the
**idempotency key**. Nothing waits in memory, so a process can restart, scale to zero, or move between machines.

```
key = "<adapter>:<scope>:<call_id>:<action_digest>"
scope = thread_id (LangGraph) | session_id (Claude) | the adapter's required scope (OpenAI, AI SDK, Pydantic AI) | caller key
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
4. Compare-and-set `consumed_at`. A second consume fails (`hitl.already_used`), except a re-entry under the same
   execution key, which returns the same grant (section 10).

Execution wrappers use `redeem`, which runs these steps for an approval that must already exist and never creates
one, so arguments tampered with after approval are refused (`hitl.not_approved`) without notifying anyone.

Allowed actions without an approval go through steps 1 to 3 as well, so "check at decision, verify at execution"
holds for everything.

### 5.3 Resuming

The gate fires `on_decided(approval)` hooks after every terminal transition, wherever `respond` ran. The approval's
`resume` field holds what the adapter needs, and each adapter ships a resumer that turns a decided approval into
the framework's resume call (section 7). Hooks run at least once, with retries on the gate's clock (section 10).
Resume payloads coming from clients are **not** trusted as decisions by default (section 14).

---

## 6. Channels and webhook security

```ts
interface Channel {
  readonly name: string;                                                   // what YAML `channel:` refers to
  deliver?(request: ApprovalRequest, ctx: DeliveryContext): Promise<{ ref?: string } | undefined>;
  update?(approval: Approval, deliveries: readonly Delivery[]): Promise<void>;   // reflect the outcome in place
  prompt?(request: ApprovalRequest, signal: AbortSignal): Promise<ReviewInput | null>;  // interactive channels
  receiver?(): Receiver;                                                   // inbound callbacks at gate.webhooks()
  links?(request: ApprovalRequest): Promise<Record<string, string>>;      // signed response links (web)
  status?(query: StatusQuery, ctx: DeliveryContext): Promise<readonly ReviewInput[]>;   // pull missed answers
}
interface Receiver {
  verify(req: InboundRequest, now: number): Promise<Verified | Rejected>; // signature, timestamp window
  parse(verified: Verified): Promise<Inbound>;                             // a Review with a stable id and identity
  reply?(result: RespondResult, verified: Verified): Promise<InboundResponse>;
}
```

`ApprovalRequest` is what a channel renders: approval id, tool, redacted args and a `redacted` flag, the digest the
reviewer must echo, risk, the rule reasons from the policy, requester, tenant, expiry, the approver and its
destination, whether edits are allowed, and signed response links when a `web` channel is configured.

| Channel | Delivery | Answers | Verification and identity |
|---|---|---|---|
| `terminal()` | Prints a summary with full args and digest | `prompt`: approve, deny or edit (JSON in `$EDITOR`) with an optional reason | Local TTY only; refuses when stdin is not a terminal, so a piped agent can never be approved by stdin. Identity `terminal:$USER@host` |
| `slack({ token, signingSecret })` | `chat.postMessage` Block Kit card with Approve and Deny buttons; `update` edits the card | `block_actions` payloads at `gate.webhooks()` | Slack `v0=` HMAC-SHA256 over `v0:{timestamp}:{raw_body}`, 5 minute window, constant-time compare. Identity `slack:<user_id>` from the verified payload. Model-written text is escaped (no injected links or mentions) |
| `webhook({ url, secret, inboundSecret })` | POSTs the request as JSON signed per Standard Webhooks | The receiver POSTs a review back, signed with the inbound secret (default: the same secret) | Standard Webhooks both ways; `webhook-id` is the review id, so a replay is a duplicate. The secret authenticates the channel, not a person: the reviewer is recorded as `webhook:<channel>:<by>` and can never pose as another channel's member. A webhook channel counts as one person, so quorum above 1 on it is a load error |
| `web({ baseUrl, secret })` | Produces per-approver signed links other channels include; the approval page itself is not part of v0.1 | Link callbacks at `gate.webhooks()` | HMAC-signed JCS claims `{approval_id, approver, action_digest, exp}`, single use through the store, capped at the approval's expiry; a link review counts only for its own approver |
| `console({ url })` | HMAC-signed, typed deliveries to Viewport Console, configured by `VIEWPORT_HITL_CONSOLE_URL` | Reviews signed by Console's Ed25519 key | The gate holds only Console's public key, so a reader of the app's environment can deliver requests but cannot forge answers. Identity forced to `console:<user>`; every message has a checked `type`. Python uses the `sign` extra for Ed25519; TypeScript uses WebCrypto |

Secrets come from code or the environment, never from policy YAML. Channels register by name and YAML refers to the
name. A delivery failure surfaces as `hitl.channel_failed`; an approval no channel could deliver fails closed
(`hitl.no_approver`). With no channels configured, the default approver uses Console when
`VIEWPORT_HITL_CONSOLE_URL` is set, then the terminal on a TTY, else nothing: an environment variable never
overrides channels configured in code.

`gate.webhooks()` is one inbound handler for every channel: a Fetch `(Request) => Promise<Response>` in TypeScript
and an ASGI app in Python (plus `handle(method, path, headers, body)` for any server). It routes by the channel name
in the path, reads the raw body before anything parses it, bounds its size, and verifies before parsing.

**Status pull, both ways.** An answer can be missed (a webhook that never arrived). A channel may implement
`status(query)`; the wait loop (every `statusInterval`, on the gate's clock) and `sweep()` pull reviews the gate has
not seen, and a review is applied once whichever way it arrives. The reply must be signed by the peer and be about
this approval. In the other direction, `gate.webhooks()` serves `GET <base>/<channel>/approvals/<id>`: only the
channel that was asked may read, the read is signed (Ed25519 for Console, the inbound secret for webhooks), and the
reply carries the lifecycle, never the arguments, signed with the outbound secret.

---

## 7. Framework integrations

Principle: **use each framework's native pause and resume, and also enforce at execution.** The native hook gives
the right experience (a LangGraph interrupt, OpenAI interruptions, a Claude hook decision). The execution wrapper is
the security boundary: right before the side effect it redeems an approval that already exists for exactly the
arguments about to run (`gate.redeem`, which never creates an approval), and consumes it. Adapters install both
whenever they own the tool definitions.

Each adapter exports the framework's own concept by name (`middleware`, `hooks`, `canUseTool`, `tools`, `approval`,
`toolset`) plus a resumer where the framework has one. Adapters recognize an already gated tool and unwrap it, so a
call is never gated twice.

**Executed equals approved.** Every adapter digests the value that will actually execute: the framework's validated
arguments, with secret wrapper types revealed before canonicalization and non-JSON values refused. Granted arguments
are validated again, and a call whose arguments change under validation is refused (`hitl.args_unstable`). A shared
conformance suite in both languages proves, for every exported adapter entry point, that the arguments executed are
the arguments approved (by JCS), including mutation cases, and fails CI if an adapter has no fixture.

| Stack | Native mechanism | Durable across restarts | Verified against |
|---|---|---|---|
| LangGraph / LangChain v1 (Python, TypeScript) | `interrupt()` inside `wrap_tool_call` middleware, resume with `Command(resume={interrupt_id: ...})`, checkpointer | Yes (checkpointer) | langgraph 1.2, langchain 1.5 (Python); @langchain/langgraph 1.7, langchain 1.6 (TypeScript) |
| Claude Agent SDK (Python, TypeScript) | `PreToolUse` hook decisions (`allow`, `deny`, `defer`), `canUseTool`, wrapped SDK MCP tools | With `defer` (non-interactive, one call per turn) | claude-agent-sdk 0.2; @anthropic-ai/claude-agent-sdk 0.3 |
| OpenAI Agents SDK (Python, TypeScript) | `needs_approval`, `result.interruptions`, `state.approve/reject`, serialized `RunState` | Yes (serialized state) | openai-agents 0.26; @openai/agents 0.22 |
| Vercel AI SDK (TypeScript) | Call-level `toolApproval` returning `user-approval`; `tool-approval-request` / `tool-approval-response` parts | Yes (the message list is the state) | ai 7 |
| Pydantic AI (Python) | Deferred tools: `ApprovalRequired`, `DeferredToolRequests`, `DeferredToolResults` | Yes (message history) | pydantic-ai-slim 2.7 |
| Any loop or plain function | `gate.wrap(tool)`, `@gate` / `gate.tool({...})`, `gate.authorize` | Suspend mode | |

### 7.1 LangGraph (`hitl.langgraph`, `@viewportai/hitl/langgraph`)

- `middleware(gate)` is an `AgentMiddleware` with `wrap_tool_call` (and the async form). Per call it builds the
  action from the tool call and the LangGraph config (`thread_id` becomes `context.thread_id`) and authorizes in
  suspend mode. Allow runs the handler with the frozen arguments. Deny returns an error `ToolMessage` with the reason
  and never calls the handler. Ask calls `interrupt(value)`, where the value is LangChain's per-call `tool_approval`
  request plus a `viewport` key (approval id, digest, risk, rules, reason, expiry), so existing LangGraph UIs render
  it. The approval is consumed in the same wrapper right before the tool runs.
- On resume LangGraph replays the tool call; the idempotency key (`langgraph:<thread_id>:<tool_call_id>:<digest>`)
  finds the same approval. The resume value is a wake-up by default and the decision is read from the store. With
  `trust_resume=True` a native `approve | edit | reject | respond` decision is recorded as a review with
  `decided_via: resume_payload`. Woken too early, it interrupts again with a new interrupt id; `resume()` reads the
  latest ids.
- `createAgent` in TypeScript accepts only LangChain tools, so core or gated tools go through `tools(gate, [...])`.
  `tools` also serves custom graphs: the gate runs inside the tool, so `interrupt()` fires in `ToolNode`. With
  several calls in one bare `ToolNode` task, LangGraph replays every call in the task on resume; gated calls are
  safe to replay, other tools in that node must be idempotent. Prefer one `Send` per call.
- `resumer(graph)` is an `on_decided` hook that resumes the right thread with a wake-up.
- A checkpointer is required; without one the first gated call fails with `hitl.checkpointer_required` (in
  TypeScript wrapped by LangChain as the `cause` of a `MiddlewareError`) rather than waiting in memory.

### 7.2 Claude Agent SDK (`hitl.claude_agent_sdk`, `@viewportai/hitl/claude-agent-sdk`)

- `hooks(gate, only=...)` returns `PreToolUse`, `PostToolUse` and `PostToolUseFailure` hooks. `PreToolUse` is the only
  layer that sees every call (calls approved by allow rules or the permission mode never reach `can_use_tool`), so it
  is where the gate decides. `only` (globs) compiles to an anchored regex matcher and is re-checked with core's
  `glob`; tools outside it stay under Claude's own permissions.
- Allow answers `permissionDecision: "allow"` with `updatedInput` set to the frozen or edited arguments. Deny answers
  with the reason. Ask waits in the hook by default; `mode="suspend"` answers `defer`, which Claude honors only in
  non-interactive runs with one tool call per turn, so with several calls in flight the hook waits instead and never
  fails open.
- The hooks set `on_failure: block`, because the SDK otherwise lets a tool run when its hook throws. The hook timeout
  defaults to the largest policy timeout plus a margin; each wait is bounded below it and then denies
  (`hitl.hook_timeout`), so the SDK's timeout never decides.
- `tools(gate, defs, server=...)` wraps SDK MCP tool handlers. Handlers get no tool use id, so the hook hands the
  wrapper a ticket keyed by tool name, arguments digest and session; a call with no matching ticket is refused, and
  identical calls waiting from several sessions on an unbound server are refused (`hitl.ticket_ambiguous`) unless
  the server is bound to a session. Built-in tools have no wrapper: the hook consumes and the post hooks settle.
- `can_use_tool(gate)` serves apps that use Claude's own permission prompt flow; it waits in process. Python needs
  the SDK's keep-alive `PreToolUse` hook for it, which the adapter includes. `resumer()` resumes a deferred session.

### 7.3 OpenAI Agents SDK (`hitl.openai_agents`, `@viewportai/hitl/openai-agents`)

- `tools(gate, tools, scope=..., action=...)` sets, per tool, `needs_approval` (true only while an approval is
  pending), a tool input guardrail that refuses anything not granted (policy denials never reach a person or the
  tool), and an execution wrapper that redeems right before the function runs. A `scope` or an `action` hook is
  required, so approval keys never rest only on client-controlled ids (`hitl.scope_required`).
- `run(agent, input, gate=...)` resolves each interruption from the gate: wait mode waits for each decision;
  `wait=False` returns `Suspended(state, approvals)`. `resume(agent, saved, gate=...)` restores the state, which the
  SDK documents as unauthenticated, ignores approvals written into it, and decides every pending item again from the
  store without creating approvals. The TypeScript adapter binds the SDK-prepared input; the Python adapter parses
  with the SDK's own function schema and refuses prebuilt tools that could change arguments.
- Hosted MCP tools in TypeScript: `onApproval(gate)` waits for the decision and consumes it.

### 7.4 Vercel AI SDK (`@viewportai/hitl/ai-sdk`)

- `approval(gate, tools)` returns `{ tools, toolApproval }`: the tools with execution-time redemption around each
  `execute`, and the call-level `toolApproval` (tool-level `needsApproval` is deprecated in AI SDK 7). Allow maps to
  `approved`, deny to `{ type: "denied", reason }`, ask to `{ type: "user-approval", reason }`.
- The SDK is stateless: a call ends with `tool-approval-request` parts and the next call carries responses.
  `responses(gate, messages)` appends `tool-approval-response` parts from the store, answers only requests without a
  tool result, and strips responses a client put in the messages. Keys use the tool call id plus a required scope.
  Provider-executed tools ignore `toolApproval`; the adapter warns about them at setup.

### 7.5 Pydantic AI (`hitl.pydantic_ai`)

`toolset(gate, tools)` wraps functions, tools or a whole toolset. Asks raise `ApprovalRequired`, so the run ends with
`DeferredToolRequests` (give the agent `output_type=[..., DeferredToolRequests]`); policy denials are tool failures
the model sees. `results(gate, requests)` builds `DeferredToolResults` from the store; `override_args` are accepted
only when they equal the approved arguments or the approver's edit. A scope or an action hook is required.

### 7.6 Plain loops and any other stack

`gate.wrap(tool)` (a core `ToolMiddleware`), `@gate` and `gate.tool({...})` work anywhere a function runs. For a
hand-written tool loop, `authorize(action, wait=False)` returns `pending` and the loop returns a tool result such as
"awaiting approval" or stops; the key is built from the provider's tool call id.

---

## 8. Stores

A store holds everything the stateless gate needs: approvals, limit reservations, grants, invariant history,
executions, a per-tenant secret for redaction where configured, and optionally receipts. One `HitlStore` object
implements all of it; Python mirrors the TypeScript interfaces as async `Protocol`s.

- **Approvals:** idempotent `create_or_get` by idempotency key; every transition is `update(next, expected_version)`
  with the full record, compare-and-set on `version`; `watch(id)` pushes changes where the store can; reads filter
  by tenant in the query itself.
- **Limits:** atomic `reserve` over a sliding window, `commit` on success, `release` on failure, expiry after
  `reservation_ttl`, and `hold` for reservations of a consumed execution that has not settled yet.
- **Executions:** put-if-absent at consume, compare-and-set at settle, leases with renew and takeover (section 10).
- **History:** bounded per scope, with write-ahead pending entries (section 12).
- **Receipts:** compare-and-set append on each chain head, one chain per tenant, paged reads (section 9).

| Store | Notes |
|---|---|
| `memory()` | Default. Process-local, in-process notify. Tests and single-process tools |
| `sqlite(path)` | Default path `.viewport/hitl.sqlite`. WAL mode, `BEGIN IMMEDIATE` for compare-and-set, `UNIQUE(idempotency_key)`. Python: stdlib `sqlite3` on a worker thread. TypeScript: `node:sqlite` when available (Node 22.13+), else the optional peer `better-sqlite3` |
| `postgres(dsn)` | `UPDATE ... WHERE id = $1 AND version = $2`, `INSERT ... ON CONFLICT DO NOTHING RETURNING`, one shared `LISTEN` connection per store fanned out by approval id, lease arithmetic on the database clock. Python: psycopg 3; TypeScript: `pg` |
| Files (receipts only) | `receipts="path.jsonl"`: append-only JSONL with an exclusive lock for compare-and-set on the head, per-tenant chains in a sibling folder |

`readonly: true` opens SQLite or Postgres with no migrations and no writes (`hitl.read_only`), for dashboards. The
public `store_contract(make_store)` / `storeContract(name, makeStore)` suite covers compare-and-set races with many
concurrent writers, idempotency, expiry, reservations under contention, executions, history, tenant filters and
receipt head conflicts. A store that cannot be reached denies (`hitl.store_unavailable`).

---

## 9. Receipts, events, spans

### 9.1 Receipts (`hitl/receipt/v1`)

Entry kinds: `decision` (every evaluation, with `phase: consume` when re-checked at consume), `approval_requested`,
`approval_response` (accepted or rejected, with the code), `approval_decided`, `executed` (with the execution key and
`ok` or the error type, including `hitl.unsettled`), and `operator_action` (`{ action, target, by }`: what an operator
or control plane did, such as clearing tainted history). The full lifecycle of any action can be reconstructed from
the chain.

```json
{"kind":"approval_decided","approval_id":"apr_01JDQ7...","tenant":"acme",
 "action":{"tool":"issue_refund","call_id":"toolu_01","args_digest":"sha256:4f1c...","action_digest":"sha256:9a0b..."},
 "policy_digest":"sha256:77aa...","rules":["large-refunds"],"effect":"ask","risk":30,"status":"approved",
 "decided_by":"slack:U01ABC","id":"rcp_01JDQ8...","seq":42,"at":"2026-11-25T10:41:12.004Z",
 "prev_digest":"sha256:5e2d...","entry_digest":"sha256:c0ff..."}
```

- Canonical JSON (core's receipt rules: no floats, sorted snake_case keys, minimal escaping);
  `entry_digest = sha256(canonical(entry without digests) + (prev_digest or ""))`. Receipts store digests, never raw
  arguments, so they stay canonical and carry no payload.
- One chain per tenant, each with its own head, so tenants never serialize on one append and each verifies alone.
  Actions without a tenant use the default chain.
- Appends are compare-and-set on the head and idempotent by receipt id: a retry after a lost acknowledgement finds
  the landed entry instead of appending twice.
- Entries written before the side effect are required by default (`hitl.receipt_failed` denies). The `executed`
  entry follows an effect that cannot be undone: it is retried on the gate's clock, then reported as
  `hitl.receipt_lost`.
- `verify_receipts` / `verifyReceipts` and `viewport-hitl receipts verify <file|sqlite|postgres> [--chain T]
  [--anchor sha256:...]` recompute every digest and check sequence continuity and links; `--anchor` requires a
  digest pinned earlier to be in the chain. Both languages implement it and conformance vectors pin identical
  results.

### 9.2 Events to the ambient sink

Every gated action emits `approval` events to core's ambient sink, so a recorded trajectory shows them with no
configuration and Viewport Evals can assert on them:

```yaml
- type: approval
  approval_id: apr_01...        # absent when no human was needed
  tool_call_id: evt_3           # the recorded tool call this action belongs to (a call the gate denies or holds
                                # pending is recorded once, as its final event, never as started)
  call_id: toolu_01
  tool_name: issue_refund
  tenant: acme
  decision: ask                 # policy effect
  status: approved              # pending | allowed | approved | denied | expired | cancelled
  rules: [large-refunds]
  reason: Refunds over $50 need finance sign-off
  risk: 30
  decided_by: "slack:U01ABC"    # "policy" for allow and deny without a human
  wait_ms: 41230
```

A call that suspends emits `pending`; the resumed call emits the terminal status under the same `approval_id`.
Events are deduplicated per adapter, scope, tool, call id and status in a process, so one ask yields at most one
`pending` and one terminal event. "Asked" means `decision: ask` in both packages. Every API that emits also accepts
`sink=`.

### 9.3 OpenTelemetry

API only, optional. A `viewport.hitl.gate` span per authorize, child of the active tool span when present, with
`gen_ai.tool.name`, `gen_ai.tool.call.id`, `viewport.hitl.effect`, `viewport.hitl.status`, `viewport.hitl.rules`,
`viewport.hitl.risk`, `viewport.hitl.approval_id` and `viewport.hitl.policy_digest`; a `viewport.hitl.approval.wait`
child span in wait mode. Suspend mode stores the trace context on the approval and links the resumed span to it.
Arguments are never span attributes.

---

## 10. Durable execution

Durable runtimes run each step at least once and may recover a step in another process. HITL never assumes one run
is one process: everything a step needs to finish lives in the store, reachable by a key.

- **Execution keys.** `authorize(action, consume=True, execution_key=k)` (also on `redeem`) records an execution
  under `k`, put-if-absent: action digest, approval id, reservations, status, timestamps. A later consume with the
  same key and the same action digest returns the same granted `Authorization` (`consumed: true`) without reserving
  again or failing the single-use check. The same key with a different digest is denied
  (`hitl.execution_key_mismatch`); a consumed approval redeemed under another key is `hitl.already_used`.
- **Derived keys and leases.** When an adapter and a call id are given, the gate derives
  `<adapter>:<scope>:<call_id>:<action_digest>`. Derived keys are not freely re-entrant: an execution carries an
  owner and a lease (`execution_lease`, 5 minutes by default). While the lease is live another caller is refused
  (`hitl.execution_in_progress`, retryable); after it lapses exactly one caller takes it over by compare-and-set.
  Wrappers renew the lease during long effects, settle is bound to the owner (`hitl.execution_lost` for a stale
  one), and Postgres does lease arithmetic on the database clock. Keys a host passes explicitly are its own
  identity and stay re-entrant.
- **Settle.** `gate.settle(k, ok=..., error_type=None)` commits (ok) or releases the execution's reservations,
  finalizes its history and writes the `executed` receipt, exactly once, from any process sharing the store. It
  returns the execution and `changed`. An unknown key raises `hitl.unknown_execution`. `Authorization.succeeded()`
  and `failed()` call it.
- **Unsettled work.** Reservations of a consumed execution are held until it settles. `sweep()` settles an
  execution only after the reservation TTL and a lapsed lease: it commits usage (the effect may have happened, so
  this fails closed) and records `executed` with `error_type: "hitl.unsettled"`.
- **Durable contract.** `durable_contract(make_gate, make_store=...)` / `durableContract(name, makeGate, ...)` injects
  crashes before, between and after consume, effect and settle (a fresh gate on the same store models a new
  process) and asserts: the effect is granted on recovery, reservations are committed exactly once, exactly one
  `executed` receipt, nothing leaks after `sweep()`. Crash scenarios run as shared vectors in both languages.

**What every effectful operation does when it runs twice:**

| Operation | Runs twice | Idempotency key |
|---|---|---|
| `authorize` (evaluate, create the approval, deliver) | Same approval returned; deliveries recorded and not repeated; a decision receipt may repeat (it records an evaluation, not an effect) | Caller `key` or `adapter:scope:call_id`, plus the action digest |
| `authorize(consume=True)` / `redeem` | Same granted Authorization, no second reservation | `execution_key` (owner and lease for derived keys) |
| `settle` | No-op after the first | `execution_key` |
| `respond` | `duplicate`, never a second transition | Review id (Slack action id, `webhook-id`, link token id) |
| `cancel` | Returns the terminal approval | Approval id and `version` |
| `sweep` | Changes nothing twice | Compare-and-set on approvals and executions |
| Channel delivery | Skipped when already recorded for that channel | Approval id and channel name |
| `on_decided` hooks | Retried with backoff on the gate's clock (`hook_retry`), then `hitl.hook_failed`; hooks must be idempotent and the shipped resumers are | Approval id |
| Grant creation | Stored once per review | Review id |
| Receipt append | A retry after a lost acknowledgement finds the landed entry | Receipt id |
| Approval events | Deduplicated in process | Adapter, scope, tool, call id, status |

Hook retries live in the process: a crash between a decision and its hook loses the retry, so hosts that need more
call `sweep()` and resume from `pending()` or `get()`. `gate.idle()` waits for in-flight retries before shutdown.
`ids=` takes core's `IdGenerator`; seeding it from the host's execution identity gives a retried step the same
approval, receipt and event ids.

---

## 11. Multi-tenancy

`Action.tenant` partitions approvals, limits, grants, history, executions and idempotency keys. On top of that:

- `policy_resolver=fn` / `policyResolver` resolves the policy per call from the tenant (`fn(tenant)` returns any
  policy input, sync or async), with a timeout on the gate's clock. Parsed policies are cached by content, never by
  tenant. A resolver that fails, times out or returns an invalid policy denies that tenant only
  (`hitl.policy_unavailable`). Approvers and membership come from the approval's own tenant policy.
- Tenant overlays (`policies/tenants/<tenant>/`) add rules for one tenant. The result is the most restrictive of the
  base policy alone and base plus overlay, so an overlay can tighten but never loosen, and `on_timeout: allow` in an
  overlay is a load error.
- One receipt chain per tenant (`receipts verify --chain <tenant>`); channels, requests and events carry the tenant.
- Reads filter by tenant in the store query (`pending(tenant=...)`, `list(tenant=[...])`), and read-only stores give
  a dashboard role only the tenants it is handed. Execution keys and history remedies are checked against the
  caller's tenant (`hitl.tenant_mismatch`).

---

## 12. Invariants

Policies carry a top-level `invariants:` list of temporal rules, the same `invariant/v1` document Viewport Evals
asserts after a run (the schema lives in core), enforced before each side effect, at authorize and again at consume
with fresh history:

```yaml
invariants:
  - name: one charge per booking
    each: { tool: charge_card }
    limit: { max: 1, by: $.args.booking_id }
  - name: no sms without consent
    each: { tool: send_sms }
    after: { tool: record_consent }
    same: { $.args.customer_id: $.args.customer_id }
    effect: ask                # default deny
```

- Operators `never`, `after`, `not_after`, `limit { max, by?, per?, sum? }`; `same` as a path, a list or a map;
  `scope` (`thread`, `session`, `actor`, `tenant`; default thread); `effect` (`deny` or `ask`). `followed_by` cannot
  be enforced before the fact: it is a load error here and an after-the-run assertion in Evals. Decisions name
  `invariant:<name>`.
- `same: $.call_id` against approval events correlates by `call_id`, then `tool_call_id` (the recorded tool call),
  then, for a call without an id, by order: the nearest earlier unmatched id-less approval for that tool. An approval
  with an id never matches an id-less call by order. The gate's own outcome for the call counts.
- Limit invariants count through the same atomic reservations as rule limits.
- History records only the paths invariants reference, bounded per scope (`max_entries`, 10,000 by default, plus
  optional retention), with the window `now - per <= at <= now`. It is write-ahead: a pending entry is written at
  consume and finalized at settle; pending entries count for `not_after` and limits and never satisfy `after`.
- Fails closed: a missing scope key, an unresolved `same` or `by` path, a non-numeric `sum`, or unavailable history
  denies. When a history write is lost after retries, the scope is tainted: its history-based invariants deny
  (`hitl.history_unavailable`) until an operator clears it (`clear_history_taint`), which is recorded as an
  `operator_action` receipt.

---

## 13. Redaction

Approval requests reach people and stores; arguments may hold secrets. Two layers, with different promises:

- **The guarantee: declared secrets.** A field declared secret is always masked, in every shape (any scalar, whole
  objects and arrays), in channel deliveries, stored approvals, reasons, `explain` output, the events HITL emits,
  errors and receipts, and in core's recorded `tool_call` trace events (core masks the schema markers itself;
  `gate.wrap` and `gate.tool` hand core the policy's `secrets:` paths for each call with `call.mask`, before anything
  is recorded). Declare it in the tool's input schema (`"x-viewport-secret": true`; `"writeOnly": true` and
  `"format": "password"` count too, through `$ref`, compositions, maps and tuples) or in the policy, with a top-level
  `secrets:` mapping tool patterns to JSONPaths (`secrets: { "payments_*": ["$.args.card.number", "$.args.cvv"] }`).
  Declared secrets are re-applied after a custom redactor. Adapters pass the framework's tool schema for this
  purpose (`secrets_schema`).
- **Defence in depth: heuristics.** The default redactor also masks secret-named keys (normalized: camelCase split,
  lowercased), name/value pair shapes, `NAME=value` strings and whole-string credential tokens. This is best effort
  and documented with the list of what it covers; free text that merely contains a token-like piece is shown.
- **Markers.** Masked values become `[redacted hmac:<12 hex>]`, an HMAC-SHA256 under a per-tenant key derived from a
  master key (`redact_key` / `VIEWPORT_REDACT_KEY`), with the derivation and marker format from core so HITL and core's
  trajectory masking agree. A shared store with the default redactor and no key fails at construction
  (`hitl.config_invalid`) unless the code opts into a key persisted in the store for development. Memory stores use a
  per-gate key. Markers never feed digests: digests are over the unredacted frozen arguments.
- **Edits over redacted requests.** A request whose arguments were redacted carries `redacted: true`, and edits to
  it are refused (`hitl.edits_redacted`) unless the rule sets `edits: redacted`: an approver should not rewrite
  fields they cannot see.
- `redact=fn` replaces the default redactor; `redact=False` turns it off (declared secrets still apply).

---

## 14. Security model

Threats, ordered by how likely they are to hurt someone, and how the design answers each.

1. **Ungated paths.** The agent reaches a side effect through a tool that was never gated. Adapters gate every tool
   they are given; the default effect is deny, so an unknown tool is denied; `viewport-hitl check --tools` lists
   tools no rule mentions.
2. **Approved is not what executes.** Arguments change between approval and execution (mutable objects, a
   regenerated call, a middleware, a framework's own validation). Arguments are frozen when the action is built and
   approvals bind to the action digest; every review carries the digest the reviewer saw and is rejected on a
   mismatch; edits are re-digested and re-evaluated; consume recomputes the digest of what is about to run,
   re-evaluates the current policy and marks the approval used by compare-and-set; adapters digest the validated
   value that executes and refuse unstable arguments, proven per entry point by the executed-equals-approved suite;
   `use_by` bounds stale approvals.
3. **Replay.** Single-use approvals (`consumed_at` compare-and-set), review ids deduplicated, a 5 minute timestamp
   window on every signature, Standard Webhooks `webhook-id` deduplication, single-use link tokens, execution leases
   so one approval cannot be redeemed several times before it settles.
4. **Spoofed answers.** Every receiver verifies a signature over the raw body with a constant-time compare before
   parsing. Identities come from the verified payload, never from fields a requester controls, and are namespaced by
   channel (`webhook:<channel>:<by>`, `console:<user>`), so a holder of one secret cannot pose as another channel's
   member. `decided_via` is never taken from review input. Console answers need Console's private key.
5. **Who may answer.** Membership lists or a host reviewer (a reviewer error rejects); self-approval refused through
   identity resolution (a resolver error or timeout rejects, `hitl.identity_unavailable`); one person counts once per
   approval, assigned to requirement slots by a maximum matching; a webhook channel counts as one person; a link
   counts only for its own approver.
6. **Grants that widen.** A grant covers only the requirement the remembering reviewer's own review satisfied, only
   at quorum 1, never a deny rule, never a limit, and a call's own approval takes precedence over a grant. Rules can
   forbid grants (`grants: false`).
7. **Forged resume payloads.** A LangGraph resume value is a wake-up; the decision is read from the store unless the
   host opts into `trust_resume`, which is recorded. OpenAI `RunState` strings and AI SDK messages are re-decided
   from the store without creating approvals; client-sent approval responses are stripped.
8. **Prompt injection aimed at the approver.** Channels show every top-level argument (a long value is cut per
   field, labeled with what was left out and that the digest covers it; a Slack card that cannot show every key
   offers only Deny), escape Slack mrkdwn, never render model-written text as links or instructions, and show the reason from
   the policy, not from the model.
9. **Races.** Compare-and-set transitions, deny as a veto, single consume, put-if-absent executions, owner-bound
   settle.
10. **Tampering with history.** Hash-chained receipts with the policy digest, rules and decision identities, per
    tenant, verifiable offline. The digests are unkeyed: a writer of the receipts store can recompute the chain or
    cut its tail, and an anchor proves only the prefix up to a head pinned elsewhere. The store must be protected as
    an audit log; signed checkpoints that close this gap are planned for v0.2.
11. **Secrets leakage.** Declared secrets always masked; heuristic masking by default; keyed markers; receipts hold
    digests; arguments never in logs at info level or in spans; status reads never return arguments.
12. **Floods and fatigue.** Identical pending actions coalesce into one approval; `limit` rules on `ask`; grants for
    repetitive safe actions.
13. **Tenant crossing.** Per-tenant policies, partitions, chains and keys; tenant-filtered reads in the query;
    tenant checks on execution keys and remedies.
14. **Clock games.** All time from the injected `Clock`; expiry checked at transition time, never trusted from a
    payload.

Fail-closed summary: errors, scorer and resolver timeouts, unknown approver results, store failures, missing
approvers and lost history deny. An approval that times out denies unless its rule sets `on_timeout: allow`
(flagged by `viewport-hitl check`).

---

## 15. Testing helpers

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
- Policy-only tests without running a tool: `hitl.testing.decide(policy, action)` and Vitest
  `expect(policy).toDecide(action, "ask")`. YAML `tests:` blocks and `policies/*.test.yaml` are collected by the
  pytest plugin.
- Vitest: `expect.extend(hitlMatchers)` with `toHaveAsked`, `toHaveAllowed`, `toHaveDenied`, `toDecide`. The
  vitest-dependent helpers (matchers, `storeContract`, `durableContract`) live in `@viewportai/hitl/vitest`, so
  `@viewportai/hitl/testing` never imports vitest and plain Node scripts can use the fakes.
- An explicit `fake_gate(policy, answer=...)` / `fakeGate({ policy, answer })` exists for code that builds gates
  per test.
- Adapter tests and examples run against the real framework packages with each framework's own scripted model
  fakes, so nothing needs an API key.
- `store_contract(make_store)` (section 8), `durable_contract(make_gate)` (section 10), and signed request builders
  for a mounted `gate.webhooks()`: `slack_request(...)`, `webhook_request(...)`, `status_request(...)`.

---

## 16. What HITL takes from core

Viewport Core provides, in both languages: the Matcher with tri-state (Kleene) results so typed operators on the
wrong JSON type are indeterminate rather than false; the `glob` operator; a compile-time operator allowlist (so
`judge` is rejected in policies at load time); the JSONPath subset; RE2 regular expressions; the strict YAML loader
with source locations; JSON Schema validation; `ViewportError` / `SpecError`; ids; `Clock` with `sleep`, `FakeClock`
and `SequentialIds`; canonical JSON for receipts and RFC 8785 JCS digests for arguments; `Duration`; `Tool`,
`defineTool` / `@tool`, `ToolMiddleware` and `ToolContext.call_id`; the ambient event sink, spans and `trace()`; the
`invariant/v1` schema and its shared vectors; secret-key lists and the redaction key derivation and marker format;
and a crash-conformance harness for durable scenarios.

OpenTelemetry stays outside core, so HITL carries a small optional tracer helper (a no-op without
`@opentelemetry/api` / `opentelemetry-api`). HMAC and Ed25519 use WebCrypto in TypeScript (edge safe) and the stdlib
`hmac` and the `cryptography` extra in Python.

---

## 17. Module map

```
hitl/
  spec/schemas/hitl/{policy,approval,review,receipt,action}/v1.json
  spec/conformance/{policy-eval,policy-invalid,digest,lifecycle,receipts,signatures,redact,durable}/
  ts/src/
    index.ts, node.ts          public entry (edge safe); node.ts adds policy file loading under the node condition
    gate.ts, gate/             Gate (authorize, respond, redeem, settle, sweep, webhooks), options, receipts, tools,
                               webhooks, schema, stable args
    authorization.ts digest.ts errors.ts types.ts events.ts otel.ts runtime.ts scope.ts util.ts
    policy/                    normalize (sugar, shorthand, merge, overlays), evaluate (pure), lint, tests, masked
    approval/                  lifecycle (pure state machine), grants, request rendering
    approvers/                 human, auto, chain, quorum, approve/deny/escalate
    invariants/                schema, evaluate (pure), runtime (history, reservations)
    redact.ts redact-declared.ts
    receipts/                  chain, verify, file receipts
    channel/                   Channel, Receiver, rendering helpers
    store/                     interfaces, memory
    crypto/                    HMAC, Standard Webhooks, Ed25519 webhooks, link tokens (WebCrypto only)
    sqlite/ postgres/          @viewportai/hitl/{sqlite,postgres}
    terminal/ slack/ webhook/ web/ console/        channels, one subpath each
    langgraph/ claude-agent-sdk/ openai-agents/ ai-sdk/   adapters, one subpath each
    cli/                       the viewport-hitl binary
    testing/                   fakes, signed request builders, matchers, store and durable contracts
  python/src/viewportai/hitl/
    __init__.py                the public surface: classes and plain factory functions (hitl.sqlite(), hitl.slack(),
                               hitl.terminal(), ...); adapters load lazily (hitl.langgraph), with TYPE_CHECKING
                               imports so type checkers see them
    _gate.py _authorization.py _digest.py _errors.py _types.py _events.py _otel.py _webhooks.py _http.py ...
    policy/ approval/ invariants/ receipts/ store/ approvers.py channel.py crypto.py redact.py redact_declared.py
    _sqlite.py _postgres.py                        stores (optional dependencies load on first use)
    _terminal.py _slack.py _webhook.py _web.py _console.py   channels
    langgraph.py claude_agent_sdk.py openai_agents.py pydantic_ai.py   adapters, one module each
    _cli.py                    the viewport-hitl binary
    testing.py pytest_plugin.py
```

- Subpaths and modules share slugs: `@viewportai/hitl/claude-agent-sdk` is `viewportai.hitl.claude_agent_sdk`.
- Optional dependencies load only when used. Python extras: `slack`, `postgres`, `sign`, `otel`, `langgraph`,
  `claude-agent-sdk`, `openai-agents`, `pydantic-ai`. TypeScript framework SDKs, `pg` and `better-sqlite3` are
  optional peers.
- The main TypeScript entry has no Node built-ins: policy file loading is selected by the `node` export condition;
  edge runtimes pass inline policies or `Policy.parse`.

---

## 18. Parity table

| Concept | Python | TypeScript |
|---|---|---|
| Gate | `hitl.Gate()`, `hitl.Gate("policies/")`, `hitl.Gate(store=..., channels=[...])` | `new Gate()`, `new Gate("policies/")`, `new Gate({ policy, store, channels })` |
| Inline policy | `hitl.Gate({"issue_refund": "ask"})` | `new Gate({ policy: { issue_refund: "ask" } })` |
| Gate a function | `@gate` / `@gate(name=..., resource=...)` | `gate.tool({ name, input_schema, execute })` |
| Middleware | `gate.wrap(tool)` | `gate.wrap(tool)` |
| Evaluate only | `await gate.evaluate(action)`; pure `policy.evaluate(action, facts)` | same |
| Full lifecycle | `await gate.authorize(action, wait=False)` | `await gate.authorize(action, { wait: false })` |
| Execution check | `await gate.redeem(action)`, `await gate.settle(key, ok=True)` | `await gate.redeem(action)`, `await gate.settle(key, { ok: true })` |
| Answer | `await gate.respond(id, hitl.approve(by="slack:U1"))` | `await gate.respond(id, approve({ by: "slack:U1" }))` |
| Denial error | `hitl.ActionDenied` | `ActionDenied` |
| Policy from text | `hitl.Policy.parse(text)` | `Policy.parse(text)` |
| Stores | `hitl.memory()`, `hitl.sqlite(path)`, `hitl.postgres(dsn)` | `memory()`, `sqlite(path)`, `postgres(dsn)` from subpaths |
| Channels | `hitl.terminal()`, `hitl.slack(...)`, `hitl.webhook(...)`, `hitl.web(...)`, `hitl.console(...)` | same names from subpaths |
| Inbound | `gate.webhooks()` (ASGI) | `gate.webhooks()` (Fetch handler) |
| Sync code | `gate.sync.respond(...)` and friends | not needed |
| Test scope | `approvals` fixture, `fake_approvals(...)` | `fakeApprovals(...)`, `fakeApprovals.run(opts, fn)` |
| Assertions | `assert approvals.asked(...)` | `expect(approvals).toHaveAsked(...)` |
| Options | snake_case keyword arguments (`deny_message`) | camelCase (`denyMessage`) |
| Wire, YAML, tool `input_schema` | snake_case in both | snake_case in both |

---

## 19. Scope

**v0.1:** the policy engine (rules, shorthand, limits, named risk scorers, tenant overlays, policy resolver,
invariants, declared secrets), the approval lifecycle with consume and redeem, grants, edits, identities and host
reviewers, approvers `human`, `auto`, `chain` (in process) and `quorum`, channels terminal, Slack, webhook, signed
links (without the page) and Viewport Console, stores memory, SQLite and Postgres with read-only opening, receipts in
files and stores with per-tenant chains and `verify`, durable execution, adapters for LangGraph and LangChain v1,
Claude Agent SDK and OpenAI Agents SDK in both languages, Vercel AI SDK in TypeScript and Pydantic AI in Python,
testing helpers, the CLI, and cross-language conformance vectors.

**Later:** timed escalation (`escalate:` is validated and reserved), a Redis store, signed receipt checkpoints,
receipts with redacted arguments, the `web` approval page, a Mastra adapter, one approval card for several parallel
calls, `ask_human` (asking a person for input rather than approval), `viewport-hitl mcp-proxy` (gating an MCP server
with no code changes), stateless signed approvals for edge deployments where the UI is the channel, a `who-can` query
over the rule set, and a durable outbox for `on_decided` hooks.

**Out of scope:**
- A hosted approval inbox.
- LLM approvers, email and chat channels beyond those listed (the interfaces support them).
- A general authorization language. Policies are Matchers on purpose, readable by the people who approve; an `auto`
  approver can call an external authorization service.
- Output guardrails (checking tool results): HITL gates side effects before they happen.
- Gating model calls themselves; only tool calls and explicit `authorize` calls.

---

## 20. Design decisions

1. **Most restrictive wins, not first match.** Order-independent merging, no masking of a narrow deny by a broad
   allow, and all matched ask rules' requirements combine (3.3).
2. **Approvals bind to a digest, and the digest covers the context rules read.** A staging approval never runs in
   production, while volatile context does not break a resume (2.1).
3. **Single use is a field** (`consumed_at`), so the status list stays `pending | approved | denied | expired |
   cancelled`.
4. **Decisions are values; two outcomes raise.** `authorize` never raises for denied, expired or pending.
   `ActionDenied` (`hitl.denied`, named for the action because policy denials have no approval) and
   `ApprovalPending` are raised only by gated callables, which must stop.
5. **A Decision carries the effect and every winning rule**, because several ask rules combine; in YAML the effect is
   the rule's key, so there is no separate field to disagree with.
6. **"Review", not "Response"**, to avoid the Fetch `Response` clash in TypeScript.
7. **Receipts store digests, not arguments**, so they stay canonical, carry no payload, and third parties can verify
   argument digests with the published RFC 8785 JCS.
8. **Resume payloads are wake-ups, not decisions**, by default in every adapter.
9. **The `approval` event covers every gated action**, including policy-only allows and denials and `pending`, so
   trajectories can assert on all of them.
10. **`tenant` is a first-class Action field**, partitioning every store and chain.
11. **Code-defined rules are not supported.** A predicate in code would stop policies being data: no `explain`, no
    digest coverage, no lint. An `auto` approver covers checks that need code.
12. **TypeScript SQLite** uses `node:sqlite` (Node 22.13+) and falls back to the optional `better-sqlite3` peer, so the
    Node 22 floor holds.
