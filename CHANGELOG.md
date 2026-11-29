# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and both packages follow semantic versioning in lockstep.

## [0.1.1] - 2026-11-30

Docs and packaging: registry-first install instructions, runnable quickstarts in the npm and PyPI READMEs, and corrected status text. No code changes.

## [0.1.0] - 2026-11-29

This section describes what 0.1.0 contains: the TypeScript package
`@viewportai/hitl` 0.1.0 (npm) and the Python package `viewport-hitl` 0.1.0 (PyPI, import
`from viewportai import hitl`), built on
`@viewportai/core` / `viewport-core`, with the same concepts, names, wire shapes and error codes in both.

### Policies

- YAML policies (`hitl/policy/v1`, JSON Schema included): `allow`, `ask` and `deny` rules over tool patterns with
  Matcher conditions (`when`, `unless`). The most restrictive matching rule wins; anything no rule mentions is denied.
- Limits (counts and sums over sliding windows, partitioned by a key), named risk scorers, tenant overlays, and a
  per-tenant policy resolver.
- Invariants: rules over what already ran (`never`, `after`, `not_after`, `limit`, `same`), in the `invariant/v1`
  document shared with Viewport Evals, enforced at authorize and again at consume.
- Inline policy tests (`tests:`, with facts for limit usage and grants), lint, and a decision trace (`explain`).

### Approvals

- Approvals bind to the exact action (an RFC 8785 canonical digest of tool, arguments, actor and the context rules
  read), are single use, and move only by compare-and-set; answers are idempotent by review id.
- Wait and suspend modes; consume re-evaluates the current policy right before the side effect; `gate.redeem` for
  execution wrappers never creates an approval.
- Edits re-evaluated by policy, grants ("always allow" per session, thread or actor) that never open a deny rule, a
  call's own approval taking precedence over grants, and expiry on the injected clock.
- Edited approvals run as approved: the edit is validated again (core refuses a validator that would change it a
  second time with `core.tool_args_unstable`), must digest to the approved grant (`hitl.digest_mismatch`
  otherwise), and is recorded as the args that ran with `viewport.args.requested_digest` and
  `viewport.args.substituted_by: hitl`. `hitl.args_unstable` remains only for the TypeScript LangGraph and OpenAI
  Agents adapters, which hand args to the framework's own tool.
- Approvers: people through channels, code (`auto`, `chain`, `quorum`), membership lists or a host `reviewer` for
  `members: { permission }`, and self-approval refused through identity resolution.
- Redaction: declared secrets (`x-viewport-secret`, `writeOnly`, `format: password`, or policy `secrets:`) are always
  masked in deliveries and stored approvals, with heuristic detection as defence in depth; edits over redacted
  requests need `edits: redacted`.
- Fails closed: errors, scorer timeouts, unknown results, store failures and missing approvers deny; an approval
  that times out denies unless the rule sets `on_timeout: allow`.

### Channels and receipts

- Channels: terminal, Slack (Block Kit cards, signed callbacks), webhook (Standard Webhooks, separate inbound and
  outbound secrets, reviewers recorded as `webhook:<channel>:<by>`), signed single-use links, and Viewport Console
  (Ed25519-verified reviews; the Python channel needs the `sign` extra). Signatures are checked over the raw body in
  constant time with a 5 minute window, and replays are duplicates. Status pull in both directions recovers missed
  answers.
- Hash-chained receipts (`hitl/receipt/v1`) for every decision, request, answer and execution, plus
  `operator_action` entries; one chain per tenant; `verify` in code and `receipts verify` on the CLI.

### Stores and durable execution

- Stores: memory, SQLite and Postgres, with tenant-filtered reads, read-only opening, and a public store contract
  suite.
- Durable execution: execution keys make consume re-entrant across processes, `settle` commits or releases exactly
  once from any process, `sweep` releases unsettled executions, and a durable contract suite injects crashes.
- At-least-once `on_decided` hooks with retries on the injected clock; deterministic ids when the host seeds them.

### Integrations and tooling

- Adapters: LangGraph and LangChain v1 (both languages), Claude Agent SDK (both), OpenAI Agents SDK (both), Vercel
  AI SDK (TypeScript) and Pydantic AI (Python). Each uses the framework's own pause and resume and checks the approved
  arguments again right before the tool runs.
- `approval` events to the ambient sink (including `pending`), OpenTelemetry spans.
- Testing helpers: fake approvals, `FakeClock`, signed Slack, webhook and status requests, store and durable contract
  suites, a pytest plugin and Vitest matchers.
- The `viewport-hitl` CLI (`npx @viewportai/hitl` for TypeScript users): check, explain, test, receipts verify,
  pending, approve, deny, init.
- Cross-language conformance vectors in `spec/`; 28 examples (14 per language) that run with no API keys and check
  their own outcome; docs whose every code sample is pulled from those examples.

### Upgrading from earlier development builds

- Execution keys are now scoped per tenant. An execution recorded under a plain key with a tenant before this change
  is not found by `settle`: it fails closed (`hitl.unknown_execution`) and the sweep releases it as unsettled. This is
  pre-release, so there is no migration.

### Known limits in 0.1.0

Security-relevant limits are listed in [SECURITY.md](./SECURITY.md#known-limits-in-010).

- The TypeScript terminal channel keeps stdin closed after end of input; the Python channel reads again. A documented
  divergence.
- The TypeScript terminal channel resets a Node stream internal (`_readableState.flowing`) so a stdin it never read
  stays unread; a test pins this on Node 22 and 24.
- Execution records from development builds made before per-tenant keys are not found by `settle`; see
  [Upgrading from earlier development builds](#upgrading-from-earlier-development-builds).
- Claude Agent SDK `can_use_tool` gets no session id from the SDK: pass `session` to store session grants; `hooks()`
  needs nothing extra.
- `on_decided` hook retries live in the process: a crash between a decision and its hook loses the retry. Call
  `sweep()` and resume from `pending()` or `get()`. See [Durable execution](docs/concepts/durable-execution.mdx).
- Claude Agent SDK `mode="suspend"` defers only in non-interactive runs with one tool call per turn; otherwise the hook
  waits. See [Claude Agent SDK](docs/guides/claude-agent-sdk.mdx).
- LangGraph: with several calls in one bare `ToolNode` task, LangGraph replays every call on resume; tools in that node
  that are not gated must be idempotent. See [LangGraph](docs/guides/langgraph.mdx).
- Python OpenAI Agents: local MCP servers have no `require_approval` hook that sees arguments; pass their tools through
  `hitl.openai_agents.tools(gate, ...)`. Hosted MCP `on_approval` is TypeScript only in 0.1.
- The TypeScript SQLite store uses `node:sqlite` on Node 22.13 or later, else the optional `better-sqlite3` peer.
- `better-sqlite3` 13 needs Node 22.14 or later (it crashes on Node 22.12 and 22.13); use 12.x on older Node 22.
- `hitl.args_unstable` is raised only by the TypeScript LangGraph and OpenAI Agents adapters; core tools raise
  `core.tool_args_unstable`.
- Python typing: `mypy --strict` runs on the package source only; the test suite is type-checked with pyright (strict).
- Extra (undeclared) arguments: Python's pydantic-derived tools reject them, while a TS tool accepts them and passes them
  to `execute` unless its input schema sets `additionalProperties: false`.

### Planned for 0.2.0

- A per-transaction `connect` hook on the Postgres store, so a host can set the session state its forced row-level
  security policies need (for example `SET LOCAL app.tenant`) on every connection the store uses.

### Not in 0.1.0

- `who-can`, the Mastra adapter, a Redis store, timed escalation (`escalate:` is validated and reserved), the `web`
  approval page, signed receipt checkpoints, receipts with arguments (`include_args`), `ask_human` and
  `viewport-hitl mcp-proxy` are planned for later releases.
