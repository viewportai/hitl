# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and both packages follow semantic versioning in lockstep.

## [0.1.0] - Unreleased

Nothing has been published yet. This section describes what 0.1.0 contains: the TypeScript package
`@viewportai/hitl` and the Python package `viewport-hitl` (import `from viewportai import hitl`), built on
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

### Planned for 0.2.0

- A per-transaction `connect` hook on the Postgres store, so a host can set the session state its forced row-level
  security policies need (for example `SET LOCAL app.tenant`) on every connection the store uses.

### Not in 0.1.0

- `who-can`, the Mastra adapter, a Redis store, timed escalation (`escalate:` is validated and reserved), the `web`
  approval page, signed receipt checkpoints, receipts with arguments (`include_args`), `ask_human` and
  `viewport-hitl mcp-proxy` are planned for later releases.
