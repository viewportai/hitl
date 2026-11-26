# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and both packages follow semantic versioning in lockstep.

Nothing has been published yet. The 0.1.0 entries below describe what the first release will contain.

## [Unreleased]

### Added

- TypeScript package `@viewportai/hitl` and Python package `viewport-hitl` (import `from viewportai import hitl`):
  human approval and policy gates before agent side effects, built on `@viewportai/core`.
- Policy engine: rules, shorthand, limits, named risk scorers and tenant overlays. Policies are Matchers, readable
  by the people who approve.
- Approval lifecycle that fails closed: approvals bind to the exact JCS digest of the action, are single-use
  (compare-and-set on `consumed_at`), and every transition is compare-and-set on `version` with idempotency by
  review id. Consume-time re-evaluation is recorded as a `decision` receipt with `phase: consume`.
- Grants, identities and edits, plus `authorize(..., consume=False)` as the decide-only hook mode used by adapters.
- Approvers: `human`, `auto`, `chain` (in-process) and `quorum` (a quorum of people is YAML `quorum:` with `members`).
- Channels: CLI, Slack, webhook and signed links (the `web` primitive, without the page). Webhooks verify signatures
  over the raw body with constant-time compare and a timestamp window, and reject replay.
- Stores: memory, SQLite and Postgres, with a shared store contract suite that covers races.
- Receipts: file and SQLite receipts with `verify`.
- Adapters in Python and TypeScript for LangGraph, Claude Agent SDK and OpenAI Agents SDK, plus the Vercel AI SDK
  adapter for TypeScript and the Pydantic AI adapter for Python. Each uses the framework's own pause and resume and
  checks the approved arguments again right before the tool runs (`gate.redeem`).
- Invariants (`invariants:` in policies, the `invariant/v1` document shared with Viewport Evals): rules over what
  already ran, such as one charge per booking, enforced at authorize and again at consume, with bounded history.
- Durable execution: `execution_key` on consume, `gate.settle(key)` from any process, release of unsettled executions
  by `sweep()`, a durable contract suite for stores and gates, and at-least-once `on_decided` hooks.
- Tenants: a policy resolver per tenant (`hitl.policy_unavailable` denies only that tenant), one receipt chain per
  tenant (`receipts verify --chain`), tenant filters on reads, and read-only stores.
- Host-decided reviewers (`reviewer`, YAML `members: { permission }`), `pending` approval events, and a call's own
  approval taking precedence over grants.
- Webhook reviews are recorded as `webhook:<channel>:<by>`, so a webhook secret can never answer as a Slack member;
  inbound and outbound webhook secrets can differ.
- `operator_action` receipts, so one chain holds gate decisions and operator actions.
- The Viewport Console channel (`@viewportai/hitl/console`, `viewportai.hitl.console` with the `sign` extra):
  Ed25519-verified reviews, status pull in both directions, and `edits: redacted` for edits over redacted requests.
- Every timed wait sleeps on the injected clock, so a `FakeClock` drives long approvals with no real waiting.
- Testing helpers (fake approvals, `FakeClock`, signed Slack and webhook requests, store contract suite) and the
  `viewport-hitl` CLI (`npx @viewportai/hitl` for TypeScript users).
- Cross-language conformance vectors in `spec/`.
- Examples in Python and TypeScript that run with no API keys and check their own outcome: quickstart,
  refund-threshold, marketing-send, approval-expires, grants-and-edits, invariants, durable-settle, multi-tenant,
  console-review, rbac-reviewer, and an agent behind the gate for each supported framework. The docs pull every
  code sample from them.

### Notes

- `who-can` is not in v0.1. It moved to v0.2 because it could not be built honestly yet.
- The Mastra adapter is v0.2.
- Also planned for v0.2: timed escalation, Redis store, Ed25519 checkpoint signing, the `web` approval page,
  `ask_human`, and `viewport-hitl mcp-proxy`.
