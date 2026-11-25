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
  adapter for TypeScript.
- Testing helpers and the `viewport-hitl` CLI.
- Cross-language conformance vectors in `spec/`.

### Notes

- `who-can` is not in v0.1. It moved to v0.2 because it could not be built honestly yet.
- Pydantic AI and Mastra adapters are v0.2.
- Also planned for v0.2: timed escalation, Redis store, Ed25519 checkpoint signing, the `web` approval page,
  `ask_human`, and `viewport-hitl mcp-proxy`.
