# Contributing to Viewport HITL

Thanks for helping. This repo holds two packages that implement one spec: `ts/` (npm `@viewportai/hitl`) and
`python/` (PyPI `viewport-hitl`). A behavior change lands in both, with a conformance vector in `spec/` that proves
they agree.

## Setup

Requirements: Node 22+, pnpm through corepack, Python 3.11+, uv.

```sh
make setup     # installs both languages
make check     # lint, types, tests, conformance, build, examples, docs
```

Until `@viewportai/core` is published, this repo expects the `core` repo checked out next to it (`../core`), linked
by path in both languages.

The store contract tests also run against Postgres when `VIEWPORT_HITL_TEST_POSTGRES_DSN` is set, for example
`postgresql://postgres:postgres@localhost:5432/hitl_test`.

## Rules

- Conventional commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`).
- Every behavior change has a test in both languages, and a conformance vector when it is observable across them.
- Security paths fail closed: errors, timeouts, unknown results, store failures and missing approvers all deny.
  Every such path has a deny test.
- Strict types in both languages, lint clean, coverage stays above 90%.
- Examples and docs snippets run with no API keys (scripted fakes).
- Writing style: direct, specific, no em dashes.

## Conformance

`spec/conformance/` holds language-neutral vectors. `node scripts/conformance.mjs` runs both implementations and
fails on any difference. Review every generated `expected` block before committing it.
