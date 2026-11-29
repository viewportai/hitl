# Contributing to Viewport HITL

Thanks for helping. This repo holds two packages that implement one spec: `ts/` (npm `@viewportai/hitl`) and
`python/` (PyPI `viewport-hitl`). A behavior change lands in both, with a conformance vector in `spec/` that proves
they agree.

## Setup

You need Node 22.18 or later with corepack (pnpm), Python 3.11+, [uv](https://docs.astral.sh/uv/), git and make.
The SQLite store uses `better-sqlite3`; its `node:sqlite` driver needs Node 22.13 or newer, so the `node:sqlite` store
tests skip on older Node 22 releases.

Until `@viewportai/core` is published, HITL links it by path in both languages, so check out `core` next to this
repo and build its TypeScript package once:

```sh
mkdir viewport && cd viewport
git clone https://github.com/viewportai/core.git
git clone https://github.com/viewportai/hitl.git
(cd core && make setup-ts build-ts)
cd hitl
make setup        # pnpm install (workspace: ts/ and examples/ts/*) and uv sync --all-extras (python/)
make check        # lint, strict types, tests with coverage, conformance, build, examples, docs
```

Rebuild core (`make setup-ts build-ts` in `../core`) after pulling core changes.

The store contract tests also run against Postgres when `VIEWPORT_HITL_TEST_POSTGRES_DSN` is set, for example
`postgresql://postgres:postgres@localhost:5432/hitl_test`. Without it they are skipped.

## Make targets

| Target | Does |
|---|---|
| `make setup` | Installs both languages (`setup-ts`, `setup-py`) |
| `make lint`, `make fix` | Biome (TypeScript, examples, scripts) and ruff (Python); `fix` applies safe fixes |
| `make types` | `tsc --noEmit` strict, pyright strict and `mypy --strict` |
| `make test` | Vitest and pytest, with coverage (fails under 90% in Python) |
| `make conformance` | Runs the shared vectors in `spec/conformance/` against both implementations and fails on any divergence |
| `make build` | tsup, publint and are-the-types-wrong; `uv build` |
| `make examples` | Rebuilds `ts/dist`, type-checks and lints the examples, then runs every one with API keys unset |
| `make docs` | Checks `docs/` and `README.md`: code only from example regions, README blocks equal to their regions, README output equal to a real run, links, frontmatter, no em dashes |
| `make check` | All of the above, in order |

Targeted runs while iterating: `cd ts && corepack pnpm exec vitest run test/gate.test.ts`,
`cd python && uv run pytest tests/test_gate.py`.

## Examples

`examples/<lang>/<name>/main.<ext>` holds end-to-end examples, the same name in both languages. Each runs with no
API keys (fakes and a `FakeClock`) and asserts its own outcome.

```sh
node scripts/run-examples.mjs                       # all of them (make examples also rebuilds ts/dist first)
node scripts/run-examples.mjs refund-threshold      # one, in both languages
uv run --project python python examples/python/refund-threshold/main.py
(cd examples/ts/refund-threshold && node --experimental-strip-types --no-warnings main.ts)
```

Docs pages pull code from examples by region (`// #region name` in TypeScript, `# region name` in Python); never
paste code into `docs/`. README code and output blocks are copies that `make docs` compares against the examples.

## Rules

- Conventional commits: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, `build:`, `ci:`, with a scope
  when it helps (`feat(python): ...`).
- Every behavior change has a test in both languages, and a conformance vector when it is observable across them.
- Security paths fail closed: errors, timeouts, unknown results, store failures and missing approvers all deny.
  Every such path has a deny test.
- Strict types in both languages, lint clean, coverage above 90%.
- Examples and docs snippets run with no API keys.
- Writing: direct, specific, no em dashes.

## Conformance

`spec/conformance/` holds language-neutral vectors. `make conformance` runs both implementations and fails on any
difference. Review every generated `expected` block before committing it.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](./SECURITY.md), never in a public issue.
