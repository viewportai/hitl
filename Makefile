# One task interface for both languages. `make check` runs everything in order.
# Until @viewportai/core is published, the core repo must be checked out next to this one (../core).
# Node 25 and later ship without corepack: fall back to a pinned corepack from npm, which runs the pnpm version in
# package.json `packageManager`.
PNPM := $(shell command -v corepack >/dev/null 2>&1 && echo corepack pnpm || echo npx --yes corepack@0.36.0 pnpm)
UV := uv
.PHONY: setup setup-ts setup-py fix lint lint-ts lint-py types types-ts types-py test test-ts test-py \
        conformance build build-ts build-py examples docs check

setup: setup-ts setup-py
# pnpm links the viewport-hitl bin (ts/dist/bin.js) into every workspace package; a placeholder lets it link quietly
# on a fresh clone, and the build right after replaces it with the real CLI.
setup-ts:
	@mkdir -p ts/dist && [ -f ts/dist/bin.js ] || printf '#!/usr/bin/env node\nconsole.error("viewport-hitl: run make build-ts first");\nprocess.exit(1);\n' > ts/dist/bin.js
	$(PNPM) install
	cd ts && $(PNPM) exec tsup --silent
setup-py:
	cd python && $(UV) sync --all-extras

fix:
	cd ts && $(PNPM) exec biome check --write ..
	cd python && $(UV) run ruff format . && $(UV) run ruff check --fix .

lint: lint-ts lint-py
lint-ts:
	cd ts && $(PNPM) exec biome check ..
lint-py:
	cd python && $(UV) run ruff check . && $(UV) run ruff format --check .

types: types-ts types-py
types-ts:
	cd ts && $(PNPM) exec tsc --noEmit
types-py:
	cd python && $(UV) run pyright src tests && $(UV) run mypy --strict src/viewportai/hitl

test: test-ts test-py
test-ts:
	cd ts && $(PNPM) exec vitest run --coverage
test-py:
	cd python && $(UV) run pytest --cov=viewportai.hitl --cov-report=term-missing:skip-covered --cov-fail-under=90

conformance:
	node scripts/conformance.mjs

build: build-ts build-py
build-ts:
	cd ts && $(PNPM) exec tsup --silent && $(PNPM) exec publint --pack npm && \
	  { $(PNPM) exec attw --pack . --profile esm-only --quiet || $(PNPM) exec attw --pack . --profile esm-only; }
build-py:
	cd python && $(UV) build

# Every example in both languages, keyless (OPENAI_API_KEY, ANTHROPIC_API_KEY and every *_API_KEY unset), after
# type-checking (TS) and linting (Python) them. TS examples import @viewportai/hitl from ts/dist, so it is rebuilt first.
examples:
	cd ts && $(PNPM) exec tsup --silent
	node scripts/run-examples.mjs

# Docs honesty: code only through <include> of example regions, README blocks equal to their regions, README output
# blocks equal to a real run of their examples (needs ts/dist, built by make build or make examples), links,
# frontmatter, meta.json, status label, no em dashes.
docs:
	node scripts/check-docs.mjs

check: lint types test conformance build examples docs
