#!/usr/bin/env node
// make examples: run every example with no API keys and fail on any non-zero exit.
//
// Convention (one directory per example, the directory name is the example's name; docs pull `#region` blocks from
// main.* by reference, see scripts/check-docs.mjs):
//
//   examples/ts/<name>/
//     main.ts        the single entry point; erasable TypeScript only (no enums, namespaces or parameter
//                    properties), relative imports spelled with `.ts`, because it runs under Node type stripping.
//                    Its header comment says what it shows. Type-checked first with examples/ts/tsconfig.json
//     package.json   { "name": "@viewportai/hitl-example-<name>", "private": true, "type": "module",
//                      "dependencies": { "@viewportai/hitl": "workspace:*", ... } } so the package resolves
//                    through the pnpm workspace (pnpm-workspace.yaml lists examples/ts/*)
//     run as:        node --experimental-strip-types main.ts   (cwd: the example directory)
//     needs:         `make build` first, since @viewportai/hitl resolves to ts/dist
//
//   examples/python/<name>/
//     main.py        the single entry point; imports only viewport-hitl, its extras and the standard library.
//                    Linted first with ruff (examples/python/ruff.toml extends the package config)
//     run as:        uv run --project <repo>/python --all-extras python main.py   (cwd: the example directory)
//
// Every example asserts its own outcome and exits non-zero when it does not hold. Every example: exits 0 within
// 120 s, needs no API keys (OPENAI_API_KEY, ANTHROPIC_API_KEY and every *_API_KEY
// are removed from its environment), makes no network calls (fakes or recorded fixtures), never reads stdin
// (stdin is closed), and writes scratch files only under its own `.viewport/` directory (gitignored) or a temp dir.
//
// Usage: node scripts/run-examples.mjs [name ...]   Runs only the named examples when names are given.
// In CI (CI=true or --ci) a language with no examples fails; locally it is reported and skipped.
import { existsSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fail, isCI, keylessEnv, log, relative, repoRoot, run } from "./lib/proc.mjs";

const TIMEOUT_MS = 120_000;
const only = process.argv.slice(2).filter((a) => !a.startsWith("--"));
const pyProject = join(repoRoot, "python");

const languages = [
  {
    lang: "ts",
    entry: "main.ts",
    extra: ["package.json"],
    // Strict types for every example (the same compiler and @types the package uses).
    check: () => ["corepack", ["pnpm", "--dir", join(repoRoot, "ts"), "exec", "tsc", "-p", "../examples/ts"]],
    cmd: () => ["node", ["--experimental-strip-types", "--disable-warning=ExperimentalWarning", "main.ts"]],
  },
  {
    lang: "python",
    entry: "main.py",
    extra: [],
    check: () => ["uv", ["run", "--project", pyProject, "ruff", "check", join(repoRoot, "examples", "python")]],
    cmd: () => ["uv", ["run", "--project", pyProject, "--all-extras", "python", "main.py"]],
  },
];

const problems = [];
let ran = 0;

for (const l of languages) {
  const base = join(repoRoot, "examples", l.lang);
  const dirs = existsSync(base)
    ? readdirSync(base)
        .filter((n) => !n.startsWith(".") && n !== "node_modules" && statSync(join(base, n)).isDirectory())
        .sort()
    : [];
  const selected = only.length ? dirs.filter((d) => only.includes(d)) : dirs;
  if (dirs.length === 0) {
    const msg = `no ${l.lang} examples in ${relative(base)}`;
    if (isCI) problems.push(msg);
    else log(`== ${msg}: skipped locally, fails in CI`);
    continue;
  }
  if (selected.length > 0) {
    const [cmd, args] = l.check();
    const res = await run(cmd, args, { cwd: repoRoot, env: keylessEnv(), timeoutMs: TIMEOUT_MS, capture: true });
    if (res.code === 0) log(`ok    ${l.lang} examples type/lint check`);
    else {
      problems.push(`${l.lang}: examples type/lint check failed`);
      fail(`FAIL  ${l.lang} examples type/lint check\n  $ ${cmd} ${args.join(" ")}`);
      fail(`${res.stdout}${res.stderr}`.trimEnd().replace(/^/gm, "  | "));
    }
  }
  for (const name of selected) {
    const dir = join(base, name);
    const label = `${l.lang}/${name}`;
    const missing = [l.entry, ...l.extra].filter((f) => !existsSync(join(dir, f)));
    if (missing.length) {
      problems.push(`${label}: missing ${missing.join(", ")}`);
      continue;
    }
    const [cmd, args] = l.cmd();
    const started = Date.now();
    // PYDANTIC_AI_NO_BANNER: Pydantic AI prints an observability banner on first run.
    const env = keylessEnv({ PYDANTIC_AI_NO_BANNER: "1" });
    const res = await run(cmd, args, { cwd: dir, env, timeoutMs: TIMEOUT_MS, capture: true });
    const secs = ((Date.now() - started) / 1000).toFixed(1);
    ran++;
    if (res.code === 0 && !res.timedOut) {
      log(`ok    ${label} (${secs}s)`);
      continue;
    }
    const why = res.timedOut ? `timed out after ${TIMEOUT_MS / 1000}s` : `exit ${res.code}`;
    problems.push(`${label}: ${why}`);
    fail(`FAIL  ${label} (${why}, ${secs}s)\n  $ ${cmd} ${args.join(" ")}`);
    const output = `${res.stdout}${res.stderr}`.trimEnd();
    if (output) fail(output.replace(/^/gm, "  | "));
  }
}

for (const name of only) {
  const known = languages.some((l) => existsSync(join(repoRoot, "examples", l.lang, name)));
  if (!known) problems.push(`no example named ${name}`);
}

if (problems.length) {
  fail(`\nexamples FAILED (${ran} run):`);
  for (const p of problems) fail(`  - ${p}`);
  process.exit(1);
}
log(`\nexamples OK (${ran} run)`);
