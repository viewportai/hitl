#!/usr/bin/env node
// make conformance: run spec/conformance in both languages and fail on any divergence.
//
// Contract for the language runners (TypeScript: ts/test/conformance.test.ts, Python: python/tests/test_conformance.py)
//
//   1. Each runner reads every vector under spec/conformance/<suite>/*.yaml (files sorted by name) and checks the
//      vector's own `expect` / `issues` blocks with its test framework. A failed expectation fails the runner.
//   2. When the env var HITL_CONFORMANCE_OUT is set, the runner writes its results to that path (creating parent
//      directories) after all vectors ran, even if some failed: one UTF-8 JSON array, one entry per case:
//
//        { "file": "policy-eval/basics.yaml", "case": "<case name>", ...result fields }
//
//      `file` is the vector path relative to spec/conformance with forward slashes; `case` is the case `name`.
//      The (file, case) pair is unique. Result fields are the full observable output for that suite, using the
//      wire names (snake_case): policy-eval `decision` (the full decision JSON, `trace[].why` included),
//      policy-invalid `issues` ([{ path, code }]), digest `args_jcs` / `args_digest` / `action_digest`, and the same
//      rule for later suites (lifecycle, receipts, signatures): whatever both languages must agree on.
//   3. This script sets HITL_CONFORMANCE_OUT to spec/conformance/.results/<lang>.json (lang: ts, python), deletes
//      stale results first, and compares the two arrays entry by entry, keyed by (file, case). Values are compared
//      as parsed JSON: object key order does not matter, array order does, numbers compare by value (1 == 1.0),
//      and an absent key differs from null (omit unset fields the same way in both languages).
//      A case present in one language and missing in the other is a divergence.
//
// Outcomes: fails if either runner fails, if the results diverge, or (in CI: CI=true or --ci) if the Python
// runner is not present yet or either runner did not write results. Locally a missing Python side is reported and
// skipped so the TypeScript side can be iterated on alone.
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { fail, isCI, log, relative, repoRoot, run } from "./lib/proc.mjs";

const resultsDir = join(repoRoot, "spec", "conformance", ".results");
const tsDir = join(repoRoot, "ts");
const pyDir = join(repoRoot, "python");

const runners = [
  {
    lang: "ts",
    present: () => existsSync(join(tsDir, "test", "conformance.test.ts")),
    missing: "ts/test/conformance.test.ts",
    cmd: ["corepack", ["pnpm", "exec", "vitest", "run", "test/conformance.test.ts"]],
    cwd: tsDir,
  },
  {
    lang: "python",
    present: () => existsSync(join(pyDir, "pyproject.toml")) && existsSync(join(pyDir, "tests", "test_conformance.py")),
    missing: "python/pyproject.toml and python/tests/test_conformance.py",
    cmd: ["uv", ["run", "--all-extras", "pytest", "tests/test_conformance.py", "-q", "-p", "no:cacheprovider"]],
    cwd: pyDir,
  },
];

const problems = [];
const results = {};

rmSync(resultsDir, { recursive: true, force: true });
mkdirSync(resultsDir, { recursive: true });

for (const r of runners) {
  if (!r.present()) {
    const msg = `${r.lang} conformance not present (expected ${r.missing})`;
    if (isCI) problems.push(msg);
    else log(`\n== ${msg}: skipped locally, fails in CI`);
    continue;
  }
  const out = join(resultsDir, `${r.lang}.json`);
  log(`\n== ${r.lang} conformance (${relative(r.cwd)}: ${r.cmd[0]} ${r.cmd[1].join(" ")})`);
  const res = await run(r.cmd[0], r.cmd[1], {
    cwd: r.cwd,
    env: { ...process.env, HITL_CONFORMANCE_OUT: out },
    timeoutMs: 600_000,
  });
  if (res.timedOut) problems.push(`${r.lang} conformance timed out`);
  else if (res.code !== 0) problems.push(`${r.lang} conformance failed (exit ${res.code})`);
  if (!existsSync(out)) {
    const msg = `${r.lang} conformance wrote no results to ${relative(out)} (HITL_CONFORMANCE_OUT)`;
    if (isCI || res.code === 0) problems.push(msg);
    continue;
  }
  try {
    results[r.lang] = index(r.lang, JSON.parse(readFileSync(out, "utf8")));
  } catch (err) {
    problems.push(`${r.lang} results unreadable: ${err.message}`);
  }
}

if (results.ts && results.python) {
  const divergences = compare(results.ts, results.python);
  log(
    `\n== cross-language comparison: ${results.ts.size} ts cases, ${results.python.size} python cases, ` +
      `${divergences.length} divergence(s)`,
  );
  for (const d of divergences.slice(0, 50)) fail(`  ${d}`);
  if (divergences.length > 50) fail(`  ... and ${divergences.length - 50} more`);
  if (divergences.length) problems.push(`${divergences.length} case(s) diverge between TypeScript and Python`);
} else {
  const only = Object.keys(results);
  log(`\n== cross-language comparison skipped: results from ${only.length ? only.join(", ") : "no runner"} only`);
}

if (problems.length) {
  fail("\nconformance FAILED:");
  for (const p of problems) fail(`  - ${p}`);
  process.exit(1);
}
log("\nconformance OK");

/** Index a results array by "file :: case", rejecting malformed and duplicate entries. */
function index(lang, entries) {
  if (!Array.isArray(entries)) throw new Error("expected a JSON array");
  const map = new Map();
  for (const [i, e] of entries.entries()) {
    if (typeof e?.file !== "string" || typeof e?.case !== "string") {
      throw new Error(`entry ${i} needs string "file" and "case"`);
    }
    const key = `${e.file} :: ${e.case}`;
    if (map.has(key)) throw new Error(`duplicate case ${key}`);
    map.set(key, e);
  }
  if (map.size === 0) throw new Error("no cases");
  log(`   ${lang}: ${map.size} cases`);
  return map;
}

function compare(a, b) {
  const out = [];
  for (const key of new Set([...a.keys(), ...b.keys()])) {
    if (!a.has(key)) out.push(`${key}: missing in ts`);
    else if (!b.has(key)) out.push(`${key}: missing in python`);
    else {
      const d = firstDiff(a.get(key), b.get(key), "");
      if (d) out.push(`${key}: ${d}`);
    }
  }
  return out.sort();
}

/** First differing JSON path between two parsed values, or null when equal. */
function firstDiff(x, y, path) {
  const show = (v) => (v === undefined ? "(absent)" : JSON.stringify(v));
  const at = path || "(root)";
  if (Array.isArray(x) || Array.isArray(y)) {
    if (!Array.isArray(x) || !Array.isArray(y)) return `${at}: ts ${show(x)} != python ${show(y)}`;
    if (x.length !== y.length) return `${at}: length ts ${x.length} != python ${y.length}`;
    for (let i = 0; i < x.length; i++) {
      const d = firstDiff(x[i], y[i], `${path}[${i}]`);
      if (d) return d;
    }
    return null;
  }
  if (x && y && typeof x === "object" && typeof y === "object") {
    for (const k of [...new Set([...Object.keys(x), ...Object.keys(y)])].sort()) {
      const d = firstDiff(x[k], y[k], path ? `${path}.${k}` : k);
      if (d) return d;
    }
    return null;
  }
  return Object.is(x, y) || x === y ? null : `${at}: ts ${show(x)} != python ${show(y)}`;
}
