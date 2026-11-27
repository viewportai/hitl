/**
 * The `viewport-hitl` commands as functions (testable without a process): each returns an exit code and writes
 * through `io`. `bin.ts` only parses argv.
 */

import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { hostname, userInfo } from "node:os";
import { join } from "node:path";
import { didYouMean, formatIssue } from "@viewportai/core";
import { loadYaml } from "@viewportai/core/yaml";
import { approve, deny } from "../approvers/index.js";
import { PolicyError } from "../errors.js";
import { Gate } from "../gate.js";
import { lintPolicy } from "../policy/lint.js";
import { normalizeDocument, type PolicyTest } from "../policy/normalize.js";
import { Policy } from "../policy/policy.js";
import { runPolicyTests } from "../policy/tests.js";
import { verifyReceipts } from "../receipts/chain.js";
import { FileReceipts } from "../receipts/file.js";
import type { HitlStore, ReceiptStore } from "../store/types.js";
import type { Action } from "../types.js";

export interface Io {
  out(line: string): void;
  err(line: string): void;
}

export const consoleIo: Io = { out: (l) => process.stdout.write(`${l}\n`), err: (l) => process.stderr.write(`${l}\n`) };

function policyPaths(paths: readonly string[]): string[] {
  return paths.length > 0 ? [...paths] : ["policies"];
}

function load(paths: readonly string[], io: Io): Policy | null {
  try {
    return Policy.load(policyPaths(paths));
  } catch (e) {
    if (e instanceof PolicyError) {
      for (const i of e.issues) io.err(formatIssue(i));
      return null;
    }
    throw e;
  }
}

interface ToolSpec {
  name: string;
  description?: string;
  input_schema?: Record<string, unknown>;
}

function readTools(file: string): ToolSpec[] {
  const raw = JSON.parse(readFileSync(file, "utf8")) as unknown;
  const list = Array.isArray(raw) ? raw : (raw as { tools?: unknown }).tools;
  if (!Array.isArray(list)) throw new Error(`${file}: expected a JSON array of tools or { "tools": [...] }`);
  return list.map((t) => (typeof t === "string" ? { name: t } : (t as ToolSpec)));
}

/** `check [paths] [--tools tools.json] [--channels slack,terminal]`: schema plus lint. Exit 1 on errors. */
export function check(
  paths: readonly string[],
  options: { tools?: string; channels?: string[] },
  io: Io = consoleIo,
): number {
  const policy = load(paths, io);
  if (!policy) return 1;
  const findings = lintPolicy(policy, {
    ...(options.tools ? { tools: readTools(options.tools) } : {}),
    ...(options.channels ? { channels: options.channels } : {}),
  });
  for (const f of findings) {
    const where = f.file ? `${f.file}${f.line ? `:${f.line}:${f.column ?? 1}` : ""} ` : "";
    (f.level === "error" ? io.err : io.out)(`${where}${f.level} ${f.code} ${f.path}: ${f.message}`);
  }
  const errors = findings.filter((f) => f.level === "error").length;
  io.out(
    `${policy.rules.length} rules, ${policy.approvers.size} approvers, digest ${policy.digest}: ${errors} errors, ${findings.length - errors} warnings`,
  );
  return errors > 0 ? 1 : 0;
}

/** `explain --tool t --args '{...}' [--context k=v] [--actor id] [--tenant t] [--schema input-schema.json]`. */
export function explain(
  paths: readonly string[],
  options: {
    tool: string;
    args?: string;
    context?: string[];
    actor?: string;
    tenant?: string;
    usage?: string[];
    schema?: string;
  },
  io: Io = consoleIo,
): number {
  const policy = load(paths, io);
  if (!policy) return 1;
  const context: Record<string, unknown> = {};
  for (const kv of options.context ?? []) {
    const i = kv.indexOf("=");
    if (i <= 0) {
      io.err(`--context expects key=value, got ${kv}`);
      return 2;
    }
    const raw = kv.slice(i + 1);
    let value: unknown = raw;
    try {
      value = JSON.parse(raw);
    } catch {
      value = raw;
    }
    context[kv.slice(0, i)] = value;
  }
  const action: Action = {
    tool: options.tool,
    args: options.args ? (JSON.parse(options.args) as unknown) : {},
    ...(options.actor ? { actor: { id: options.actor } } : {}),
    ...(options.tenant ? { tenant: options.tenant } : {}),
    ...(Object.keys(context).length > 0 ? { context } : {}),
  };
  const usage: Record<string, number> = {};
  for (const kv of options.usage ?? []) {
    const i = kv.lastIndexOf("=");
    const n = Number(kv.slice(i + 1));
    if (i <= 0 || !Number.isFinite(n)) {
      io.err(`--usage expects <rule>=<number>, got ${kv}`);
      return 2;
    }
    const rule = kv.slice(0, i);
    const limited = policy.rules.filter((r) => r.limit).map((r) => r.id);
    if (!limited.includes(rule)) {
      const hint = didYouMean(rule, limited);
      io.err(
        `--usage ${rule}: no limit rule named "${rule}"${hint ? `. Did you mean "${hint}"?` : limited.length > 0 ? ` (limit rules: ${limited.join(", ")})` : " (the policy has no limit rules)"}`,
      );
      return 2;
    }
    usage[rule] = n;
  }
  // Limit rules without --usage start from zero usage, so they are decidable offline.
  for (const r of policy.rules) if (r.limit && usage[r.id] === undefined) usage[r.id] = 0;
  // The tool's input schema (--schema): its declared secrets are never printed; the policy's secrets: always apply.
  let inputSchema: Record<string, unknown> | undefined;
  if (options.schema) {
    try {
      const parsed = JSON.parse(readFileSync(options.schema, "utf8")) as unknown;
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("not a JSON object");
      inputSchema = parsed as Record<string, unknown>;
    } catch (e) {
      io.err(`--schema ${options.schema}: ${(e as Error).message}`);
      return 2;
    }
  }
  io.out(policy.evaluate(action, { usage, grants: [] }, inputSchema ? { inputSchema } : {}).explain());
  return 0;
}

function testFiles(paths: readonly string[]): string[] {
  const out: string[] = [];
  for (const p of policyPaths(paths)) {
    if (!existsSync(p)) continue;
    if (statSync(p).isDirectory()) {
      for (const f of readdirSync(p).sort()) if (/\.test\.ya?ml$/.test(f)) out.push(join(p, f));
    } else if (/\.test\.ya?ml$/.test(p)) out.push(p);
  }
  return out;
}

/** `test [paths]`: runs `tests:` blocks and `*.test.yaml` files. Exit 1 when any fails. */
export function test(paths: readonly string[], io: Io = consoleIo): number {
  const policy = load(
    paths.filter((p) => !/\.test\.ya?ml$/.test(p)),
    io,
  );
  if (!policy) return 1;
  const tests: PolicyTest[] = [...policy.tests];
  for (const f of testFiles(paths)) {
    try {
      const yaml = loadYaml(readFileSync(f, "utf8"), { file: f });
      tests.push(...normalizeDocument(yaml.value, { file: f, locate: (p) => yaml.locate(p) }).tests);
    } catch (e) {
      if (e instanceof PolicyError) {
        for (const i of e.issues) io.err(formatIssue(i));
        return 1;
      }
      throw e;
    }
  }
  const results = runPolicyTests(policy, tests);
  for (const r of results) {
    const where = r.file ? ` (${r.file}${r.line ? `:${r.line}` : ""})` : "";
    if (r.passed) io.out(`pass ${r.name}`);
    else io.err(`FAIL ${r.name}${where}\n  ${r.failures.join("\n  ")}`);
  }
  if (results.length === 0) {
    io.err("no policy tests found: add tests: to a policy or a *.test.yaml file");
    return 1;
  }
  const failed = results.filter((r) => !r.passed).length;
  io.out(`${results.length - failed} passed, ${failed} failed`);
  return failed > 0 ? 1 : 0;
}

/** Open a store from a CLI argument: a `.sqlite` / `.db` path or a `postgres://` DSN. */
export async function openStore(spec: string, options: { readonly?: boolean } = {}): Promise<HitlStore> {
  if (/^postgres(ql)?:\/\//.test(spec)) {
    const { postgres } = await import("../postgres/index.js");
    return postgres(spec, options.readonly ? { readonly: true } : {});
  }
  const { sqlite } = await import("../sqlite/index.js");
  return sqlite(spec, options.readonly ? { readonly: true } : {});
}

/**
 * `receipts verify <file.jsonl | store.sqlite | postgres://...> [--chain <tenant>] [--anchor sha256:...]`. Each
 * tenant has its own chain; without `--chain` the default (tenant-less) chain is verified. Exit 1 with the first
 * bad seq.
 */
export async function receiptsVerify(
  source: string,
  options: { anchor?: string; chain?: string },
  io: Io = consoleIo,
): Promise<number> {
  let store: ReceiptStore | undefined;
  let close: (() => Promise<void>) | undefined;
  if (/\.jsonl?$/.test(source)) {
    if (!existsSync(source) && options.chain === undefined) {
      io.err(`no receipts at ${source}`);
      return 1;
    }
    store = new FileReceipts(source);
  } else {
    const opened = await openStore(source, { readonly: true });
    close = () => opened.close?.() ?? Promise.resolve();
    store = opened.receipts;
    if (!store) {
      await close();
      io.err(`${source} has no receipts`);
      return 1;
    }
  }
  const label = options.chain === undefined ? "" : ` (chain ${options.chain})`;
  try {
    const r = await verifyReceipts(
      store.read(options.chain === undefined ? {} : { chain: options.chain }),
      options.anchor ? { anchor: options.anchor } : {},
    );
    if (!r.ok) {
      io.err(`BROKEN${label} at seq ${r.error?.seq}: ${r.error?.reason}`);
      return 1;
    }
    if (options.chain !== undefined && r.count === 0) {
      io.err(`no receipts on chain ${options.chain}`);
      return 1;
    }
    io.out(`ok${label}: ${r.count} receipts, head seq ${r.head?.seq ?? 0} ${r.head?.digest ?? "(empty)"}`);
    return 0;
  } catch (e) {
    io.err(`BROKEN${label}: ${(e as Error).message}`);
    return 1;
  } finally {
    await close?.();
  }
}

/** `pending --store <path|dsn>`. */
export async function pending(storeSpec: string, paths: readonly string[], io: Io = consoleIo): Promise<number> {
  const store = await openStore(storeSpec);
  try {
    // The CLI never creates approvals, so it never redacts: no redaction key needed.
    const gate = new Gate({ policy: policyPaths(paths), store, redact: false });
    let n = 0;
    for await (const a of gate.pending()) {
      n++;
      io.out(
        `${a.id}  ${a.action.tool}  rules=${a.decision.rules.join(",")}  expires=${a.expires_at}  needs=${a.requirements
          .filter((r) => !r.satisfied)
          .map((r) => r.approver)
          .join(",")}`,
      );
    }
    io.out(`${n} pending`);
    return 0;
  } finally {
    await store.close?.();
  }
}

const cliIdentity = (): string => {
  let user = process.env.USER ?? "unknown";
  try {
    user = userInfo().username;
  } catch {
    // keep env
  }
  return `terminal:${user}@${hostname()}`;
};

/** `approve <id>` / `deny <id>` against a shared store. The operator is trusted with store access; membership still applies. */
export async function answer(
  kind: "approve" | "deny",
  id: string,
  options: { store: string; by?: string; reason?: string; message?: string; paths?: readonly string[] },
  io: Io = consoleIo,
): Promise<number> {
  const store = await openStore(options.store);
  try {
    const gate = new Gate({ policy: policyPaths(options.paths ?? []), store, redact: false });
    const by = options.by ?? cliIdentity();
    const review =
      kind === "approve"
        ? approve({ by, ...(options.reason ? { reason: options.reason } : {}) })
        : deny({ by, ...(options.message ? { message: options.message, reason: options.message } : {}) });
    const r = await gate.respond(id, review, { via: "cli" });
    if (r.status === "not_found") {
      io.err(`no approval ${id}`);
      return 1;
    }
    if (r.status === "accepted" || r.status === "duplicate") {
      io.out(`${r.status}: ${id} is ${r.approval.status}`);
      return 0;
    }
    io.err(`${r.status}: ${r.message}`);
    return 1;
  } finally {
    await store.close?.();
  }
}

const READ = /^(get|list|search|read|lookup|find|fetch|query|describe|show|view|count|check)([_A-Z-]|$)/i;

/** `init --tools tools.json [--out policies/starter.yaml]`: reads allowed, everything else asks, every tool named. */
export function init(options: { tools: string; out?: string; force?: boolean }, io: Io = consoleIo): number {
  const tools = readTools(options.tools);
  const reads = tools.filter((t) => READ.test(t.name.replace(/^mcp__[^_]+__/, "")));
  const writes = tools.filter((t) => !reads.includes(t));
  const quote = (s: string) => JSON.stringify(s);
  const lines = [
    "# yaml-language-server: $schema=https://getviewport.com/schemas/hitl/policy/v1.json",
    "# Starter policy written by `viewport-hitl init`. Review it: reads run alone, everything else asks a human.",
    "version: 1",
    "default: deny",
    "rules:",
    ...(reads.length > 0 ? ["  reads:", `    allow: [${reads.map((t) => quote(t.name)).join(", ")}]`] : []),
    ...(writes.length > 0
      ? [
          "  writes:",
          `    ask: [${writes.map((t) => quote(t.name)).join(", ")}]`,
          "    reason: Side effects need a human until you narrow this rule",
        ]
      : []),
  ];
  const text = `${lines.join("\n")}\n`;
  // Validate what we wrote with the real loader.
  Policy.parse(text);
  if (!options.out) {
    io.out(text.trimEnd());
    return 0;
  }
  if (existsSync(options.out) && !options.force) {
    io.err(`${options.out} exists; pass --force to overwrite`);
    return 1;
  }
  writeFileSync(options.out, text);
  io.out(`wrote ${options.out}: ${reads.length} read tools allowed, ${writes.length} tools ask`);
  return 0;
}
