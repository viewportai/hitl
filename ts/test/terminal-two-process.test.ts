/**
 * Two real processes: one waits on a terminal prompt (stdin an open pipe, a SQLite store), the other answers with
 * the real `viewport-hitl approve` CLI. The prompt ends and the action runs. With no answer, the prompt ends when the
 * approval expires. Runs the TypeScript sources directly (Node's type transform).
 */
import { type ChildProcess, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { SQLITE_DRIVER } from "./sqlite-driver.js";

const src = join(import.meta.dirname, "../src");
const url = (p: string) => JSON.stringify(pathToFileURL(join(src, p)).href);
const dir = mkdtempSync(join(tmpdir(), "hitl-two-process-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

// Sources import siblings as .js; map them to .ts.
writeFileSync(
  join(dir, "hooks.mjs"),
  `export async function resolve(spec, ctx, next) {
  try { return await next(spec, ctx); } catch (e) {
    if (spec.endsWith(".js") && ctx.parentURL?.endsWith(".ts")) return next(spec.slice(0, -3) + ".ts", ctx);
    throw e;
  }
}`,
);
writeFileSync(
  join(dir, "register.mjs"),
  `import { register } from "node:module"; register(${JSON.stringify(pathToFileURL(join(dir, "hooks.mjs")).href)});`,
);
const NODE = ["--experimental-strip-types", "--no-warnings", "--import", join(dir, "register.mjs")];
const env = { ...process.env, VIEWPORT_REDACT_KEY: "two-process-redaction-key-0123456789abcdef" };

function workspace(name: string, timeout: string) {
  const ws = join(dir, name);
  mkdirSync(join(ws, "policies"), { recursive: true });
  writeFileSync(
    join(ws, "policies", "send.yaml"),
    `approvers:\n  ops: { channel: terminal, timeout: ${timeout} }\nrules:\n  review: { ask: send, approver: ops }\n`,
  );
  const db = join(ws, "hitl.sqlite");
  writeFileSync(
    join(ws, "agent.mjs"),
    `import { Gate } from ${url("node.ts")};
import { sqlite } from ${url("sqlite/index.ts")};
import { terminal } from ${url("terminal/index.ts")};
const store = sqlite(${JSON.stringify(db)}, { driver: ${JSON.stringify(SQLITE_DRIVER)} });
const gate = new Gate({ policy: ${JSON.stringify(join(ws, "policies"))}, store, channels: [terminal({ tty: true })] });
const r = await gate.authorize({ tool: "send", args: { to: "ops@example.com" }, call_id: "c1" });
console.log("STATUS " + r.status);
if (r.granted) { console.log("RAN"); await r.succeeded(); }
await gate.idle();
await store.close();`,
  );
  return { ws, db };
}

function run(args: string[]) {
  const child = spawn(process.execPath, [...NODE, ...args], { env, stdio: ["pipe", "pipe", "pipe"] });
  let out = "";
  let err = "";
  child.stdout?.on("data", (d) => {
    out += String(d);
  });
  child.stderr?.on("data", (d) => {
    err += String(d);
  });
  return { child, out: () => out, err: () => err };
}

function exited(child: ChildProcess, ms: number): Promise<number | null> {
  return new Promise((resolve) => {
    if (child.exitCode !== null) return resolve(child.exitCode);
    const timer = setTimeout(() => {
      child.kill();
      resolve(null);
    }, ms);
    child.on("exit", (c) => {
      clearTimeout(timer);
      resolve(c);
    });
  });
}

async function until(cond: () => boolean, what: string, ms = 20_000): Promise<void> {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 20));
  }
}

describe("terminal prompt with another process deciding", () => {
  it("viewport-hitl approve from another shell ends the prompt and the action runs", async () => {
    const { ws, db } = workspace("approve", "5m");
    const agent = run([join(ws, "agent.mjs")]);
    await until(() => /\((apr_\w+)\)/.test(agent.out()), "the terminal prompt", 30_000);
    const id = (/\((apr_\w+)\)/.exec(agent.out()) as RegExpExecArray)[1] as string;
    const cli = run([join(src, "cli/bin.ts"), "approve", id, "--store", db, join(ws, "policies")]);
    expect(await exited(cli.child, 30_000), cli.err()).toBe(0);
    expect(await exited(agent.child, 30_000), agent.err()).toBe(0);
    expect(agent.out()).toContain("STATUS approved");
    expect(agent.out()).toContain("RAN");
    expect(agent.out()).toContain("no longer pending");
    agent.child.stdin?.end();
  }, 90_000);

  it("with no answer the prompt ends when the approval expires", async () => {
    const { ws } = workspace("expire", "2s");
    const agent = run([join(ws, "agent.mjs")]);
    await until(() => agent.out().includes("[a]pprove"), "the terminal prompt", 30_000);
    expect(await exited(agent.child, 30_000), agent.err()).toBe(0);
    expect(agent.out()).toContain("STATUS expired");
    expect(agent.out()).not.toContain("RAN");
    agent.child.stdin?.end();
  }, 90_000);
});
