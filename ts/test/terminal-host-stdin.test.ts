/**
 * The terminal channel in a real process whose stdin the host also reads: a readline created per question, readline
 * created after an approval, and a plain CLI. The channel never changes stdin's ref state, so every host keeps
 * running, and the process still exits on its own when the work is done (stdin stays an open pipe throughout).
 */
import { type ChildProcess, spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, describe, expect, it } from "vitest";

const src = join(import.meta.dirname, "../src");
const url = (p: string) => JSON.stringify(pathToFileURL(join(src, p)).href);
const dir = mkdtempSync(join(tmpdir(), "hitl-host-stdin-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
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

const header = `import { createInterface } from "node:readline/promises";
import { Gate } from ${url("node.ts")};
import { MemoryStore } from ${url("store/memory.ts")};
import { terminal } from ${url("terminal/index.ts")};
const gate = new Gate({ rules: { r: { ask: "send" } } }, { store: new MemoryStore(), channels: [terminal({ tty: true, identity: "terminal:me@host" })] });
const ask = async (q) => { const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: false }); const a = await rl.question(q); rl.close(); return a; };
const send = async (n) => console.log("AUTH " + n + " " + (await gate.authorize({ tool: "send", call_id: "c" + n })).status);
`;

/** Run a host script; answer "you> " with a message and every approval prompt with "a". stdin is never closed. */
async function host(
  name: string,
  body: string,
  ms = 30_000,
): Promise<{ code: number | null; out: string; err: string }> {
  const file = join(dir, `${name}.mjs`);
  writeFileSync(file, header + body);
  const child: ChildProcess = spawn(
    process.execPath,
    ["--experimental-transform-types", "--no-warnings", "--import", join(dir, "register.mjs"), file],
    { stdio: ["pipe", "pipe", "pipe"] },
  );
  let out = "";
  let err = "";
  let answered = 0;
  let replied = 0;
  child.stderr?.on("data", (d) => {
    err += String(d);
  });
  child.stdout?.on("data", (d) => {
    out += String(d);
    const prompts = out.split("[a]pprove").length - 1;
    const questions = out.split("you> ").length - 1;
    while (answered < prompts) {
      answered++;
      child.stdin?.write("a\n\n");
    }
    while (replied < questions) {
      replied++;
      const n = replied;
      // A person takes a moment to type: by then nothing but stdin is left to keep the host's process alive.
      setTimeout(() => child.stdin?.write(`message ${n}\n`), 300);
    }
  });
  const code = await new Promise<number | null>((resolve) => {
    const timer = setTimeout(() => {
      child.kill();
      resolve(null);
    }, ms);
    child.on("exit", (c) => {
      clearTimeout(timer);
      resolve(c);
    });
  });
  child.stdin?.end();
  return { code, out, err };
}

describe("the terminal channel with a host that reads stdin", () => {
  it("a readline created per question keeps working across approvals (all turns run, then the process exits)", async () => {
    const r = await host(
      "per-question",
      `for (let n = 1; n <= 3; n++) { console.log("TURN " + n + " " + (await ask("you> "))); await send(n); }
console.log("DONE");`,
    );
    expect(r.out, r.err).toContain("DONE");
    expect(r.out).toContain("TURN 3 message 3");
    expect(r.out).toContain("AUTH 3 approved");
    expect(r.code, r.err).toBe(0);
  }, 60_000);

  it("a REPL created after an approval reads stdin normally", async () => {
    const r = await host(
      "authorize-then-repl",
      `await send(1);
const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: false });
console.log("GOT " + (await rl.question("you> ")));
console.log("GOT " + (await rl.question("you> ")));
rl.close();
console.log("DONE");`,
    );
    expect(r.out, r.err).toContain("AUTH 1 approved");
    expect(r.out).toContain("GOT message 2");
    expect(r.out).toContain("DONE");
    expect(r.code, r.err).toBe(0);
  }, 60_000);

  it("a plain CLI exits on its own after its approvals", async () => {
    const r = await host("plain", `await send(1); await send(2); console.log("DONE");`);
    expect(r.out, r.err).toContain("AUTH 2 approved");
    expect(r.code, r.err).toBe(0);
  }, 60_000);
});
