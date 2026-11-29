import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { approve, auto, chain, deny, escalate, human, isDeferred, quorum } from "../src/approvers/index.js";
import type { ApprovalRequest } from "../src/channel/types.js";
import { HitlError } from "../src/errors.js";
import { renderRequest, terminal as terminalChannel } from "../src/terminal/index.js";
import { inbox, testGate } from "./helpers.js";

const request: ApprovalRequest = {
  approval_id: "apr_1",
  tool: "issue_refund",
  args: { amount: 900, note: "\u001b[2Jhi" },
  args_digest: "sha256:a",
  digest: "sha256:b",
  risk: 10,
  rules: ["large"],
  reason: "Big",
  requester: "user:42",
  tenant: null,
  expires_at: "2026-11-25T14:00:00.000Z",
  approver: "finance",
  to: null,
  edits: true,
  answers: ["approve", "deny"],
};
const ctx = {
  approval: { deliveries: [] } as never,
  wait: true,
  signal: new AbortController().signal,
  channels: new Map(),
};

describe("approvers", () => {
  it("auto forces its identity and fails closed on garbage", async () => {
    expect(await auto("kyc", () => approve({ by: "slack:spoof" })).review(request, ctx)).toMatchObject({
      answer: "approve",
      by: "auto:kyc",
    });
    expect(await auto(() => ({}) as never).review(request, ctx)).toMatchObject({ answer: "deny" });
  });

  it("chain takes the first non-escalate answer; all escalating denies", async () => {
    const c = chain(
      "c",
      auto("a", () => escalate()),
      auto("b", () => deny({ message: "no" })),
    );
    expect(await c.review(request, ctx)).toMatchObject({ answer: "deny", message: "no", by: "auto:b" });
    expect(
      await chain(
        "all",
        auto("a", () => escalate()),
      ).review(request, ctx),
    ).toMatchObject({ answer: "deny" });
    const withHuman = chain(
      "h",
      auto("a", () => escalate()),
      human(inbox("inbox")),
    );
    expect(withHuman.kind).toBe("human");
    expect(isDeferred(await withHuman.review(request, { ...ctx, wait: false }))).toBe(true);
  });

  it("quorum counts approvals and vetoes on deny", async () => {
    const yes = auto("y", () => approve());
    const no = auto("n", () => deny());
    expect(await quorum("q", 2, yes, yes, no).review(request, ctx)).toMatchObject({ answer: "deny" });
    expect(await quorum("q", 2, yes, yes).review(request, ctx)).toMatchObject({ answer: "approve", by: "auto:q" });
    expect(
      await quorum(
        "q",
        2,
        yes,
        auto("e", () => escalate()),
      ).review(request, ctx),
    ).toMatchObject({ answer: "deny" });
    expect(await quorum("q", 2, yes, human(inbox())).review(request, { ...ctx, wait: false })).toMatchObject({
      answer: "deny",
    });
    expect(() => quorum("q", 3, yes)).toThrow(RangeError);
  });

  it("human delivers once and records nothing when already delivered", async () => {
    const ch = inbox("inbox");
    const h = human(ch);
    const r = await h.review(request, { ...ctx, wait: false, approval: { deliveries: [] } as never });
    expect(r).toMatchObject({ deferred: true, deliveries: [{ channel: "inbox", ref: "inbox-1" }] });
    const again = await h.review(request, {
      ...ctx,
      wait: false,
      approval: { deliveries: [{ channel: "inbox", approver: "finance" }] } as never,
    });
    expect(again).toMatchObject({ deferred: true, deliveries: [] });
    await expect(human("missing").review(request, ctx)).rejects.toThrow(/not configured/);
  });

  it("code approvers registered by name answer asks in process", async () => {
    const { gate } = testGate(
      { rules: { r: { ask: "t", approver: ["kyc", "risk"] } } },
      { approvers: [auto("kyc", () => approve()), auto("risk", () => approve())] },
    );
    expect((await gate.authorize({ tool: "t" })).status).toBe("approved");
  });
});

/**
 * A fake terminal. Input typed before a request is on screen is dropped by design, so `lines` are typed as soon as
 * the first prompt shows (type-ahead within that one request).
 */
function terminal(lines: string[]) {
  const input = new PassThrough();
  const output = new PassThrough();
  let text = "";
  let typed = false;
  output.on("data", (d) => {
    text += String(d);
    if (!typed && text.includes("[a]pprove") && text.endsWith(": ")) {
      typed = true;
      setImmediate(() => {
        for (const l of lines) input.write(`${l}\n`);
      });
    }
  });
  return { input, output, text: () => text };
}

describe("terminal channel", () => {
  it("refuses without a TTY", async () => {
    const t = terminal([]);
    await expect(
      terminalChannel({ input: t.input, output: t.output }).prompt?.(request, new AbortController().signal),
    ).rejects.toThrow(HitlError);
  });

  it("approves, denies and edits with a reason", async () => {
    const t = terminal(["x", "a", "looks fine"]);
    const ch = terminalChannel({ input: t.input, output: t.output, tty: true, identity: "terminal:dana@host" });
    expect(await ch.prompt?.(request, new AbortController().signal)).toMatchObject({
      answer: "approve",
      by: "terminal:dana@host",
      reason: "looks fine",
      digest: "sha256:b",
    });
    expect(t.text()).toContain("Please answer");
    expect(t.text()).not.toContain("\u001b");
    const d = terminal(["d", "too much"]);
    expect(
      await terminalChannel({ input: d.input, output: d.output, tty: true }).prompt?.(
        request,
        new AbortController().signal,
      ),
    ).toMatchObject({ answer: "deny", message: "too much" });
    const e = terminal(["e", "e"]);
    let n = 0;
    const editor = () => (++n === 1 ? "not json" : '{"amount": 10}');
    expect(
      await terminalChannel({ input: e.input, output: e.output, tty: true, editor }).prompt?.(
        request,
        new AbortController().signal,
      ),
    ).toMatchObject({ answer: "approve", edited_args: { amount: 10 } });
  });

  it("works as the gate's terminal channel in wait mode", async () => {
    const t = terminal(["a", ""]);
    const { gate } = testGate(
      { rules: { r: { ask: "t" } } },
      { channels: [terminalChannel({ input: t.input, output: t.output, tty: true, identity: "terminal:dana@host" })] },
    );
    const a = await gate.authorize({ tool: "t", args: { x: 1 } });
    expect(a.status).toBe("approved");
    expect(renderRequest(request)).toContain("Approval needed: issue_refund");
  });
});

describe("terminal channel lifecycle", () => {
  it("never keeps the process alive between prompts: a process with an open stdin exits after the answer", async () => {
    const { spawn } = await import("node:child_process");
    const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const { pathToFileURL } = await import("node:url");
    const dir = mkdtempSync(join(tmpdir(), "hitl-terminal-"));
    try {
      // Run the TypeScript source directly (Node strips types); sources import siblings as .js, so map them to .ts.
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
      // stdin stays an open pipe (like a terminal nobody closes): the child must still exit on its own.
      writeFileSync(
        join(dir, "main.mjs"),
        `import { terminal } from ${JSON.stringify(pathToFileURL(join(import.meta.dirname, "../src/terminal/index.ts")).href)};
const ch = terminal({ tty: true, identity: "terminal:dana@host" });
const request = ${JSON.stringify(request)};
const r = await ch.prompt(request, new AbortController().signal);
process.stdout.write("\\nANSWER " + r.answer + "\\n");`,
      );
      const child = spawn(
        process.execPath,
        ["--experimental-strip-types", "--no-warnings", "--import", join(dir, "register.mjs"), join(dir, "main.mjs")],
        {
          cwd: join(import.meta.dirname, ".."),
          stdio: ["pipe", "pipe", "pipe"],
        },
      );
      let out = "";
      let err = "";
      child.stderr.on("data", (d) => {
        err += String(d);
      });
      // Answer once the request is on screen (input typed before that is dropped by design).
      let answered = false;
      child.stdout.on("data", (d) => {
        out += String(d);
        if (!answered && out.includes("[a]pprove")) {
          answered = true;
          child.stdin.write("a\n\n");
        }
      });
      const code = await new Promise<number | null>((resolve) => {
        const timer = setTimeout(() => {
          child.kill();
          resolve(null);
        }, 10_000);
        child.on("exit", (c) => {
          clearTimeout(timer);
          resolve(c);
        });
      });
      expect(out, err).toContain("ANSWER approve");
      expect(code, "the process hung after the answer").toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 20_000);
});
