import {
  type CanUseTool,
  createSdkMcpServer,
  type HookCallbackMatcher,
  type HookJSONOutput,
  type PermissionUpdate,
  type PostToolUseHookInput,
  type PreToolUseHookInput,
  type SDKMessage,
  tool,
} from "@anthropic-ai/claude-agent-sdk";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { approve, deny } from "../src/approvers/index.js";
import type { ApprovalRequest } from "../src/channel/types.js";
import { canUseTool, defaultHookTimeoutS, hooks, resumer, tools } from "../src/claude-agent-sdk/index.js";
import { Gate } from "../src/gate.js";
import type { Receipt } from "../src/receipts/chain.js";
import { inbox, testGate, waitFor } from "./helpers.js";

const policy = {
  approvers: { finance: { channel: "inbox", timeout: "4h" } },
  rules: {
    reads: { allow: ["Read", "Grep"] },
    refunds: { allow: "mcp__payments__issue_refund" },
    "large-refunds": {
      ask: "mcp__payments__issue_refund",
      when: { args: { amount: { gt: 50 } } },
      approver: "finance",
      reason: "Refunds over $50 need finance",
      edits: true,
    },
    shell: { ask: "Bash", approver: "finance" },
    "no-rm": { deny: "Bash", when: { args: { command: { contains: "rm -rf" } } }, reason: "Never rm -rf" },
  },
};

function setup() {
  const ch = inbox();
  const t = testGate(policy, { channels: [ch], receipts: true });
  return { ...t, ch };
}

function preInput(tool_name: string, tool_input: unknown, tool_use_id: string, session = "s-1"): PreToolUseHookInput {
  return {
    hook_event_name: "PreToolUse",
    session_id: session,
    transcript_path: "/tmp/transcript.jsonl",
    cwd: "/work",
    permission_mode: "default",
    tool_name,
    tool_input,
    tool_use_id,
  };
}

function postInput(tool_name: string, tool_use_id: string, tool_input: unknown = {}): PostToolUseHookInput {
  return {
    hook_event_name: "PostToolUse",
    session_id: "s-1",
    transcript_path: "/tmp/transcript.jsonl",
    cwd: "/work",
    tool_name,
    tool_input,
    tool_response: "ok",
    tool_use_id,
  } as PostToolUseHookInput;
}

const signal = () => ({ signal: new AbortController().signal });

/** Invoke the PreToolUse callback the adapter returns, exactly as the SDK would. */
async function pre(matchers: Partial<Record<string, HookCallbackMatcher[]>>, input: PreToolUseHookInput) {
  const m = matchers.PreToolUse?.[0] as HookCallbackMatcher;
  const out = (await (m.hooks[0] as NonNullable<HookCallbackMatcher["hooks"][0]>)(
    input,
    input.tool_use_id,
    signal(),
  )) as HookJSONOutput & { hookSpecificOutput?: Record<string, unknown> };
  return out.hookSpecificOutput ?? {};
}

async function post(matchers: Partial<Record<string, HookCallbackMatcher[]>>, input: PostToolUseHookInput) {
  const m = matchers.PostToolUse?.[0] as HookCallbackMatcher;
  return (m.hooks[0] as NonNullable<HookCallbackMatcher["hooks"][0]>)(input, input.tool_use_id, signal());
}

async function until(fn: () => boolean): Promise<void> {
  await waitFor(fn, "the condition");
}

async function receipts(store: { receipts: { read(): AsyncIterable<Receipt> } }): Promise<Receipt[]> {
  const out: Receipt[] = [];
  for await (const r of store.receipts.read()) out.push(r);
  return out;
}

function refundServer(gate: Parameters<typeof tools>[0]) {
  const ran: unknown[] = [];
  const issueRefund = tool(
    "issue_refund",
    "Refund an order",
    { order_id: z.string(), amount: z.number() },
    async (args) => {
      ran.push(args);
      return { content: [{ type: "text", text: `Refunded ${args.amount}` }] };
    },
  );
  const [wrapped] = tools(gate, [issueRefund], { server: "payments" });
  const server = createSdkMcpServer({ name: "payments", tools: [wrapped as typeof issueRefund] });
  const run = (args: unknown) => (wrapped as typeof issueRefund).handler(args as never, {});
  return { ran, wrapped, server, run };
}

describe("claude-agent-sdk hooks", () => {
  it("builds PreToolUse with no SDK matcher (it filters `only` itself), a timeout and onFailure block", () => {
    const { gate } = setup();
    const h = hooks(gate, { only: "mcp__payments__*" });
    // The finance approver waits up to 4h: the hook outlives it by 30 s.
    expect(h.PreToolUse?.[0]).toMatchObject({ timeout: 14_430, onFailure: "block" });
    expect(h.PreToolUse?.[0]?.matcher).toBeUndefined();
    expect(hooks(gate, { timeout: 60 }).PreToolUse?.[0]?.timeout).toBe(60);
    expect(defaultHookTimeoutS(new Gate({ x: "ask" }, { defaultTimeout: "10m" }))).toBe(630);
    expect(defaultHookTimeoutS(new Gate({ policyResolver: () => ({}) }))).toBe(3630);
    expect(h.PostToolUse?.[0]?.matcher).toBeUndefined();
  });

  it("gates every name core's glob matches or cannot decide, including ones a regex matcher would miss", async () => {
    const { gate } = setup();
    const h = hooks(gate, { only: ["fs/*", "mcp__db__*"] });
    for (const [i, name] of [
      "x/../fs/write_file",
      "./fs/write",
      "fs//write",
      "fs/write\nx",
      "mcp__db__drop\nx",
    ].entries())
      expect(await pre(h, preInput(name, {}, `g${i}`)), name).toMatchObject({ permissionDecision: "deny" });
    expect(await pre(h, preInput("Read", { file_path: "/a" }, "r1"))).toEqual({});
  });

  it("leaves tools outside `only` to Claude's own permissions", async () => {
    const { gate } = setup();
    const h = hooks(gate, { only: ["mcp__payments__*"] });
    expect(await pre(h, preInput("Bash", { command: "ls" }, "t1"))).toEqual({});
  });

  it("allows with the frozen args as updatedInput, consumes built-ins and settles them in PostToolUse", async () => {
    const { gate, store } = setup();
    const h = hooks(gate);
    const out = await pre(h, preInput("Read", { file_path: "/a" }, "t1"));
    expect(out).toEqual({
      hookEventName: "PreToolUse",
      permissionDecision: "allow",
      updatedInput: { file_path: "/a" },
    });
    await post(h, postInput("Read", "t1", { file_path: "/a" }));
    const kinds = (await receipts(store)).map((r) => r.kind);
    expect(kinds).toContain("executed");
  });

  it("denies with the policy reason", async () => {
    const { gate } = setup();
    const out = await pre(hooks(gate), preInput("Bash", { command: "rm -rf /" }, "t1"));
    expect(out).toEqual({
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: "Never rm -rf",
    });
  });

  it("waits in the hook, then allows once a channel approves", async () => {
    const { gate, ch } = setup();
    const h = hooks(gate);
    const p = pre(h, preInput("Bash", { command: "ls" }, "t1"));
    await until(() => ch.requests.length === 1);
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, approve({ by: "inbox:dana" }));
    expect(await p).toMatchObject({ permissionDecision: "allow", updatedInput: { command: "ls" } });
    // A re-fired hook before the call settled holds a derived key: refused while the lease is live.
    expect(await pre(h, preInput("Bash", { command: "ls" }, "t1"))).toMatchObject({
      permissionDecision: "deny",
      permissionDecisionReason: "This call is already executing elsewhere; retry after it settles",
    });
    // Once PostToolUse settled it, replaying the same tool use cannot use the approval again.
    await post(h, postInput("Bash", "t1", { command: "ls" }));
    expect(await pre(h, preInput("Bash", { command: "ls" }, "t1"))).toMatchObject({
      permissionDecision: "deny",
      permissionDecisionReason: "This approval was already used",
    });
  });

  it("waits, then denies with the reviewer's message", async () => {
    const { gate, ch } = setup();
    const p = pre(hooks(gate), preInput("Bash", { command: "ls" }, "t1"));
    await until(() => ch.requests.length === 1);
    await gate.respond(
      (ch.requests[0] as ApprovalRequest).approval_id,
      deny({ by: "inbox:dana", message: "Not on prod" }),
    );
    expect(await p).toMatchObject({ permissionDecision: "deny", permissionDecisionReason: "Not on prod" });
  });

  it("denies when the gate fails (fail closed)", async () => {
    const { gate, store } = setup();
    store.findByKey = async () => {
      throw new Error("db down");
    };
    const out = await pre(hooks(gate), preInput("Bash", { command: "ls" }, "t1"));
    expect(out.permissionDecision).toBe("deny");
  });
});

describe("claude-agent-sdk suspend mode and wrapped SDK MCP tools", () => {
  it("defers, resumes after approval, and the wrapped handler runs once with the approved args", async () => {
    const { gate, ch } = setup();
    const { ran, run } = refundServer(gate);
    const h = hooks(gate, { mode: "suspend", only: "mcp__payments__*" });
    const input = preInput("mcp__payments__issue_refund", { order_id: "A-1", amount: 900 }, "toolu_1");
    expect(await pre(h, input)).toMatchObject({ permissionDecision: "defer" });
    const id = (ch.requests[0] as ApprovalRequest).approval_id;
    expect((await gate.get(id))?.resume).toEqual({
      adapter: "claude-agent-sdk",
      session_id: "s-1",
      tool_use_id: "toolu_1",
      permission_mode: "default",
      cwd: "/work",
    });
    // Resumed too early: defers again, nothing runs, nothing is re-delivered.
    expect(await pre(h, input)).toMatchObject({ permissionDecision: "defer" });
    expect(ch.requests).toHaveLength(1);

    await gate.respond(id, approve({ by: "inbox:dana" }));
    const allowed = await pre(h, input);
    expect(allowed).toMatchObject({ permissionDecision: "allow", updatedInput: { order_id: "A-1", amount: 900 } });
    // The SDK runs the handler with updatedInput; the wrapper verifies and consumes.
    const result = await run(allowed.updatedInput);
    expect(result.isError).toBeUndefined();
    expect(ran).toEqual([{ order_id: "A-1", amount: 900 }]);
    expect((await gate.get(id))?.consumed_at).not.toBeNull();

    // Replay: the hook fires again for the same call; the wrapper refuses the used approval.
    const again = await pre(h, input);
    const replay = await run(again.updatedInput ?? { order_id: "A-1", amount: 900 });
    expect(replay).toMatchObject({ isError: true });
    expect(ran).toHaveLength(1);
  });

  it("refuses args tampered with between the hook and the handler", async () => {
    const { gate, ch } = setup();
    const { ran, run } = refundServer(gate);
    const h = hooks(gate, { mode: "suspend", only: "mcp__payments__*" });
    const input = preInput("mcp__payments__issue_refund", { order_id: "A-1", amount: 900 }, "toolu_1");
    await pre(h, input);
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, approve({ by: "inbox:dana" }));
    expect(await pre(h, input)).toMatchObject({ permissionDecision: "allow" });
    const out = await run({ order_id: "A-1", amount: 9000 });
    expect(out).toMatchObject({
      isError: true,
      content: [{ text: "Not approved: the call differs from what was approved" }],
    });
    expect(ran).toEqual([]);
  });

  it("asks then denies: the handler never runs", async () => {
    const { gate, ch } = setup();
    const { ran } = refundServer(gate);
    const h = hooks(gate, { mode: "suspend" });
    const input = preInput("mcp__payments__issue_refund", { order_id: "A-1", amount: 900 }, "toolu_1");
    await pre(h, input);
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, deny({ by: "inbox:dana", message: "No" }));
    expect(await pre(h, input)).toMatchObject({ permissionDecision: "deny", permissionDecisionReason: "No" });
    expect(ran).toEqual([]);
  });

  it("uses edited args from the approver as updatedInput, and the wrapper accepts exactly those", async () => {
    const { gate, ch } = setup();
    const { ran, run } = refundServer(gate);
    const h = hooks(gate, { mode: "suspend" });
    const input = preInput("mcp__payments__issue_refund", { order_id: "A-1", amount: 900 }, "toolu_1");
    await pre(h, input);
    await gate.respond(
      (ch.requests[0] as ApprovalRequest).approval_id,
      approve({ by: "inbox:dana", edited_args: { order_id: "A-1", amount: 40 } }),
    );
    const allowed = await pre(h, input);
    expect(allowed.updatedInput).toEqual({ order_id: "A-1", amount: 40 });
    await run(allowed.updatedInput);
    expect(ran).toEqual([{ order_id: "A-1", amount: 40 }]);
  });

  it("falls back to waiting when several calls are in flight in one turn (defer would be ignored)", async () => {
    const { gate, ch } = setup();
    const h = hooks(gate, { mode: "suspend" });
    const a = pre(h, preInput("Bash", { command: "ls" }, "t1"));
    const b = pre(h, preInput("Bash", { command: "pwd" }, "t2"));
    await until(() => ch.requests.length === 2);
    for (const r of ch.requests) await gate.respond(r.approval_id, approve({ by: "inbox:dana" }));
    expect((await a).permissionDecision).toBe("allow");
    expect((await b).permissionDecision).toBe("allow");
  });

  it("never gates twice: hook and wrapper share one approval and one delivery", async () => {
    const { gate, ch, store } = setup();
    const { ran, run, wrapped } = refundServer(gate);
    expect(tools(gate, [wrapped as never], { server: "payments" })[0]).toBe(wrapped);
    const h = hooks(gate, { mode: "wait", only: "mcp__payments__*" });
    const p = pre(h, preInput("mcp__payments__issue_refund", { order_id: "A-1", amount: 900 }, "toolu_1"));
    await until(() => ch.requests.length === 1);
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, approve({ by: "inbox:dana" }));
    await run((await p).updatedInput);
    expect(ran).toHaveLength(1);
    expect((await store.list({})).items).toHaveLength(1);
    expect(ch.requests).toHaveLength(1);
  });

  it("without hooks, the wrapper gates the handler itself", async () => {
    const { gate, ch } = setup();
    const { ran, run } = refundServer(gate);
    expect(await run({ order_id: "A-1", amount: 20 })).toMatchObject({ content: [{ text: "Refunded 20" }] });
    const p = run({ order_id: "A-1", amount: 900 });
    await until(() => ch.requests.length === 1);
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, deny({ by: "inbox:dana", message: "no" }));
    expect(await p).toMatchObject({ isError: true, content: [{ text: "no" }] });
    expect(ran).toEqual([{ order_id: "A-1", amount: 20 }]);
  });

  it("needs the server name", () => {
    const { gate } = setup();
    expect(() => tools(gate, [], { server: "" })).toThrow(/server/);
  });
});

describe("claude-agent-sdk canUseTool", () => {
  const opts = (toolUseID: string, extra: Partial<Parameters<CanUseTool>[2]> = {}) =>
    ({ signal: new AbortController().signal, toolUseID, requestId: "r1", ...extra }) as Parameters<CanUseTool>[2];

  it("allows, denies, and waits for a human", async () => {
    const { gate, ch } = setup();
    const cut = canUseTool(gate);
    expect(await cut("Read", { file_path: "/a" }, opts("t1"))).toEqual({
      behavior: "allow",
      updatedInput: { file_path: "/a" },
      toolUseID: "t1",
    });
    expect(await cut("Bash", { command: "rm -rf /" }, opts("t2"))).toMatchObject({
      behavior: "deny",
      message: "Never rm -rf",
    });
    const p = cut("Bash", { command: "ls" }, opts("t3"));
    await until(() => ch.requests.length === 1);
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, deny({ by: "inbox:dana", message: "no" }));
    expect(await p).toMatchObject({ behavior: "deny", message: "no" });
  });

  it("a remembered session grant never becomes a Claude allow rule; later deny rules still apply", async () => {
    const { gate, ch } = setup();
    const cut = canUseTool(gate, { session: "sess-1" });
    const suggestions: PermissionUpdate[] = [
      { type: "addRules", rules: [{ toolName: "Bash" }], behavior: "allow", destination: "session" },
    ];
    const p = cut("Bash", { command: "ls" }, opts("t1", { suggestions }));
    await until(() => ch.requests.length === 1);
    await gate.respond(
      (ch.requests[0] as ApprovalRequest).approval_id,
      approve({ by: "inbox:dana", remember: { scope: "session", match: "tool" } }),
    );
    const first = await p;
    expect(first).toEqual({ behavior: "allow", updatedInput: { command: "ls" }, toolUseID: "t1" });
    expect(first).not.toHaveProperty("updatedPermissions");
    // The grant lives in the gate: the next Bash call in this session runs without asking...
    expect(await cut("Bash", { command: "pwd" }, opts("t2", { suggestions }))).toMatchObject({ behavior: "allow" });
    expect(ch.requests).toHaveLength(1);
    // ...and Claude still asks, so the deny rule still applies.
    expect(await cut("Bash", { command: "rm -rf /tmp/x" }, opts("t3", { suggestions }))).toMatchObject({
      behavior: "deny",
      message: "Never rm -rf",
    });
  });

  it("without a session the grant is not stored and the next call is asked again", async () => {
    const { gate, ch } = setup();
    const cut = canUseTool(gate);
    const p = cut("Bash", { command: "ls" }, opts("t1"));
    await until(() => ch.requests.length === 1);
    await gate.respond(
      (ch.requests[0] as ApprovalRequest).approval_id,
      approve({ by: "inbox:dana", remember: { scope: "session", match: "tool" } }),
    );
    expect(await p).not.toHaveProperty("updatedPermissions");
    void cut("Bash", { command: "pwd" }, opts("t2"));
    await until(() => ch.requests.length === 2);
  });
});

describe("claude-agent-sdk resumer", () => {
  it("resumes the deferred session with no prompt and its permission mode", async () => {
    const { gate, ch } = setup();
    const h = hooks(gate, { mode: "suspend" });
    const calls: { prompt: unknown; options: Record<string, unknown> | undefined }[] = [];
    const done = new Promise<void>((resolve, reject) => {
      gate.onDecided(
        resumer({
          options: { mcpServers: {} },
          query: (params) => {
            calls.push({ prompt: params.prompt, options: params.options as Record<string, unknown> });
            return (async function* () {
              yield { type: "result" } as unknown as SDKMessage;
              resolve();
            })();
          },
          onError: reject,
        }),
      );
    });
    await pre(h, { ...preInput("Bash", { command: "ls" }, "t1", "s-42"), permission_mode: "acceptEdits" });
    await gate.respond((ch.requests[0] as ApprovalRequest).approval_id, approve({ by: "inbox:dana" }));
    await done;
    expect(calls[0]?.options).toMatchObject({ resume: "s-42", permissionMode: "acceptEdits", cwd: "/work" });
    const prompt = calls[0]?.prompt as AsyncIterable<unknown>;
    const sent: unknown[] = [];
    for await (const m of prompt) sent.push(m);
    expect(sent).toEqual([]);
  });
});

describe("claude-agent-sdk hook timeout", () => {
  it("denies with hitl.hook_timeout 10 s before the registered timeout, on the gate's clock", async () => {
    const { gate, ch, clock } = setup();
    const h = hooks(gate, { timeout: 60 });
    const p = pre(h, preInput("Bash", { command: "ls" }, "t9"));
    await until(() => ch.requests.length === 1);
    clock.advance(49_000);
    await waitFor(() => clock.pending > 0, "the hook's bounded wait timer");
    clock.advance(1_000);
    expect(await p).toMatchObject({
      permissionDecision: "deny",
      permissionDecisionReason: expect.stringMatching(/hitl\.hook_timeout/),
    });
  });
});

describe("claude-agent-sdk tickets carry their session", () => {
  it("identical calls from two sessions are refused by an unbound server", async () => {
    const { gate } = setup();
    const { ran, run } = refundServer(gate);
    const h = hooks(gate, { only: "mcp__payments__*" });
    const args = { order_id: "A-1", amount: 20 };
    for (const [tuid, session] of [
      ["t-a", "s-a"],
      ["t-b", "s-b"],
    ] as const)
      expect(await pre(h, preInput("mcp__payments__issue_refund", args, tuid, session))).toMatchObject({
        permissionDecision: "allow",
      });
    const result = await run(args);
    expect(result).toMatchObject({
      isError: true,
      content: [{ text: expect.stringMatching(/hitl\.ticket_ambiguous/) }],
    });
    expect(ran).toEqual([]);
  });

  it("a server bound to a session takes only its session's ticket", async () => {
    const { gate } = setup();
    const { ran, wrapped: w } = refundServer(gate);
    const wrapped = w as NonNullable<typeof w>;
    const h = hooks(gate, { only: "mcp__payments__*" });
    const forA = tools(gate, [wrapped], { server: "payments", session: "s-a" })[0] as typeof wrapped;
    const forB = tools(gate, [wrapped], { server: "payments", session: "s-b" })[0] as typeof wrapped;
    const call = (t: typeof forA, a: unknown) => (t as typeof wrapped).handler(a as never, {});
    const args = { order_id: "A-1", amount: 20 };
    await pre(h, preInput("mcp__payments__issue_refund", args, "t-a", "s-a"));
    expect(await call(forB, args)).toMatchObject({ isError: true });
    await pre(h, preInput("mcp__payments__issue_refund", args, "t-b", "s-b"));
    expect(await call(forA, args)).toMatchObject({ content: [{ text: "Refunded 20" }] });
    expect(await call(forB, args)).toMatchObject({ content: [{ text: "Refunded 20" }] });
    expect(ran).toHaveLength(2);
    expect(await call(forA, args)).toMatchObject({ isError: true });
    const [again] = tools(gate, [forA], { server: "payments", session: "s-c" });
    expect(again).not.toBe(forA);
    expect(tools(gate, [forA], { server: "payments", session: "s-a" })[0]).toBe(forA);
  });
});

describe("claude-agent-sdk bound servers", () => {
  it("a bound server never takes a session-less ticket", async () => {
    const { gate } = setup();
    const { ran, wrapped: w } = refundServer(gate);
    const wrapped = w as NonNullable<typeof w>;
    const allow = canUseTool(gate);
    hooks(gate, { only: "mcp__payments__*" });
    const bound = tools(gate, [wrapped], { server: "payments", session: "s-a" })[0] as typeof wrapped;
    const args = { order_id: "A-1", amount: 20 };
    const ctx = {
      signal: new AbortController().signal,
      toolUseID: "t-x",
      requestId: "r1",
    } as Parameters<CanUseTool>[2];
    expect(await allow("mcp__payments__issue_refund", args, ctx)).toMatchObject({ behavior: "allow" });
    expect(await bound.handler(args as never, {})).toMatchObject({ isError: true });
    expect(ran).toEqual([]);
    expect(await wrapped.handler(args as never, {})).toMatchObject({ content: [{ text: "Refunded 20" }] });
    expect(ran).toEqual([args]);
  });
});

describe("claude-agent-sdk only filter", () => {
  it("gates a tool whose name the only glob cannot decide (fail closed)", async () => {
    const { gate } = setup();
    const h = hooks(gate, { only: "tools/**" });
    // "../tools/x" climbs out of the relative root: the glob cannot decide, so the call is gated (and denied by the policy).
    expect(await pre(h, preInput("../tools/x", {}, "t1"))).toMatchObject({ permissionDecision: "deny" });
    expect(await pre(h, preInput("Read", { file_path: "/a" }, "t2"))).toEqual({});
  });
});
