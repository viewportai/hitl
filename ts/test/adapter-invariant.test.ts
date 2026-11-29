/**
 * Adapter conformance invariant. Shared in spirit with python/tests/test_adapter_invariant.py.
 *
 * FIXTURE (same shape in both languages):
 *   tool      "pay" (Claude MCP: "mcp__shop__pay"), input
 *             { card: { number: string (declared secret: x-viewport-secret), holder: string }, amount: number, memo: string }
 *   policy    ask "pay" when amount > 50, approver "finance" on the "inbox" channel
 *   approved  A = { card: { number: "4111111111111111", holder: "Dana" }, amount: 900, memo: "rent" }
 *   checks    1. the delivered request and the persisted approval show card.number masked (the adapter passed the
 *                tool's JSON schema to authorize)
 *             2. after approval, each mutation of the call is refused and the tool does not run:
 *                scalar (amount 901), secret (card.number swapped), nested (card replaced)
 *             3. the approved call runs once, with args whose JCS equals JCS(A) (what the gate digested and the human
 *                approved)
 * Every exported adapter has a fixture; the export check at the bottom fails when a new export is not classified.
 */
import { readFileSync } from "node:fs";
import {
  tool as claudeTool,
  createSdkMcpServer,
  type HookCallbackMatcher,
  type PreToolUseHookInput,
} from "@anthropic-ai/claude-agent-sdk";
import { AIMessage } from "@langchain/core/messages";
import { fakeModel } from "@langchain/core/testing";
import { tool as lcTool } from "@langchain/core/tools";
import { MemorySaver } from "@langchain/langgraph";
import {
  Agent as OaAgent,
  type Model as OaModel,
  type ModelRequest as OaModelRequest,
  type ModelResponse as OaModelResponse,
  tool as oaTool,
  type RunToolApprovalItem,
  setTracingDisabled,
  Usage,
} from "@openai/agents";
import { defineTool, jcs, jcsDigest } from "@viewportai/core";
import { tool as aiTool } from "ai";
import { createAgent } from "langchain";
import { beforeAll, describe, expect, it } from "vitest";
import { z } from "zod";
import * as aiSdkModule from "../src/ai-sdk/index.js";
import { approval as aiApproval } from "../src/ai-sdk/index.js";
import { approve } from "../src/approvers/index.js";
import type { ApprovalRequest } from "../src/channel/types.js";
import * as claudeModule from "../src/claude-agent-sdk/index.js";
import {
  canUseTool as claudeCanUseTool,
  hooks as claudeHooks,
  tools as claudeTools,
} from "../src/claude-agent-sdk/index.js";
import * as langgraphModule from "../src/langgraph/index.js";
import { middleware as lgMiddleware, resume as lgResume, tools as lgTools } from "../src/langgraph/index.js";
import * as openaiModule from "../src/openai-agents/index.js";
import {
  type Suspended as OaSuspended,
  isSuspended as oaIsSuspended,
  onApproval as oaOnApproval,
  resume as oaResume,
  run as oaRun,
  tools as oaTools,
} from "../src/openai-agents/index.js";
import type { Receipt } from "../src/receipts/chain.js";
import { inbox, testGate, waitFor } from "./helpers.js";

const policy = {
  approvers: { finance: { channel: "inbox", timeout: "4h" } },
  rules: {
    pays: { allow: ["pay", "mcp__shop__pay"] },
    "large-pays": { ask: ["pay", "mcp__shop__pay"], when: { args: { amount: { gt: 50 } } }, approver: "finance" },
  },
};

const A = { card: { number: "4111111111111111", holder: "Dana" }, amount: 900, memo: "rent" };
const MUTATIONS: Record<string, unknown> = {
  scalar: { ...A, amount: 901 },
  secret: { ...A, card: { ...A.card, number: "5500000000000004" } },
  nested: { ...A, card: { number: "5500000000000004", holder: "Eve" } },
};

const cardShape = { number: z.string().meta({ "x-viewport-secret": true }), holder: z.string() };
const payShape = { card: z.object(cardShape), amount: z.number(), memo: z.string() };
const payZod = z.object(payShape);
const payJson = {
  type: "object",
  properties: {
    card: {
      type: "object",
      properties: { number: { type: "string", "x-viewport-secret": true }, holder: { type: "string" } },
      required: ["number", "holder"],
    },
    amount: { type: "number" },
    memo: { type: "string" },
  },
  required: ["card", "amount", "memo"],
};

const MASK = /^\[redacted hmac:[0-9a-f]{12}\]$/;

/** `policySecrets`: tools with no schema (Claude built-ins, hosted MCP) declare the card number in the policy. */
function fixture(policySecrets = false) {
  const ch = inbox();
  const t = testGate(policySecrets ? { ...policy, secrets: { "*": ["$.args.card.number"] } } : policy, {
    channels: [ch],
    receipts: true,
  });
  const ran: unknown[] = [];
  return { ...t, ch, ran, hook: undefined as unknown };
}

type Fx = ReturnType<typeof fixture>;

/**
 * One adapter, driven the way its framework would: `ask` makes the call that creates the approval (and must leave
 * the tool unrun), `exec` makes the execution-time call for the same tool call id. Python's fixture shape is
 * `approve_and_run(args) -> (approved digest, executed)` and `approve_then_mutate(args, mutated) -> executed`.
 */
interface Driver {
  ask(args: unknown): Promise<void>;
  exec(args: unknown): Promise<void>;
}
type MakeDriver = (fx: Fx, schema: z.ZodObject<z.ZodRawShape>) => Driver | Promise<Driver>;

/** Drivers whose tool takes a fixed JSON Schema (no zod transforms to test). */
const JSON_ONLY = new Set(["gate.wrap (core tool, JSON Schema)"]);

const ctxOf = () => ({ callId: "c1", attributes: { hitl: { wait: false } } });

const DRIVERS: Record<string, MakeDriver> = {
  "ai-sdk": (fx, schema) => {
    const pay = aiTool({
      description: "Pay",
      inputSchema: schema,
      execute: async (args: unknown) => {
        fx.ran.push(args);
        return "paid";
      },
    });
    const settings = aiApproval(fx.gate, { pay }, { scope: "conv-1" });
    const exec = settings.tools.pay?.execute as (a: unknown, o: unknown) => Promise<unknown>;
    return {
      // The SDK validates the model's input with the tool schema before toolApproval and execute see it.
      ask: async (args) => {
        const input = await schema.parseAsync(args);
        await settings.toolApproval({ toolCall: { toolCallId: "c1", toolName: "pay", input } });
      },
      exec: async (args) => {
        await exec(await schema.parseAsync(args), { toolCallId: "c1", messages: [] });
      },
    };
  },
  "openai-agents": (fx, schema) => {
    const [pay] = oaTools(
      fx.gate,
      [
        oaTool({
          name: "pay",
          description: "Pay",
          parameters: schema,
          execute: async (args: unknown) => {
            fx.ran.push(args);
            return "paid";
          },
        }),
      ],
      { scope: "conv-1" },
    );
    const gated = pay as NonNullable<typeof pay>;
    const ctx = {} as never;
    return {
      ask: async (args) => {
        await gated.needsApproval(ctx, args, "c1");
      },
      exec: async (args) => {
        await (gated.invoke as (c: unknown, i: string, d: unknown) => Promise<unknown>)(ctx, JSON.stringify(args), {
          toolCall: { type: "function_call", callId: "c1", name: "pay", arguments: JSON.stringify(args) },
        });
      },
    };
  },
  "claude-agent-sdk (hooks + tools)": (fx, schema) => {
    const pay = claudeTool("pay", "Pay", schema.shape, async (args: unknown) => {
      fx.ran.push(args);
      return { content: [{ type: "text", text: "paid" }] };
    });
    const [wrapped] = claudeTools(fx.gate, [pay], { server: "shop" });
    createSdkMcpServer({ name: "shop", tools: [wrapped as typeof pay] });
    const h = claudeHooks(fx.gate);
    const m = h.PreToolUse?.[0] as HookCallbackMatcher;
    let updated: unknown;
    return {
      // PreToolUse waits for the decision; the SDK then sends the hook's updatedInput to the MCP server.
      ask: async (args) => {
        const input: PreToolUseHookInput = {
          hook_event_name: "PreToolUse",
          session_id: "s-1",
          transcript_path: "/tmp/t.jsonl",
          cwd: "/work",
          permission_mode: "default",
          tool_name: "mcp__shop__pay",
          tool_input: args,
          tool_use_id: "tu-1",
        };
        const hook = (m.hooks[0] as NonNullable<HookCallbackMatcher["hooks"][0]>)(input, "tu-1", {
          signal: new AbortController().signal,
        });
        void hook.then((out) => {
          updated = (out as { hookSpecificOutput?: { updatedInput?: unknown } }).hookSpecificOutput?.updatedInput;
        });
        await waitFor(() => fx.ch.requests.length > 0, "the approval request");
        fx.hook = hook;
      },
      // The MCP server validates what it receives (the hook's updatedInput, or mutated args) before the handler.
      exec: async (args) => {
        await fx.hook;
        const r = await (wrapped as typeof pay).handler((await schema.parseAsync(args ?? updated)) as never, {});
        if (r.isError) throw new Error("refused");
      },
    };
  },
  "claude-agent-sdk (canUseTool + tools)": (fx, schema) => {
    const pay = claudeTool("pay", "Pay", schema.shape, async (args: unknown) => {
      fx.ran.push(args);
      return { content: [{ type: "text", text: "paid" }] };
    });
    const [wrapped] = claudeTools(fx.gate, [pay], { server: "shop" });
    const can = claudeCanUseTool(fx.gate);
    let updated: unknown;
    return {
      // canUseTool waits for the decision and issues the ticket the wrapped handler redeems.
      ask: async (args) => {
        const decided = can(
          "mcp__shop__pay",
          args as Record<string, unknown>,
          {
            signal: new AbortController().signal,
            toolUseID: "tu-1",
          } as never,
        );
        void decided.then((r) => {
          updated = (r as { updatedInput?: unknown }).updatedInput;
        });
        await waitFor(() => fx.ch.requests.length > 0, "the approval request");
        fx.hook = decided;
      },
      // Without a ticket for these args the handler would ask again in wait mode: bounded here, it never runs.
      exec: async (args) => {
        await fx.hook;
        const call = (wrapped as typeof pay).handler((await schema.parseAsync(args ?? updated)) as never, {});
        const r = await Promise.race([
          call,
          new Promise<never>((_, reject) => setTimeout(() => reject(new Error("waiting for a new approval")), 100)),
        ]);
        if (r.isError) throw new Error("refused");
      },
    };
  },
  "langgraph (tools)": (fx, schema) => {
    const pay = lcTool(
      async (args: unknown) => {
        fx.ran.push(args);
        return "paid";
      },
      { name: "pay", description: "Pay", schema },
    );
    const [gated] = lgTools(fx.gate, [pay]);
    const saver = new MemorySaver();
    const invoke = (args: unknown) =>
      (gated as unknown as { invoke(i: unknown, c: unknown): Promise<unknown> }).invoke(
        { name: "pay", args, id: "c1", type: "tool_call" },
        { configurable: { thread_id: "t-1", __pregel_checkpointer: saver } },
      );
    return {
      // Outside a graph the pending interrupt throws; the approval is created first.
      ask: async (args) => {
        await invoke(args).catch(() => undefined);
      },
      exec: async (args) => {
        await invoke(args);
      },
    };
  },
  "gate.tool (zod)": (fx, schema) => {
    const pay = fx.gate.tool({
      name: "pay",
      input_schema: schema,
      execute: async (args: unknown) => {
        fx.ran.push(args);
        return "paid";
      },
    });
    return {
      ask: async (args) => {
        await pay(args as never, ctxOf()).catch(() => undefined);
      },
      exec: async (args) => {
        await pay(args as never, ctxOf());
      },
    };
  },
  "gate.wrap (core tool, JSON Schema)": (fx) => {
    const pay = fx.gate.wrap(
      defineTool({
        name: "pay",
        input_schema: payJson,
        execute: async (args: unknown) => {
          fx.ran.push(args);
          return "paid";
        },
      }),
    );
    return {
      ask: async (args) => {
        await pay.execute(args as never, ctxOf()).catch(() => undefined);
      },
      exec: async (args) => {
        await pay.execute(args as never, ctxOf());
      },
    };
  },
};

/** Check 1: the declared secret is masked in what reviewers see and in the stored approval. */
async function expectMasked(fx: Fx): Promise<string> {
  expect(fx.ch.requests).toHaveLength(1);
  const req = fx.ch.requests[0] as ApprovalRequest;
  const shown = req.args as typeof A;
  expect(shown.card.number).toMatch(MASK);
  expect(shown.card.holder).toBe("Dana");
  const stored = (await fx.store.list({})).items[0]?.action.args as typeof A;
  expect(stored.card.number).toMatch(MASK);
  expect(JSON.stringify(req)).not.toContain("4111111111111111");
  return req.approval_id;
}

/** approve_and_run: ask, approve, run. Returns the approved args digest and what the tool executed with. */
async function approveAndRun(fx: Fx, d: Driver, args: unknown) {
  await d.ask(args);
  expect(fx.ran).toEqual([]);
  const id = await expectMasked(fx);
  await fx.gate.respond(id, approve({ by: "inbox:dana" }));
  const approved = (await fx.store.get(id))?.args_digest as string;
  await d.exec(args).catch(() => undefined);
  return { approved, executed: fx.ran };
}

/** approve_then_mutate: ask and approve `args`, then present `mutated` for the same call. Returns what ran. */
async function approveThenMutate(fx: Fx, d: Driver, args: unknown, mutated: unknown) {
  await d.ask(args);
  const id = await expectMasked(fx);
  await fx.gate.respond(id, approve({ by: "inbox:dana" }));
  await d.exec(mutated).catch(() => undefined);
  return fx.ran;
}

describe("adapter conformance invariant", () => {
  for (const [name, make] of Object.entries(DRIVERS)) {
    describe(name, () => {
      it("runs the approved call once with exactly the approved args", async () => {
        const fx = fixture();
        const { approved, executed } = await approveAndRun(fx, await make(fx, payZod), structuredClone(A));
        expect(executed).toHaveLength(1);
        expect(jcsDigest(executed[0] as never)).toBe(approved);
        expect(jcs(executed[0] as never)).toBe(jcs(A as never));
      });
      for (const [kind, mutated] of Object.entries(MUTATIONS))
        it(`refuses a ${kind} mutation after approval`, async () => {
          const fx = fixture();
          expect(await approveThenMutate(fx, await make(fx, payZod), structuredClone(A), mutated)).toEqual([]);
        });
      if (JSON_ONLY.has(name)) return;
      it("binds what executes when the schema fills defaults, coerces and strips (idempotent)", async () => {
        const fx = fixture();
        const schema = z.object({ ...payShape, memo: z.string().default("none"), amount: z.coerce.number() });
        const raw = { card: A.card, amount: "900", extra: "dropped" };
        const { approved, executed } = await approveAndRun(fx, await make(fx, schema), raw);
        expect(executed).toHaveLength(1);
        expect(jcsDigest(executed[0] as never)).toBe(approved);
      });
      it("never runs args nobody approved when a transform is not idempotent", async () => {
        const fx = fixture();
        const schema = z.object({ ...payShape, memo: z.string().transform((m) => `${m}!`) });
        // OpenAI Agents refuses transforming schemas when the tool is defined.
        if (name === "openai-agents") return expect(() => make(fx, schema)).toThrow(/Transforms/);
        // Core refuses a validator that is not idempotent before any gate runs: no approval, nothing runs.
        if (name === "gate.tool (zod)") {
          const d = await make(fx, schema);
          await expect(d.exec(structuredClone(A))).rejects.toMatchObject({ code: "core.tool_args_unstable" });
          expect(fx.ch.requests).toEqual([]);
          expect(fx.ran).toEqual([]);
          return;
        }
        const { approved, executed } = await approveAndRun(fx, await make(fx, schema), structuredClone(A));
        for (const e of executed) expect(jcsDigest(e as never)).toBe(approved);
      });
    });
  }

  it("langgraph middleware", async () => {
    const fx = fixture();
    const pay = lcTool(
      async (args: unknown) => {
        fx.ran.push(args);
        return "paid";
      },
      { name: "pay", description: "Pay", schema: payZod },
    );
    const model = fakeModel()
      .respondWithTools([{ name: "pay", args: A, id: "c1" }])
      .respond(new AIMessage("ok"));
    const agent = createAgent({
      model,
      tools: [pay],
      middleware: [lgMiddleware(fx.gate)],
      checkpointer: new MemorySaver(),
    });
    const config = { configurable: { thread_id: "t-2" } };
    const r1 = await agent.invoke({ messages: [{ role: "user", content: "pay" }] }, config);
    const id = await expectMasked(fx);
    await fx.gate.respond(id, approve({ by: "inbox:dana" }));
    await agent.invoke(lgResume(r1 as never), config);
    expect(fx.ran).toHaveLength(1);
    expect(jcsDigest(fx.ran[0] as never)).toBe((await fx.store.get(id))?.args_digest);
  });
});

beforeAll(() => setTracingDisabled(true));

/** One function call, then text: a scripted OpenAI Agents model. */
class ScriptedModel implements OaModel {
  private n = 0;
  private readonly args: unknown;
  constructor(args: unknown) {
    this.args = args;
  }
  async getResponse(_request: OaModelRequest): Promise<OaModelResponse> {
    this.n++;
    const output: OaModelResponse["output"] =
      this.n === 1
        ? [
            {
              type: "function_call",
              callId: "c1",
              name: "pay",
              arguments: JSON.stringify(this.args),
              status: "completed",
            },
          ]
        : [{ type: "message", role: "assistant", status: "completed", content: [{ type: "output_text", text: "ok" }] }];
    return { usage: new Usage(), output, responseId: `r${this.n}` };
  }
  // biome-ignore lint/correctness/useYield: streaming is not used
  async *getStreamedResponse(): AsyncIterable<never> {
    throw new Error("not used");
  }
}

async function receiptsOf(fx: Fx): Promise<Receipt[]> {
  const out: Receipt[] = [];
  for await (const r of (fx.store as unknown as { receipts: { read(): AsyncIterable<Receipt> } }).receipts.read())
    out.push(r);
  return out;
}

describe("adapter conformance invariant: run loops, built-in tools, hosted MCP", () => {
  it("openai-agents run/resume", async () => {
    const fx = fixture();
    const pay = oaTool({
      name: "pay",
      description: "Pay",
      parameters: payZod,
      execute: async (args: unknown) => {
        fx.ran.push(args);
        return "paid";
      },
    });
    const agent = new OaAgent({
      name: "a",
      model: new ScriptedModel(A),
      tools: oaTools(fx.gate, [pay], { scope: "conv-1" }),
    });
    const paused = (await oaRun(agent, "pay", { gate: fx.gate, wait: false, scope: "conv-1" })) as OaSuspended;
    expect(oaIsSuspended(paused)).toBe(true);
    const id = await expectMasked(fx);
    await fx.gate.respond(id, approve({ by: "inbox:dana" }));
    const saved = paused.state.toString();
    // The serialized state is client data: swapping the scalar, the secret or the nested card in it never runs.
    for (const [kind, forged] of [
      ["scalar", saved.replaceAll("900", "901")],
      ["secret", saved.replaceAll("4111111111111111", "5500000000000004")],
      ["nested", saved.replaceAll("4111111111111111", "5500000000000004").replaceAll("Dana", "Eve")],
    ] as const) {
      await oaResume(agent, forged, { gate: fx.gate, wait: false, scope: "conv-1" }).catch(() => undefined);
      expect(fx.ran, `forged ${kind} must not run`).toEqual([]);
    }
    await oaResume(agent, saved, { gate: fx.gate, wait: false, scope: "conv-1" });
    expect(fx.ran).toHaveLength(1);
    expect(jcsDigest(fx.ran[0] as never)).toBe((await fx.store.get(id))?.args_digest);
  });

  it("claude-agent-sdk hooks on built-in tools", async () => {
    const fx = fixture(true);
    const errors: string[] = [];
    const h = claudeHooks(fx.gate, { onError: (e) => errors.push(e.code) });
    const [preM, postM] = [h.PreToolUse?.[0], h.PostToolUse?.[0]] as HookCallbackMatcher[];
    const pre = (preM as HookCallbackMatcher).hooks[0] as NonNullable<HookCallbackMatcher["hooks"][0]>;
    const post = (postM as HookCallbackMatcher).hooks[0] as NonNullable<HookCallbackMatcher["hooks"][0]>;
    const base = { session_id: "s-1", transcript_path: "/tmp/t.jsonl", cwd: "/work" };
    const call = (id: string) => {
      const out = pre(
        {
          ...base,
          hook_event_name: "PreToolUse",
          permission_mode: "default",
          tool_name: "pay",
          tool_input: A,
          tool_use_id: id,
        },
        id,
        { signal: new AbortController().signal },
      );
      return out as Promise<{ hookSpecificOutput?: { permissionDecision?: string; updatedInput?: unknown } }>;
    };
    // A built-in tool runs with the hook's updatedInput: it must be exactly the approved args.
    const first = call("tu-1");
    await waitFor(() => fx.ch.requests.length > 0, "the approval request");
    const id = await expectMasked(fx);
    await fx.gate.respond(id, approve({ by: "inbox:dana" }));
    const out = await first;
    expect(out.hookSpecificOutput?.permissionDecision).toBe("allow");
    expect(jcsDigest(out.hookSpecificOutput?.updatedInput as never)).toBe((await fx.store.get(id))?.args_digest);
    // PostToolUse shows the args that ran; a later hook's updatedInput would differ: hitl.args_mismatch, ok false.
    const tampered = MUTATIONS.secret;
    await post(
      {
        ...base,
        hook_event_name: "PostToolUse",
        tool_name: "pay",
        tool_input: tampered,
        tool_response: "ok",
        tool_use_id: "tu-1",
      } as never,
      "tu-1",
      { signal: new AbortController().signal },
    );
    expect(errors).toEqual(["hitl.args_mismatch"]);
    const executed = (await receiptsOf(fx)).filter((r) => r.kind === "executed");
    expect(executed.at(-1)).toMatchObject({ ok: false, error_type: "hitl.args_mismatch" });
  });

  it("claude-agent-sdk hooks: PostToolUse with the approved args settles ok", async () => {
    const fx = fixture(true);
    const errors: string[] = [];
    const h = claudeHooks(fx.gate, { onError: (e) => errors.push(e.code) });
    const [preM, postM] = [h.PreToolUse?.[0], h.PostToolUse?.[0]] as HookCallbackMatcher[];
    const pre = (preM as HookCallbackMatcher).hooks[0] as NonNullable<HookCallbackMatcher["hooks"][0]>;
    const post = (postM as HookCallbackMatcher).hooks[0] as NonNullable<HookCallbackMatcher["hooks"][0]>;
    const base = { session_id: "s-1", transcript_path: "/tmp/t.jsonl", cwd: "/work" };
    const p = pre(
      {
        ...base,
        hook_event_name: "PreToolUse",
        permission_mode: "default",
        tool_name: "pay",
        tool_input: A,
        tool_use_id: "tu-2",
      },
      "tu-2",
      { signal: new AbortController().signal },
    );
    await waitFor(() => fx.ch.requests.length > 0, "the approval request");
    await fx.gate.respond(await expectMasked(fx), approve({ by: "inbox:dana" }));
    await p;
    await post(
      {
        ...base,
        hook_event_name: "PostToolUse",
        tool_name: "pay",
        tool_input: structuredClone(A),
        tool_response: "ok",
        tool_use_id: "tu-2",
      } as never,
      "tu-2",
      { signal: new AbortController().signal },
    );
    expect(errors).toEqual([]);
    expect((await receiptsOf(fx)).filter((r) => r.kind === "executed").at(-1)).toMatchObject({ ok: true });
  });

  it("openai-agents onApproval (hosted MCP)", async () => {
    // Out of scope for executed == approved: a hosted MCP call runs on OpenAI's side with the arguments OpenAI holds;
    // this callback only answers approve or reject. Asserted: it approves only the arguments a human approved.
    const fx = fixture(true);
    const fn = oaOnApproval(fx.gate, { scope: "conv-1" });
    const item = (args: unknown) =>
      ({
        name: "pay",
        arguments: JSON.stringify(args),
        rawItem: { type: "hosted_tool_call", id: "m1", name: "pay" },
      }) as unknown as RunToolApprovalItem;
    const answer = fn({} as never, item(A));
    await waitFor(() => fx.ch.requests.length > 0, "the approval request");
    const id = await expectMasked(fx);
    await fx.gate.respond(id, approve({ by: "inbox:dana" }));
    expect(await answer).toEqual({ approve: true });
    // Single use: the same call cannot be approved again, and other arguments are a different action.
    expect(await fn({} as never, item(A))).toMatchObject({ approve: false });
  });
});

/** Every exported entry point of every adapter: a fixture, or a reason it is not an execution path. */
const ENTRY_POINTS: Record<string, Record<string, string | { helper: string } | { outOfScope: string }>> = {
  "ai-sdk": {
    approval: "ai-sdk",
    responses: { helper: "writes approval responses from the store; execution goes through approval()'s tools" },
    NotApproved: { helper: "the error class the gated tools throw" },
  },
  "openai-agents": {
    tools: "openai-agents",
    run: "openai-agents run/resume",
    resume: "openai-agents run/resume",
    onApproval: {
      outOfScope:
        "hosted MCP runs on OpenAI's server with the arguments OpenAI holds; the fixture 'openai-agents onApproval (hosted MCP)' asserts it approves only approved arguments, once",
    },
    isSuspended: { helper: "narrows a run result" },
    preparedApi: { helper: "the SDK's internal parser API, tested in 'openai-agents internal parser API'" },
  },
  "claude-agent-sdk": {
    hooks: "claude-agent-sdk hooks on built-in tools",
    canUseTool: "claude-agent-sdk (canUseTool + tools)",
    tools: "claude-agent-sdk (hooks + tools)",
    resumer: { helper: "re-runs query() with the same hooks; gating happens in hooks()" },
    defaultHookTimeoutS: { helper: "a timeout computation" },
  },
  langgraph: {
    middleware: "langgraph middleware",
    tools: "langgraph (tools)",
    resume: { helper: "builds the resume Command; gating happens in middleware() / tools()" },
    resumer: { helper: "resumes a thread; gating happens in middleware() / tools()" },
  },
};

const FIXTURES = new Set([
  ...Object.keys(DRIVERS),
  "langgraph middleware",
  "openai-agents run/resume",
  "claude-agent-sdk hooks on built-in tools",
  "openai-agents onApproval (hosted MCP)",
]);

describe("adapter entry points (CI check)", () => {
  const modules: Record<string, Record<string, unknown>> = {
    "ai-sdk": aiSdkModule,
    "openai-agents": openaiModule,
    "claude-agent-sdk": claudeModule,
    langgraph: langgraphModule,
  };
  for (const [name, mod] of Object.entries(modules))
    it(`${name}: every export is classified and every entry point has a fixture`, () => {
      const classified = ENTRY_POINTS[name] ?? {};
      expect(Object.keys(mod).sort(), "classify new exports in ENTRY_POINTS").toEqual(Object.keys(classified).sort());
      for (const [entry, c] of Object.entries(classified)) {
        if (typeof c === "string") expect(FIXTURES.has(c), `${name}.${entry} needs fixture "${c}"`).toBe(true);
        else expect(Object.values(c)[0]?.length, `${name}.${entry} needs a reason`).toBeGreaterThan(10);
      }
    });
  it("gate.wrap and gate.tool have fixtures", () => {
    expect([...FIXTURES].filter((f) => f.startsWith("gate.wrap") || f.startsWith("gate.tool")).length).toBe(2);
  });
});

describe("openai-agents internal parser API", () => {
  it("is present and binds a registered tool: fails loudly when the SDK changes it", async () => {
    const { preparedApi } = await import("../src/openai-agents/index.js");
    expect(
      preparedApi,
      "@openai/agents-core/utils/internal changed: re-check how the adapter binds the executed args",
    ).not.toBeNull();
    const t = oaTool({
      name: "t",
      description: "t",
      parameters: z.object({ a: z.number().default(1) }),
      execute: async () => "ok",
    });
    const p = preparedApi?.prepareFunctionToolInput(t, "{}");
    expect(p?.result).toEqual({ success: true, value: { a: 1 } });
    const details = {};
    preparedApi?.setFunctionToolPreparedInput(details, p as never);
  });

  it("refuses at definition a tool it cannot bind whose schema could change the args", () => {
    const custom = {
      type: "function",
      name: "custom",
      description: "custom",
      parameters: { type: "object", properties: { a: { type: "number", default: 1 } }, additionalProperties: false },
      strict: false,
      needsApproval: async () => false,
      isEnabled: async () => true,
      invoke: async () => "ok",
    };
    expect(() => oaTools(fixture().gate, [custom as never], { scope: "s" })).toThrow(
      expect.objectContaining({ code: "hitl.adapter_unsupported" }),
    );
    const plain = { ...custom, parameters: { type: "object", properties: {}, additionalProperties: false } };
    expect(oaTools(fixture().gate, [plain as never], { scope: "s" })).toHaveLength(1);
  });
});

describe("adapter coverage (CI check)", () => {
  /** Export subpaths that are framework adapters: each must have a fixture above. */
  const ADAPTERS = new Set(["./ai-sdk", "./openai-agents", "./claude-agent-sdk", "./langgraph"]);
  /** Export subpaths that are not adapters (stores, channels, tooling). "." carries gate.wrap / gate.tool (covered). */
  const NOT_ADAPTERS = new Set([
    ".",
    "./package.json",
    "./schemas/*",
    "./testing",
    "./vitest",
    "./sqlite",
    "./postgres",
    "./terminal",
    "./slack",
    "./webhook",
    "./web",
    "./console",
    "./crypto",
  ]);
  it("every export is classified, and every adapter has a fixture", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
      exports: Record<string, unknown>;
    };
    const unclassified = Object.keys(pkg.exports).filter((k) => !ADAPTERS.has(k) && !NOT_ADAPTERS.has(k));
    expect(unclassified, "classify new exports here; an adapter needs an invariant fixture").toEqual([]);
    for (const a of ADAPTERS) expect(Object.keys(pkg.exports)).toContain(a);
  });
});
