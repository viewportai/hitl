/**
 * `@viewportai/hitl/langgraph`: LangGraph / LangChain v1 (JS) integration (DESIGN 7.2).
 *
 * ```ts
 * const agent = createAgent({ model, tools, middleware: [middleware(gate)], checkpointer });
 * const result = await agent.invoke({ messages }, config);           // result.__interrupt__ holds pending approvals
 * await agent.invoke(resume(result.__interrupt__), config);          // after the approval was decided anywhere
 * ```
 *
 * Pending approvals use LangGraph's own `interrupt()`: the value is a superset of LangChain's per-call
 * `tool_approval` request with a `viewport` key, so existing LangGraph UIs render it. The resume value is a wake-up
 * by default: the decision is read from the gate's store, where it arrived through an authenticated channel. Native
 * decisions in the resume payload count only with `trustResume: true` (recorded as `decided_via: resume_payload`).
 *
 * The approval is consumed right before the tool runs (digest of the args about to run, current policy, limits,
 * single use), in the same wrapper that interrupted, so it is the execution-time check as well.
 */

import { ToolMessage } from "@langchain/core/messages";
import { tool as lcTool, type StructuredToolInterface } from "@langchain/core/tools";
import { toJsonSchema } from "@langchain/core/utils/json_schema";
import {
  Command,
  getConfig,
  type Interrupt,
  type InterruptOptions,
  interrupt,
  isGraphBubbleUp,
} from "@langchain/langgraph";
import type { Tool } from "@viewportai/core";
import { createMiddleware } from "langchain";
import { type JsonSchema, schemaOption, toolInputSchema } from "../gate/schema.js";
import { coreParser, type ParseArgs, stableArgs, standardParser } from "../gate/stable.js";
import { type Action, type Approval, type Authorization, type Gate, gatedBy, HitlError } from "../index.js";

const lcParser = standardParser;

/** A LangChain tool's schema as JSON Schema (zod 3 or 4, Standard JSON Schema, or JSON Schema already). */
function lcSchema(schema: unknown): JsonSchema | undefined {
  const direct = toolInputSchema(schema);
  if (direct) return direct;
  if (typeof schema !== "object" || schema === null) return undefined;
  try {
    const out = toJsonSchema(schema as never);
    return typeof out === "object" && out !== null ? (out as JsonSchema) : undefined;
  } catch {
    return undefined;
  }
}

const ADAPTER = "langgraph";
const SELF_GATED = Symbol.for("viewportai.hitl.langgraph.gated");

/** The extra fields an action may carry, derived per call (who the agent acts for, tenant, resource, context). */
export type ActionFields = Partial<Pick<Action, "actor" | "tenant" | "resource" | "context">>;

/** One tool call as the adapter sees it. */
export interface LangGraphToolCall {
  readonly name: string;
  readonly args: unknown;
  readonly id: string | undefined;
  /** The LangGraph config of the running task (`configurable.thread_id`...). */
  readonly config: Record<string, unknown> | undefined;
}

export interface LangGraphOptions {
  /**
   * Accept native LangChain decisions (`approve | edit | reject | respond`) in the resume payload as reviews. Off by
   * default: whoever can call `graph.invoke(new Command({ resume }))` could otherwise approve anything. When on, the
   * review is recorded with `decided_via: resume_payload`.
   */
  trustResume?: boolean;
  /** Identity in a trusted resume review. Default `"langgraph:resume"`. */
  resumeBy?: string;
  /** Per-call action fields: actor, tenant, resource, extra context. */
  action?: (call: LangGraphToolCall) => ActionFields | undefined;
}

/** The interrupt value: LangChain's per-call `tool_approval` request plus a `viewport` key. */
export interface ViewportInterruptValue {
  type: "tool_approval";
  tool_call_id: string;
  name: string;
  args: unknown;
  description: string;
  viewport: {
    approval_id: string;
    action_digest: string;
    status: Approval["status"];
    risk: number;
    rules: string[];
    reason: string | null;
    expires_at: string;
  };
}

/** The wake-up resume value: the decision is read from the store. */
export interface WakeUp {
  viewport_approval_id: string;
}

type NativeDecision =
  | { type: "approve" }
  | { type: "edit"; edited_action: { name: string; args: Record<string, unknown> } }
  | { type: "reject"; message?: string }
  | { type: "respond"; message: string };

/** JSON Schema for the resume value, surfaced to clients as `Interrupt.response_schema` (not used to validate). */
const RESPONSE_SCHEMA = {
  anyOf: [
    {
      type: "object",
      properties: { viewport_approval_id: { type: "string" } },
      required: ["viewport_approval_id"],
    },
    { type: "object", properties: { type: { const: "approve" } }, required: ["type"] },
    {
      type: "object",
      properties: {
        type: { const: "edit" },
        edited_action: {
          type: "object",
          properties: { name: { type: "string" }, args: { type: "object" } },
          required: ["name", "args"],
        },
      },
      required: ["type", "edited_action"],
    },
    {
      type: "object",
      properties: { type: { const: "reject" }, message: { type: "string" } },
      required: ["type"],
    },
    {
      type: "object",
      properties: { type: { const: "respond" }, message: { type: "string" } },
      required: ["type", "message"],
    },
  ],
};

// ---------------------------------------------------------------- the gating core

type Outcome<R> = { kind: "run"; result: R } | { kind: "refuse"; message: string; status: "error" | "success" };

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function configurable(config: Record<string, unknown> | undefined): Record<string, unknown> {
  const c = config?.configurable;
  return isRecord(c) ? c : {};
}

function parseDecision(v: unknown, tool: string): NativeDecision | null {
  if (!isRecord(v)) return null;
  switch (v.type) {
    case "approve":
      return { type: "approve" };
    case "edit": {
      const ea = v.edited_action;
      if (!isRecord(ea) || ea.name !== tool || !isRecord(ea.args)) return null;
      return { type: "edit", edited_action: { name: tool, args: ea.args } };
    }
    case "reject":
      return v.message === undefined || typeof v.message === "string"
        ? { type: "reject", ...(typeof v.message === "string" ? { message: v.message } : {}) }
        : null;
    case "respond":
      return typeof v.message === "string" ? { type: "respond", message: v.message } : null;
    default:
      return null;
  }
}

function interruptValue(call: LangGraphToolCall, auth: Authorization, approval: Approval): ViewportInterruptValue {
  const reason = approval.decision.reason ?? null;
  return {
    type: "tool_approval",
    tool_call_id: call.id as string,
    name: call.name,
    // The stored (redacted) args: what reviewers may see.
    args: approval.action.args,
    description: reason ? `${reason}\n\nTool: ${call.name}` : `Tool execution requires approval\n\nTool: ${call.name}`,
    viewport: {
      approval_id: approval.id,
      action_digest: approval.action_digest,
      status: approval.status,
      risk: auth.decision.risk,
      rules: [...approval.decision.rules],
      reason,
      expires_at: approval.expires_at,
    },
  };
}

/**
 * Gate one tool call inside a running LangGraph task: authorize (suspend mode), interrupt while pending, record a
 * trusted native decision when opted in, then consume and run with the frozen (or edited) args. Every error that is
 * not LangGraph control flow denies.
 */
async function gateCall<R>(
  gate: Gate,
  options: LangGraphOptions,
  call: LangGraphToolCall,
  run: (args: unknown) => Promise<R>,
  failed: (result: R) => boolean,
  schema?: JsonSchema,
  parse?: ParseArgs,
): Promise<Outcome<R>> {
  const conf = configurable(call.config);
  if (!conf.__pregel_checkpointer) {
    throw new HitlError(
      "hitl.checkpointer_required",
      "The LangGraph adapter needs a checkpointer (e.g. MemorySaver) so pending approvals survive; pass one to createAgent or compile()",
    );
  }
  if (typeof call.id !== "string" || call.id.length === 0) {
    return { kind: "refuse", status: "error", message: `Not approved: the call to ${call.name} has no tool call id` };
  }
  let auth: Authorization;
  let responded: string | undefined;
  try {
    const threadId = typeof conf.thread_id === "string" ? conf.thread_id : undefined;
    const extra = options.action?.(call) ?? {};
    const action: Action = {
      tool: call.name,
      args: call.args,
      call_id: call.id,
      ...(extra.actor !== undefined ? { actor: extra.actor } : {}),
      ...(extra.tenant !== undefined ? { tenant: extra.tenant } : {}),
      ...(extra.resource !== undefined ? { resource: extra.resource } : {}),
      context: { ...(extra.context ?? {}), ...(threadId !== undefined ? { thread_id: threadId } : {}) },
    };
    const authorizeOptions = {
      wait: false,
      adapter: ADAPTER,
      scope: threadId ?? "-",
      resume: { adapter: ADAPTER, ...(threadId !== undefined ? { thread_id: threadId } : {}), tool_call_id: call.id },
      ...schemaOption(schema),
    };
    auth = await gate.authorize(action, authorizeOptions);
    while (auth.status === "pending" && auth.approval) {
      const approval = auth.approval;
      // Throws GraphInterrupt the first time; returns the resume value on replay.
      const resumed: unknown = interrupt(interruptValue(call, auth, approval), {
        responseSchema: RESPONSE_SCHEMA as InterruptOptions["responseSchema"],
      });
      const native = options.trustResume ? parseDecision(resumed, call.name) : null;
      if (native) {
        const by = options.resumeBy ?? "langgraph:resume";
        const review =
          native.type === "approve"
            ? { answer: "approve" as const, by }
            : native.type === "edit"
              ? { answer: "approve" as const, by, edited_args: native.edited_action.args }
              : { answer: "deny" as const, by, ...(native.message !== undefined ? { message: native.message } : {}) };
        await gate.respond(approval.id, review, { trusted: true, via: "resume_payload" });
        if (native.type === "respond") responded = native.message;
      }
      auth = await gate.authorize(action, authorizeOptions);
    }
  } catch (e) {
    if (isGraphBubbleUp(e)) throw e;
    if (e instanceof HitlError && e.code === "hitl.checkpointer_required") throw e;
    return { kind: "refuse", status: "error", message: `Not approved: ${errorText(e)}` };
  }
  if (!auth.granted) {
    if (responded !== undefined && auth.status === "denied")
      return { kind: "refuse", status: "success", message: responded };
    return { kind: "refuse", status: "error", message: auth.message || `Not approved: ${auth.status}` };
  }
  // H6-3: the tool validates the granted args again; refuse when that would change them.
  let granted: unknown;
  try {
    granted = await stableArgs(parse, auth.args, call.name);
  } catch (e) {
    await auth.failed(e);
    return {
      kind: "refuse",
      status: "error",
      message: e instanceof HitlError ? e.message : `Not approved: ${errorText(e)}`,
    };
  }
  let result: R;
  const stop = auth.keepAlive();
  try {
    result = await run(granted);
  } catch (e) {
    stop();
    await auth.failed(e);
    throw e;
  }
  stop();
  if (failed(result)) await auth.failed(new Error("tool returned an error message"));
  else await auth.succeeded();
  return { kind: "run", result };
}

const errorText = (e: unknown): string =>
  e instanceof HitlError ? e.code : "the approval check failed, so the call was denied";

function refusalMessage(call: LangGraphToolCall, outcome: { message: string; status: "error" | "success" }) {
  return new ToolMessage({
    content: outcome.message,
    tool_call_id: call.id ?? "",
    name: call.name,
    status: outcome.status,
  });
}

// ---------------------------------------------------------------- middleware

/**
 * The agent middleware for `createAgent`: every tool call is gated in `wrapToolCall` (LangChain's per-call mode).
 * Allow runs it with the frozen args, deny returns the reason to the model as an error `ToolMessage`, ask interrupts.
 * Tools built with `tools(gate, ...)` for the same gate gate themselves and pass straight through.
 */
export function middleware(gate: Gate, options: LangGraphOptions = {}) {
  return createMiddleware({
    name: "viewport-hitl",
    wrapToolCall: async (request, handler) => {
      if ((request.tool as { [SELF_GATED]?: Gate } | undefined)?.[SELF_GATED] === gate) return handler(request);
      const toolCall = request.toolCall;
      const toolSchema = (request.tool as { schema?: unknown } | undefined)?.schema;
      const parse = lcParser(toolSchema);
      // H6-3: gate the args the tool will run with (its schema's output), not the model's raw args.
      let args: unknown = toolCall.args;
      if (parse) {
        try {
          args = await parse(toolCall.args);
        } catch {
          // Args the tool's schema rejects are refused here; the tool never runs ungated.
          return refusalMessage(
            { name: toolCall.name, args: toolCall.args, id: toolCall.id, config: {} },
            { status: "error", message: `Not approved: the args do not match ${toolCall.name}'s input schema` },
          );
        }
      }
      const call: LangGraphToolCall = {
        name: toolCall.name,
        args,
        id: toolCall.id,
        config: (getConfig() as Record<string, unknown> | undefined) ?? {
          configurable: (request.runtime as { configurable?: unknown }).configurable,
        },
      };
      const out = await gateCall(
        gate,
        options,
        call,
        async (args) => handler({ ...request, toolCall: { ...toolCall, args: args as Record<string, unknown> } }),
        (r) => ToolMessage.isInstance(r) && r.status === "error",
        lcSchema(toolSchema),
        parse,
      );
      return out.kind === "run" ? out.result : refusalMessage(call, out);
    },
  });
}

// ---------------------------------------------------------------- tools for custom graphs

/** A core Tool (gated or not, including `gate.tool(...)` callables) or a LangChain tool. */
export type ToolInput = Tool | StructuredToolInterface;

const isLangChainTool = (t: unknown): t is StructuredToolInterface =>
  isRecord(t) || typeof t === "function"
    ? typeof (t as { invoke?: unknown }).invoke === "function" && "schema" in (t as object)
    : false;

/**
 * Gated LangChain tools for custom graphs (`ToolNode`): the gate runs inside the tool, so `interrupt()` fires in the
 * tool node. Core tools that are already gated are unwrapped, so a call is never gated twice. Caveat from LangGraph:
 * with several calls in one bare `ToolNode` task, every call in that task replays on resume; the gate's idempotency
 * makes the gated replays safe, but other tools in the same node must be idempotent too.
 */
export function tools(
  gate: Gate,
  list: readonly ToolInput[],
  options: LangGraphOptions = {},
): StructuredToolInterface[] {
  return list.map((t) => {
    const lc = isLangChainTool(t);
    const inner: Tool | null = lc ? null : (((gatedBy(t)?.tool ?? t) as Tool) ?? null);
    const name = lc ? t.name : (inner as Tool).name;
    const description = lc ? t.description : ((inner as Tool).description ?? "");
    const json = lc ? lcSchema(t.schema) : toolInputSchema((inner as Tool).input_schema);
    const schema = lc ? t.schema : ((inner as Tool).input_schema ?? { type: "object" });
    // H6-3: the gate digests the tool schema's output and the tool's own validation of the granted args must leave
    // them unchanged (LangChain parses in the wrapper and again in the tool; core parses in execute).
    const parse = lc ? lcParser(t.schema) : coreParser(inner);
    const wrapped = lcTool(
      async (raw: unknown, config: unknown) => {
        const cfg = (config ?? {}) as Record<string, unknown> & { toolCall?: { id?: string } };
        const input = !lc && parse ? await parse(raw) : raw;
        const call: LangGraphToolCall = { name, args: input, id: cfg.toolCall?.id, config: cfg };
        const out = await gateCall(
          gate,
          options,
          call,
          async (args) => {
            if (inner) return inner.execute(args, { ...(call.id ? { callId: call.id } : {}) });
            const { toolCall: _tc, ...rest } = cfg;
            return (t as StructuredToolInterface).invoke(args as never, rest as never);
          },
          () => false,
          json,
          parse,
        );
        return out.kind === "run" ? out.result : refusalMessage(call, out);
      },
      { name, description, schema: schema as never },
    );
    Object.defineProperty(wrapped, SELF_GATED, { value: gate, enumerable: false });
    return wrapped as unknown as StructuredToolInterface;
  });
}

// ---------------------------------------------------------------- resuming

const viewportId = (i: Interrupt): string | undefined => {
  const v = (i.value as { viewport?: { approval_id?: unknown } } | undefined)?.viewport?.approval_id;
  return typeof v === "string" ? v : undefined;
};

/**
 * The resume command for pending Viewport interrupts: `Command({ resume: { [interrupt_id]: { viewport_approval_id } } })`.
 * Accepts the interrupts list or a whole invoke result (`result.__interrupt__`). Other interrupts are left pending.
 */
export function resume(
  interrupts: readonly Interrupt[] | { __interrupt__?: readonly Interrupt[] } | undefined,
): Command {
  const list = Array.isArray(interrupts)
    ? interrupts
    : ((interrupts as { __interrupt__?: Interrupt[] })?.__interrupt__ ?? []);
  const map: Record<string, WakeUp> = {};
  for (const i of list) {
    const id = viewportId(i);
    if (i.id !== undefined && id !== undefined) map[i.id] = { viewport_approval_id: id };
  }
  return new Command({ resume: map });
}

/** The parts of a compiled graph the resumer uses. */
export interface ResumableGraph {
  getState(config: {
    configurable: Record<string, unknown>;
  }): Promise<{ tasks: readonly { interrupts?: readonly Interrupt[] }[] }>;
  invoke(input: unknown, config: { configurable: Record<string, unknown> }): Promise<unknown>;
}

export interface ResumerOptions {
  /** Called after a thread was resumed, with the invoke result. */
  onResumed?: (result: unknown, approval: Approval) => void;
  /** Resume failures (the approval itself is unaffected; resume again later with `resume()`). */
  onError?: (error: unknown, approval: Approval) => void;
  /** Extra configurable keys for the resumed run. */
  configurable?: Record<string, unknown>;
}

/**
 * An `onDecided` hook that resumes the right thread when an approval is decided anywhere:
 * `gate.onDecided(resumer(agent))`. It finds the thread's interrupt for the approval and invokes the graph with a
 * wake-up (never a decision), in the background so a channel callback is not held open by the agent run.
 */
export function resumer(graph: ResumableGraph, options: ResumerOptions = {}): (approval: Approval) => void {
  return (approval) => {
    const r = approval.resume;
    if (r?.adapter !== ADAPTER || typeof r.thread_id !== "string") return;
    const config = { configurable: { ...(options.configurable ?? {}), thread_id: r.thread_id } };
    void (async () => {
      const state = await graph.getState(config);
      const pending = state.tasks.flatMap((t) => t.interrupts ?? []).find((i) => viewportId(i) === approval.id);
      if (pending?.id === undefined) return;
      const result = await graph.invoke(
        new Command({ resume: { [pending.id]: { viewport_approval_id: approval.id } } }),
        config,
      );
      options.onResumed?.(result, approval);
    })().catch((e) => options.onError?.(e, approval));
  };
}
