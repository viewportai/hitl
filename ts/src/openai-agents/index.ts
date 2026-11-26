/**
 * `@viewportai/hitl/openai-agents`: OpenAI Agents SDK (TypeScript) integration (DESIGN 7.4).
 *
 * ```ts
 * const agent = new Agent({ name: "support", tools: tools(gate, [issueRefund]) });
 * const result = await run(agent, "Refund A-1002 for $900", { gate });         // wait mode: resolves interruptions
 * const paused = await run(agent, input, { gate, wait: false });               // suspend: { state, approvals }
 * const done = await resume(agent, savedStateString, { gate });                // re-checks the store, continues
 * ```
 *
 * Per gated tool: `needsApproval` asks the gate (true only while an approval is pending), a tool input guardrail
 * refuses anything the gate does not grant (policy denials never reach a human or the tool), and an execution
 * wrapper around `invoke` verifies that the args about to run digest to an approved, unconsumed approval and
 * consumes it. A serialized `RunState` is unauthenticated, so approvals it carries are never trusted: `run` and
 * `resume` read every decision from the gate's store before applying it to the state.
 */

import {
  type Agent,
  defineToolInputGuardrail,
  type FunctionTool,
  type HostedMCPTool,
  type RunContext,
  type Runner,
  type RunResult,
  RunState,
  type RunToolApprovalItem,
  run as sdkRun,
  tool as sdkTool,
  ToolGuardrailFunctionOutputFactory,
} from "@openai/agents";
import type { Tool } from "@viewportai/core";
import { type Action, type Approval, type Authorization, type Gate, gatedBy, HitlError } from "../index.js";

const ADAPTER = "openai-agents";
const GATED = Symbol.for("viewportai.hitl.openai-agents.gated");
/** Hook-mode checks stay silent; the call's outcome is emitted once, where it ends (refusal or execution). */
const SILENT = () => {};

/** The extra fields an action may carry, derived per call. */
export type ActionFields = Partial<Pick<Action, "actor" | "tenant" | "resource" | "context">>;

/** One tool call as the adapter sees it. */
export interface OpenAIToolCall {
  readonly name: string;
  readonly args: unknown;
  readonly callId: string | undefined;
  readonly context: RunContext<unknown> | undefined;
}

export interface AdapterOptions {
  /** Per-call action fields: actor, tenant, resource, extra context (e.g. from `runContext.context`). */
  action?: (call: OpenAIToolCall) => ActionFields | undefined;
  /**
   * Who the calls belong to: a conversation or user id, or a function of the call (N7). Tool call ids come from the
   * model provider and the client, so approvals are keyed inside this scope. Required unless `action` sets an actor
   * or tenant (`hitl.scope_required`).
   */
  scope?: string | ((call: OpenAIToolCall) => string | undefined);
}

// biome-ignore lint/suspicious/noExplicitAny: SDK tool lists are FunctionTool<any, any, any>
type AnyFunctionTool = FunctionTool<any, any, any>;
// biome-ignore lint/suspicious/noExplicitAny: any agent, typed as the SDK types it
export type AnyAgent = Agent<any, any>;
// biome-ignore lint/suspicious/noExplicitAny: the run context type is the caller's
type StateOf<A extends AnyAgent> = RunState<any, A>;
// biome-ignore lint/suspicious/noExplicitAny: the run context type is the caller's
type ResultOf<A extends AnyAgent> = RunResult<any, A>;

/** A FunctionTool (from `tool()` or MCP) or a core Tool (gated or not, including `gate.tool(...)` callables). */
export type ToolInput = AnyFunctionTool | Tool;

const isFunctionTool = (t: unknown): t is AnyFunctionTool =>
  typeof t === "object" && t !== null && (t as { type?: unknown }).type === "function" && "invoke" in t;

function parseArgs(text: string | undefined): unknown {
  if (text === undefined || text === "") return {};
  return JSON.parse(text);
}

function buildAction(call: OpenAIToolCall, options: AdapterOptions): Action {
  const extra = options.action?.(call) ?? {};
  return {
    tool: call.name,
    args: call.args,
    ...(call.callId !== undefined ? { call_id: call.callId } : {}),
    ...(extra.actor !== undefined ? { actor: extra.actor } : {}),
    ...(extra.tenant !== undefined ? { tenant: extra.tenant } : {}),
    ...(extra.resource !== undefined ? { resource: extra.resource } : {}),
    ...(extra.context !== undefined ? { context: extra.context } : {}),
  };
}

const scopeOf = (call: OpenAIToolCall, options: AdapterOptions): string =>
  (typeof options.scope === "function" ? options.scope(call) : options.scope) ?? "-";

/** N7: a scope (or an action hook) is required, like the AI SDK adapter. */
function requireScope(options: AdapterOptions, where: string): void {
  if (options.scope === undefined && options.action === undefined)
    throw new HitlError(
      "hitl.scope_required",
      `${where} needs a scope (a conversation or user id) or an action hook that sets the actor or tenant: tool call ids come from the client`,
    );
}

const refusal = (auth: Authorization): string => auth.message || `Not approved: ${auth.status}`;

const failText = (e: unknown): string =>
  `Not approved: ${e instanceof HitlError ? e.code : "the approval check failed, so the call was denied"}`;

/** Convert a core Tool into an (ungated) SDK FunctionTool. Gated core tools are unwrapped first. */
function fromCoreTool(t: Tool): AnyFunctionTool {
  const inner = (gatedBy(t)?.tool ?? t) as Tool;
  return sdkTool({
    name: inner.name,
    description: inner.description ?? "",
    parameters: (inner.input_schema ?? { type: "object", properties: {} }) as never,
    strict: false,
    execute: async (args: unknown, _ctx: unknown, details?: { toolCall?: { callId?: string } }) =>
      inner.execute(args, details?.toolCall?.callId ? { callId: details.toolCall.callId } : {}),
  }) as AnyFunctionTool;
}

// ---------------------------------------------------------------- tools

/**
 * Gate SDK function tools: `needsApproval`, a tool input guardrail, and an execution wrapper that verifies and
 * consumes. Core tools are converted (gated ones unwrapped, so a call is never gated twice).
 */
export function tools(gate: Gate, list: readonly ToolInput[], options: AdapterOptions = {}): AnyFunctionTool[] {
  requireScope(options, "tools(gate, tools, { scope })");
  return list.map((t) => {
    if (isFunctionTool(t) && (t as { [GATED]?: Gate })[GATED] === gate) return t;
    const base = isFunctionTool(t) ? t : fromCoreTool(t as Tool);
    const callOf = (args: unknown, callId: string | undefined, context: RunContext<unknown> | undefined) =>
      ({ name: base.name, args, callId, context }) satisfies OpenAIToolCall;
    const authorize = (call: OpenAIToolCall, extra: { consume: boolean; silent?: boolean }) =>
      gate.authorize(buildAction(call, options), {
        wait: false,
        adapter: ADAPTER,
        scope: scopeOf(call, options),
        consume: extra.consume,
        ...(extra.silent ? { sink: SILENT } : {}),
      });

    const needsApproval = async (runContext: RunContext, input: unknown, callId?: string): Promise<boolean> => {
      try {
        const auth = await authorize(callOf(input, callId, runContext), { consume: false, silent: true });
        // Pending: a human must decide (the run pauses). Anything else is settled by the guardrail and the wrapper.
        return auth.status === "pending";
      } catch {
        return true; // Unknown: pause for a decision; the guardrail and the wrapper still refuse what is not granted.
      }
    };

    const guardrail = defineToolInputGuardrail({
      name: "viewport-hitl",
      run: async ({ context, toolCall }) => {
        try {
          const call = callOf(parseArgs(toolCall.arguments), toolCall.callId, context);
          const auth = await authorize(call, { consume: false });
          return auth.granted
            ? ToolGuardrailFunctionOutputFactory.allow()
            : ToolGuardrailFunctionOutputFactory.rejectContent(refusal(auth));
        } catch (e) {
          return ToolGuardrailFunctionOutputFactory.rejectContent(failText(e));
        }
      },
    });

    const invoke: AnyFunctionTool["invoke"] = async (runContext, input, details) => {
      let auth: Authorization;
      try {
        // Redeem only: tampered args find no approval and are refused without asking anyone again.
        const call = callOf(parseArgs(input), details?.toolCall?.callId, runContext);
        auth = await gate.redeem(buildAction(call, options), { adapter: ADAPTER, scope: scopeOf(call, options) });
      } catch (e) {
        return failText(e);
      }
      if (!auth.granted) return refusal(auth);
      let result: unknown;
      const stop = auth.keepAlive();
      try {
        result = await base.invoke(runContext, JSON.stringify(auth.args), details);
      } catch (e) {
        stop();
        await auth.failed(e);
        throw e;
      }
      stop();
      await auth.succeeded();
      return result;
    };

    const gated: AnyFunctionTool = {
      ...base,
      needsApproval: needsApproval as AnyFunctionTool["needsApproval"],
      inputGuardrails: [...(base.inputGuardrails ?? []), guardrail],
      invoke,
    };
    Object.defineProperty(gated, GATED, { value: gate, enumerable: false });
    return gated;
  });
}

// ---------------------------------------------------------------- resolving interruptions

/** A run paused for approvals (suspend mode). Persist `state.toString()` and `resume` later. */
export interface Suspended<TAgent extends AnyAgent = AnyAgent> {
  readonly status: "suspended";
  readonly state: StateOf<TAgent>;
  /** The pending approvals, as stored by the gate. */
  readonly approvals: Approval[];
  /** The paused run's result (absent when `resume` found approvals still pending and did not run the model). */
  readonly result?: ResultOf<TAgent>;
}

export interface RunOptions extends AdapterOptions {
  gate: Gate;
  /** Resolve interruptions inline, waiting for each decision (default true). `false` returns `Suspended`. */
  wait?: boolean;
  /** A configured Runner. Default: the SDK's `run`. */
  runner?: Pick<Runner, "run">;
  /** Passed to every `run` call (context, maxTurns, signal...). */
  runOptions?: Record<string, unknown>;
  signal?: AbortSignal;
}

function itemCall(item: RunToolApprovalItem, context: RunContext<unknown> | undefined): OpenAIToolCall {
  const raw = item.rawItem as { callId?: string; id?: string; name?: string };
  let args: unknown;
  try {
    args = parseArgs(item.arguments);
  } catch {
    args = { __unparsed_arguments: item.arguments };
  }
  return { name: item.name ?? raw.name ?? "unknown", args, callId: raw.callId ?? raw.id, context };
}

/**
 * Decide every pending interruption from the gate's store: approve what the gate granted, reject the rest with the
 * gate's message. Returns the approvals still pending (suspend mode only).
 */
async function settleInterruptions(
  state: StateOf<AnyAgent>,
  interruptions: readonly RunToolApprovalItem[],
  options: RunOptions,
  create = true,
): Promise<Approval[]> {
  const pending: Approval[] = [];
  const wait = options.wait ?? true;
  for (const item of interruptions) {
    const call = itemCall(item, state._context as RunContext<unknown>);
    let auth: Authorization;
    try {
      auth = await options.gate.authorize(buildAction(call, options), {
        wait,
        adapter: ADAPTER,
        scope: scopeOf(call, options),
        consume: false,
        // A resumed state is client data: it may only redeem approvals that exist, never mint new requests.
        ...(create ? {} : { create: false }),
        ...(options.signal ? { signal: options.signal } : {}),
      });
    } catch (e) {
      state.reject(item, { message: failText(e) });
      continue;
    }
    if (auth.status === "pending" && auth.approval) pending.push(auth.approval);
    else if (auth.granted) state.approve(item);
    else state.reject(item, { message: refusal(auth) });
  }
  return pending;
}

async function loop<TAgent extends AnyAgent>(
  agent: TAgent,
  first: unknown,
  options: RunOptions,
): Promise<ResultOf<TAgent> | Suspended<TAgent>> {
  const runOnce = (input: unknown) =>
    (options.runner
      ? options.runner.run(agent, input as never, { ...(options.runOptions ?? {}) } as never)
      : sdkRun(agent, input as never, { ...(options.runOptions ?? {}) } as never)) as Promise<ResultOf<TAgent>>;
  let result = await runOnce(first);
  for (let turns = 0; (result.interruptions?.length ?? 0) > 0; turns++) {
    if (turns > 1000) throw new HitlError("hitl.too_many_interruptions", "The run kept pausing for approvals");
    const pending = await settleInterruptions(result.state, result.interruptions, options);
    if (pending.length > 0) return { status: "suspended", state: result.state, approvals: pending, result };
    result = await runOnce(result.state);
  }
  return result;
}

/**
 * Run an agent and resolve its approval interruptions from the gate. Wait mode (default) waits for each decision
 * and returns the final `RunResult`; `wait: false` returns `Suspended` while any approval is pending.
 */
export function run<TAgent extends AnyAgent>(
  agent: TAgent,
  input: unknown,
  options: RunOptions & { wait?: true },
): Promise<ResultOf<TAgent>>;
export function run<TAgent extends AnyAgent>(
  agent: TAgent,
  input: unknown,
  options: RunOptions,
): Promise<ResultOf<TAgent> | Suspended<TAgent>>;
export function run<TAgent extends AnyAgent>(agent: TAgent, input: unknown, options: RunOptions) {
  requireScope(options, "run(agent, input, { gate, scope })");
  return loop(agent, input, options);
}

/**
 * Resume a suspended run from its serialized state. The state string is unauthenticated: approvals it carries are
 * ignored and every pending item is decided again from the gate's store before the run continues.
 */
export async function resume<TAgent extends AnyAgent>(
  agent: TAgent,
  state: string,
  options: RunOptions,
): Promise<ResultOf<TAgent> | Suspended<TAgent>> {
  requireScope(options, "resume(agent, state, { gate, scope })");
  const restored = await RunState.fromString(agent, state);
  const pending = await settleInterruptions(restored, restored.getInterruptions(), options, false);
  if (pending.length > 0) {
    // Still waiting: hand back the (re-decided) state without running the model.
    return { status: "suspended", state: restored, approvals: pending };
  }
  return loop(agent, restored, options);
}

/** Narrows `run()` / `resume()` results: `if (isSuspended(r)) r.approvals ... else r.finalOutput`. */
export function isSuspended<TAgent extends AnyAgent>(r: ResultOf<TAgent> | Suspended<TAgent>): r is Suspended<TAgent>;
export function isSuspended(r: unknown): r is Suspended;
export function isSuspended(r: unknown): boolean {
  return typeof r === "object" && r !== null && (r as { status?: unknown }).status === "suspended";
}

// ---------------------------------------------------------------- hosted MCP

type HostedApproval = NonNullable<HostedMCPTool["providerData"]["on_approval"]>;

/**
 * `hostedMcpTool({ requireApproval: "always", onApproval: onApproval(gate) })`: hosted MCP calls run on OpenAI's
 * side, so this callback is the last check: it waits for the decision and consumes the approval.
 */
export function onApproval(gate: Gate, options: AdapterOptions = {}): HostedApproval {
  requireScope(options, "onApproval(gate, { scope })");
  return (async (context: RunContext<unknown>, item: RunToolApprovalItem) => {
    try {
      const call = itemCall(item, context);
      const auth = await gate.authorize(buildAction(call, options), {
        wait: true,
        adapter: ADAPTER,
        scope: scopeOf(call, options),
      });
      if (!auth.granted) return { approve: false, reason: refusal(auth) };
      // The call runs remotely: release limits as used now (the executed receipt records the hand-off).
      await auth.succeeded();
      return { approve: true };
    } catch (e) {
      return { approve: false, reason: failText(e) };
    }
  }) as HostedApproval;
}
