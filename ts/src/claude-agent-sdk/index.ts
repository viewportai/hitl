/**
 * `@viewportai/hitl/claude-agent-sdk`: Claude Agent SDK (TypeScript) integration (DESIGN 7.3).
 *
 * ```ts
 * const payments = createSdkMcpServer({ name: "payments", tools: tools(gate, [issueRefund], { server: "payments" }) });
 * query({ prompt, options: { mcpServers: { payments }, hooks: hooks(gate, { only: "mcp__payments__*" }) } });
 * ```
 *
 * `hooks()` gates every matching call in `PreToolUse`, the one layer that sees every call: allow returns the frozen
 * (or edited) args as `updatedInput`, deny returns the reason to Claude, ask waits for the decision in the hook or,
 * with `mode: "suspend"`, returns `defer` so the run ends with `stop_reason: "tool_deferred"` and resumes later.
 *
 * Who consumes the approval (the last check before the side effect): for your own SDK MCP tools wrapped with
 * `tools(gate, ...)`, the wrapped handler does, right before it runs, and refuses args that differ from what was
 * approved. For every other tool (built-ins such as Bash, external MCP servers) the hook is the last code that runs
 * before the tool, so it consumes, and the `PostToolUse` / `PostToolUseFailure` hooks it also installs commit or
 * release limit reservations and write the `executed` receipt.
 */

import type {
  CanUseTool,
  HookCallback,
  HookCallbackMatcher,
  HookEvent,
  HookInput,
  HookJSONOutput,
  Options,
  PermissionResult,
  PermissionUpdate,
  SDKMessage,
  SDKUserMessage,
  SdkMcpToolDefinition,
} from "@anthropic-ai/claude-agent-sdk";
import { compileMatcher, jcsDigest } from "@viewportai/core";
import { type JsonSchema, schemaOption, toolInputSchema } from "../gate/schema.js";
import { type ParseArgs, standardParser } from "../gate/stable.js";
import { type Action, type Approval, type Authorization, type Gate, HitlError } from "../index.js";
import { sleepOn } from "../util.js";

const ADAPTER = "claude-agent-sdk";

/** The extra fields an action may carry, derived per call. */
export type ActionFields = Partial<Pick<Action, "actor" | "tenant" | "resource" | "context">>;

/** One tool call as the adapter sees it. */
export interface ClaudeToolCall {
  readonly toolName: string;
  readonly input: unknown;
  readonly toolUseId: string;
  readonly sessionId: string | undefined;
}

export interface HooksOptions {
  /**
   * Gate only these tools: a glob (`"mcp__payments__*"`) or a list of globs. Everything else stays under Claude's own
   * permissions. Without `only`, every tool is gated, built-ins included, and the policy must cover them.
   */
  only?: string | readonly string[];
  /**
   * `wait` (default): the hook awaits the decision. `suspend`: the hook returns `defer` and the run ends with
   * `stop_reason: "tool_deferred"`; resume the session (see `resumer`) once the approval is decided. Claude honors
   * `defer` only in non-interactive runs with a single tool call in the turn.
   */
  mode?: "wait" | "suspend";
  /**
   * Hook timeout in seconds, passed to the SDK's matcher. Default: the longest approval timeout the gate's policy can
   * produce, plus 30 s, so a waiting hook outlives every approval it waits for (M5). The SDK's own default is 600 s;
   * we have not verified an upper cap or what the SDK does with a callback that times out, so keep approval timeouts
   * within what your runtime allows and prefer `mode: "suspend"` for long approvals.
   */
  timeout?: number;
  /** Per-call action fields: actor, tenant, resource, extra context. */
  action?: (call: ClaudeToolCall) => ActionFields | undefined;
  /**
   * Called when PostToolUse shows the tool ran with args other than the approved ones (`hitl.args_mismatch`): a
   * PreToolUse hook registered after this one returned its own `updatedInput`. The executed receipt records
   * `ok: false` with `error_type: "hitl.args_mismatch"`. Register these hooks last so nothing runs after them.
   */
  onError?: (error: HitlError, call: { toolName: string; toolUseId: string }) => void;
}

// ---------------------------------------------------------------- per-gate state

interface Ticket {
  readonly toolUseId: string;
  readonly sessionId: string | undefined;
}

interface State {
  /** Full tool names (`mcp__server__tool`) whose handlers were wrapped by `tools()`: they consume themselves. */
  readonly wrapped: Set<string>;
  /** Calls the hook (or canUseTool) let through to a wrapped handler, keyed by tool name and args digest. */
  readonly tickets: Map<string, Ticket[]>;
  /** Consumed authorizations waiting for PostToolUse / PostToolUseFailure, by tool use id. */
  readonly unsettled: Map<string, Authorization>;
  /** Lease renewals of consumed calls, stopped when PostToolUse settles them (N2). */
  readonly renewing: Map<string, () => void>;
  /** PreToolUse callbacks in flight, by session: several at once means `defer` would be ignored. */
  readonly inflight: Map<string, number>;
  /** Tool-name filters of the `hooks()` built for this gate: a covered call always passes PreToolUse first. */
  readonly covers: ((name: string) => boolean)[];
  /** JSON Schemas of the wrapped MCP tools, by full name, for `authorize` / `redeem` (H6-2: declared secrets). */
  readonly schemas: Map<string, JsonSchema>;
  /** Validators of the wrapped MCP tools: the hook gates the args the handler will receive (H6-3). */
  readonly parsers: Map<string, ParseArgs>;
}

const states = new WeakMap<Gate, State>();

function stateOf(gate: Gate): State {
  let s = states.get(gate);
  if (!s) {
    s = {
      wrapped: new Set(),
      tickets: new Map(),
      unsettled: new Map(),
      renewing: new Map(),
      inflight: new Map(),
      covers: [],
      schemas: new Map(),
      parsers: new Map(),
    };
    states.set(gate, s);
  }
  return s;
}

function ticketKey(tool: string, args: unknown): string | null {
  try {
    return `${tool}\u0000${jcsDigest(args === undefined ? {} : args)}`;
  } catch {
    return null;
  }
}

function issueTicket(state: State, tool: string, args: unknown, ticket: Ticket): void {
  const key = ticketKey(tool, args);
  if (key === null) return;
  state.tickets.set(key, [...(state.tickets.get(key) ?? []), ticket]);
}

/**
 * Take the ticket for a call. SDK MCP handlers get no session, so tickets carry theirs. Unbound (`session`
 * undefined): with waiting tickets from more than one distinct session (none counts as one), refuse
 * (`hitl.ticket_ambiguous`) and take nothing; else the oldest. Bound to a session: the oldest ticket of exactly that
 * session, else none (session-less tickets from canUseTool are taken only by unbound servers).
 */
function takeTicket(state: State, tool: string, args: unknown, session?: string): Ticket | undefined {
  const key = ticketKey(tool, args);
  if (key === null) return undefined;
  const list = state.tickets.get(key);
  if (!list || list.length === 0) return undefined;
  let i: number;
  if (session === undefined) {
    if (new Set(list.map((t) => t.sessionId ?? null)).size > 1)
      throw new HitlError(
        "hitl.ticket_ambiguous",
        "Identical calls from several sessions are waiting; bind each session's server with tools(..., { session })",
      );
    i = 0;
  } else i = list.findIndex((t) => t.sessionId === session);
  if (i < 0) return undefined;
  const [t] = list.splice(i, 1);
  if (list.length === 0) state.tickets.delete(key);
  return t;
}

// ---------------------------------------------------------------- helpers

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Glob (`*`, `?`, `[...]`) to an anchored regular expression, for the SDK matcher. */
function globToRegex(glob: string): string {
  let out = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i] as string;
    if (c === "*") out += ".*";
    else if (c === "?") out += ".";
    else if (c === "[") {
      const end = glob.indexOf("]", i + 1);
      if (end < 0) out += "\\[";
      else {
        const body = glob.slice(i + 1, end).replace(/\\/g, "\\\\");
        out += `[${body.startsWith("!") ? `^${body.slice(1)}` : body}]`;
        i = end;
      }
    } else out += /[.+^${}()|\\/]/.test(c) ? `\\${c}` : c;
  }
  return out;
}

function onlyFilter(only: HooksOptions["only"]): { matcher?: string; test: (name: string) => boolean } {
  if (only === undefined) return { test: () => true };
  const globs = typeof only === "string" ? [only] : [...only];
  if (globs.length === 0) return { matcher: "^$", test: () => false };
  const matchers = globs.map((g) => compileMatcher({ glob: g }));
  return {
    matcher: `^(?:${globs.map(globToRegex).join("|")})$`,
    test: (name) => matchers.some((m) => m.match(name).status === "pass"),
  };
}

function buildAction(call: ClaudeToolCall, extra: ActionFields): Action {
  return {
    tool: call.toolName,
    args: call.input,
    call_id: call.toolUseId,
    ...(extra.actor !== undefined ? { actor: extra.actor } : {}),
    ...(extra.tenant !== undefined ? { tenant: extra.tenant } : {}),
    ...(extra.resource !== undefined ? { resource: extra.resource } : {}),
    context: { ...(extra.context ?? {}), ...(call.sessionId !== undefined ? { session_id: call.sessionId } : {}) },
  };
}

const deny = (reason: string): HookJSONOutput => ({
  hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason },
});

const refusal = (auth: Authorization): string => auth.message || `Not approved: ${auth.status}`;

const failText = (e: unknown): string =>
  `Not approved: ${e instanceof HitlError ? e.code : "the approval check failed, so the call was denied"}`;

// ---------------------------------------------------------------- hooks

/**
 * `Options.hooks` for `query()`: a `PreToolUse` gate plus `PostToolUse` / `PostToolUseFailure` hooks that settle
 * what the gate consumed. Matchers use `onFailure: "block"`, so a failing callback blocks the call (fail closed).
 */
/** The longest approval wait the policy allows (rule, approver or the gate's default timeout), plus a margin. */
export function defaultHookTimeoutS(gate: Gate): number {
  let policy: Gate["policy"];
  try {
    policy = gate.policy;
  } catch {
    return Math.ceil(gate.approvalTimeoutMs / 1000) + 30;
  }
  const all = [
    gate.approvalTimeoutMs,
    ...policy.rules.map((r) => r.timeoutMs ?? 0),
    ...[...policy.approvers.values()].map((a) => a.timeoutMs ?? 0),
  ];
  return Math.ceil(Math.max(...all) / 1000) + 30;
}

/** Per call (N8): the longest approval wait the tenant's current policy allows, plus the margin, in seconds. */
async function hookTimeoutFor(gate: Gate, tenant: string | undefined): Promise<number> {
  let policy: Gate["policy"];
  try {
    policy = await gate.policyFor(tenant ?? null);
  } catch {
    return Math.ceil(gate.approvalTimeoutMs / 1000) + 30;
  }
  const all = [
    gate.approvalTimeoutMs,
    ...policy.rules.map((r) => r.timeoutMs ?? 0),
    ...[...policy.approvers.values()].map((a) => a.timeoutMs ?? 0),
  ];
  return Math.ceil(Math.max(...all) / 1000) + 30;
}

const HOOK_TIMEOUT = Symbol("hitl.hook_timeout");

export function hooks(gate: Gate, options: HooksOptions = {}): Partial<Record<HookEvent, HookCallbackMatcher[]>> {
  const state = stateOf(gate);
  const filter = onlyFilter(options.only);
  state.covers.push(filter.test);
  const timeout = options.timeout ?? defaultHookTimeoutS(gate);
  const base = { ...(filter.matcher !== undefined ? { matcher: filter.matcher } : {}), timeout };

  const pre: HookCallback = async (input, toolUseID, { signal }) => {
    if (input.hook_event_name !== "PreToolUse") return {};
    if (!filter.test(input.tool_name)) return {};
    const toolUseId = input.tool_use_id ?? toolUseID;
    if (typeof toolUseId !== "string" || toolUseId.length === 0)
      return deny("Not approved: the call has no tool use id");
    // H6-3: for a wrapped MCP tool, gate (and hand back as updatedInput) the args its handler will receive.
    let toolInput: unknown = input.tool_input;
    const parse = state.parsers.get(input.tool_name);
    if (parse) {
      try {
        toolInput = await parse(toolInput);
      } catch {
        return deny(`Not approved: the args do not match ${input.tool_name}'s input schema`);
      }
    }
    const call: ClaudeToolCall = {
      toolName: input.tool_name,
      input: toolInput,
      toolUseId,
      sessionId: input.session_id,
    };
    const session = input.session_id ?? "-";
    state.inflight.set(session, (state.inflight.get(session) ?? 0) + 1);
    const cleanups: Array<() => void> = [];
    try {
      const action = buildAction(call, options.action?.(call) ?? {});
      const selfConsuming = state.wrapped.has(call.toolName);
      const resume = {
        adapter: ADAPTER,
        session_id: input.session_id,
        tool_use_id: toolUseId,
        ...(input.permission_mode !== undefined ? { permission_mode: input.permission_mode } : {}),
        cwd: input.cwd,
      };
      // N8: answer before the SDK's own timeout: the wait is bounded to the registered timeout (or this call's policy
      // default, whichever is shorter) minus 10 s, on the gate's clock; on expiry the hook denies.
      const budgetS = Math.min(timeout, options.timeout ?? (await hookTimeoutFor(gate, action.tenant))) - 10;
      const bounded = new AbortController();
      const onAbort = () => bounded.abort(signal?.reason);
      signal?.addEventListener("abort", onAbort, { once: true });
      const timer = new AbortController();
      void sleepOn(gate.clock, Math.max(1, budgetS) * 1000, timer.signal).then(
        () => bounded.abort(HOOK_TIMEOUT),
        () => undefined,
      );
      const common = {
        adapter: ADAPTER,
        scope: session,
        consume: !selfConsuming,
        signal: bounded.signal,
        resume,
        ...schemaOption(state.schemas.get(call.toolName)),
      };
      cleanups.push(() => {
        timer.abort();
        signal?.removeEventListener("abort", onAbort);
      });
      // Defer only when this is the session's single call in flight; otherwise Claude would ignore it.
      const suspend = options.mode === "suspend" && (state.inflight.get(session) ?? 0) <= 1;
      let auth = await gate.authorize(action, { ...common, wait: !suspend });
      if (auth.status === "pending") {
        if ((state.inflight.get(session) ?? 0) > 1) auth = await gate.authorize(action, { ...common, wait: true });
        else
          return {
            hookSpecificOutput: {
              hookEventName: "PreToolUse",
              permissionDecision: "defer",
              permissionDecisionReason: `Waiting for approval ${auth.approval?.id ?? ""}`,
            },
          };
      }
      if (!auth.granted) return deny(refusal(auth));
      const args = auth.args;
      if (!isRecord(args)) {
        await auth.failed(new Error("args are not an object"));
        return deny("Not approved: tool input must be an object");
      }
      if (selfConsuming) issueTicket(state, call.toolName, args, { toolUseId, sessionId: input.session_id });
      else if (auth.consumed) {
        state.unsettled.set(toolUseId, auth);
        state.renewing.set(toolUseId, auth.keepAlive());
      }
      return {
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow", updatedInput: args },
      };
    } catch (e) {
      if (e === HOOK_TIMEOUT)
        return deny("Not approved: hitl.hook_timeout (no decision before the hook timeout; the call was denied)");
      return deny(failText(e));
    } finally {
      for (const c of cleanups) c();
      const n = (state.inflight.get(session) ?? 1) - 1;
      if (n <= 0) state.inflight.delete(session);
      else state.inflight.set(session, n);
    }
  };

  const post: HookCallback = async (input: HookInput) => {
    if (input.hook_event_name !== "PostToolUse" && input.hook_event_name !== "PostToolUseFailure") return {};
    const auth = state.unsettled.get(input.tool_use_id);
    if (!auth) return {};
    state.unsettled.delete(input.tool_use_id);
    state.renewing.get(input.tool_use_id)?.();
    state.renewing.delete(input.tool_use_id);
    try {
      // M7-2: PostToolUse sees what actually ran. A later PreToolUse hook's updatedInput would make it differ from
      // what was approved: report it and record the execution as failed (mismatch); the side effect cannot be undone.
      let same = false;
      try {
        same = jcsDigest(input.tool_input as never) === jcsDigest(auth.args as never);
      } catch {
        same = false;
      }
      if (!same) {
        const err = new HitlError(
          "hitl.args_mismatch",
          `${input.tool_name} ran with args that differ from the approved args: a PreToolUse hook after the gate changed updatedInput`,
        );
        try {
          options.onError?.(err, { toolName: input.tool_name, toolUseId: input.tool_use_id });
        } catch {
          // A throwing onError never changes the outcome.
        }
        await auth.failed(err);
      } else if (input.hook_event_name === "PostToolUse") await auth.succeeded();
      else await auth.failed(new Error(input.error));
    } catch {
      // Settling never changes an outcome that already happened.
    }
    return {};
  };

  return {
    PreToolUse: [{ ...base, hooks: [pre], onFailure: "block" }],
    PostToolUse: [{ ...base, hooks: [post] }],
    PostToolUseFailure: [{ ...base, hooks: [post] }],
  };
}

// ---------------------------------------------------------------- canUseTool

export interface CanUseToolOptions {
  /** Per-call action fields: actor, tenant, resource, extra context. */
  action?: (call: ClaudeToolCall) => ActionFields | undefined;
}

/**
 * A `canUseTool` callback: Claude's own permission prompt flow, answered by the gate in process (wait mode). Calls
 * that permission rules or the permission mode already approved never reach it, which is why `hooks()` is the
 * default. A remembered "always allow" for the session maps to `updatedPermissions` with destination `session`.
 */
export function canUseTool(gate: Gate, options: CanUseToolOptions = {}): CanUseTool {
  const state = stateOf(gate);
  return async (toolName, input, opts): Promise<PermissionResult> => {
    const toolUseId = opts.toolUseID;
    try {
      if (typeof toolUseId !== "string" || toolUseId.length === 0) {
        return { behavior: "deny", message: "Not approved: the call has no tool use id" };
      }
      const parse = state.parsers.get(toolName);
      let toolInput: unknown = input;
      if (parse) {
        try {
          toolInput = await parse(input);
        } catch {
          return { behavior: "deny", message: `Not approved: the args do not match ${toolName}'s input schema` };
        }
      }
      const call: ClaudeToolCall = { toolName, input: toolInput, toolUseId, sessionId: undefined };
      const selfConsuming = state.wrapped.has(toolName);
      const auth = await gate.authorize(buildAction(call, options.action?.(call) ?? {}), {
        wait: true,
        adapter: ADAPTER,
        scope: "-",
        consume: !selfConsuming,
        signal: opts.signal,
        ...schemaOption(state.schemas.get(toolName)),
      });
      if (!auth.granted) return { behavior: "deny", message: refusal(auth), toolUseID: toolUseId };
      const args = auth.args;
      if (!isRecord(args)) {
        await auth.failed(new Error("args are not an object"));
        return { behavior: "deny", message: "Not approved: tool input must be an object", toolUseID: toolUseId };
      }
      if (selfConsuming) issueTicket(state, toolName, args, { toolUseId, sessionId: undefined });
      else if (auth.consumed) {
        state.unsettled.set(toolUseId, auth);
        state.renewing.set(toolUseId, auth.keepAlive());
      }
      const permissions = sessionPermissions(toolName, auth.approval, opts.suggestions);
      return {
        behavior: "allow",
        updatedInput: args,
        toolUseID: toolUseId,
        ...(permissions.length > 0 ? { updatedPermissions: permissions } : {}),
      };
    } catch (e) {
      return { behavior: "deny", message: failText(e), ...(toolUseId ? { toolUseID: toolUseId } : {}) };
    }
  };
}

/** A session-scoped tool grant ("always allow this tool for the session") as Claude permission updates. */
function sessionPermissions(
  toolName: string,
  approval: Approval | null,
  suggestions: readonly PermissionUpdate[] | undefined,
): PermissionUpdate[] {
  const remembered = approval?.reviews.some(
    (r) => r.answer === "approve" && r.remember?.scope === "session" && (r.remember.match ?? "exact") === "tool",
  );
  if (!remembered || !suggestions) return [];
  return suggestions
    .filter((s) => s.type === "addRules" && s.behavior === "allow" && s.rules.every((r) => r.toolName === toolName))
    .map((s) => ({ ...s, destination: "session" as const }));
}

// ---------------------------------------------------------------- SDK MCP tools

export interface ToolsOptions {
  /** The SDK MCP server name, as passed to `createSdkMcpServer({ name })`. Calls are gated as `mcp__<server>__<tool>`. */
  server: string;
  /** Per-call action fields: actor, tenant, resource, extra context. */
  action?: (call: ClaudeToolCall) => ActionFields | undefined;
  /**
   * Bind this server to one SDK session: its handlers take only that session's tickets. Without it, identical calls
   * waiting from several sessions are refused (`hitl.ticket_ambiguous`). Create one server per session to bind.
   */
  session?: string;
}

const WRAPPED = Symbol.for("viewportai.hitl.claude-agent-sdk.wrapped");

type CallToolResult = Awaited<ReturnType<SdkMcpToolDefinition["handler"]>>;

const errorResult = (text: string): CallToolResult => ({ content: [{ type: "text", text }], isError: true });

/**
 * Wrap SDK MCP tool handlers with execution-time verification: right before a handler runs, the args it received
 * must digest to the action the hook (or `canUseTool`) approved, and the approval is consumed (single use, current
 * policy, limits). With `hooks()` covering the tool, args that differ from what the hook let through are refused.
 * Without hooks, the call is authorized here in wait mode, so the handler is never ungated.
 */
// biome-ignore lint/suspicious/noExplicitAny: the SDK types its tool list as SdkMcpToolDefinition<any> too
export function tools<T extends SdkMcpToolDefinition<any>>(gate: Gate, list: readonly T[], options: ToolsOptions): T[] {
  if (typeof options?.server !== "string" || options.server.length === 0)
    throw new HitlError("hitl.adapter_options", "tools(gate, tools, { server }) needs the SDK MCP server name");
  const state = stateOf(gate);
  return list.map((def) => {
    const name = `mcp__${options.server}__${def.name}`;
    state.wrapped.add(name);
    const schema = toolInputSchema(def.inputSchema);
    if (schema) state.schemas.set(name, schema);
    const parser = standardParser(def.inputSchema);
    if (parser) state.parsers.set(name, parser);
    const mark = (def as { [WRAPPED]?: { gate: Gate; session: string | undefined; original: T } })[WRAPPED];
    if (mark?.gate === gate && mark.session === options.session) return def;
    // Re-wrapping for another session wraps the original handler, never a bound wrapper.
    const original = mark?.gate === gate ? mark.original : def;
    const inner = original.handler as (args: unknown, extra: unknown) => Promise<CallToolResult>;
    const handler = async (args: unknown, extra: unknown): Promise<CallToolResult> => {
      let auth: Authorization;
      try {
        const ticket = takeTicket(state, name, args, options.session);
        // PreToolUse covers this tool, so an approved call always has a ticket for exactly these args. None means
        // the args changed after approval (or the call skipped the hook): refuse rather than ask again.
        if (!ticket && state.covers.some((test) => test(name)))
          return errorResult("Not approved: the call differs from what was approved");
        const call: ClaudeToolCall = {
          toolName: name,
          input: args,
          toolUseId: ticket?.toolUseId ?? "",
          sessionId: ticket?.sessionId,
        };
        const action = buildAction(call, options.action?.(call) ?? {});
        if (!ticket) delete action.call_id;
        // With a ticket the PreToolUse hook already decided: redeem only, never ask again. Without one (a tool the
        // hook does not cover) this wrapper is the only gate, so it runs the full lifecycle.
        auth = ticket
          ? await gate.redeem(action, { adapter: ADAPTER, scope: ticket.sessionId ?? "-", ...schemaOption(schema) })
          : await gate.authorize(action, { wait: true, adapter: ADAPTER, scope: "-", ...schemaOption(schema) });
      } catch (e) {
        return errorResult(failText(e));
      }
      if (!auth.granted) return errorResult(refusal(auth));
      let result: CallToolResult;
      const stop = auth.keepAlive();
      try {
        result = await inner(auth.args, extra);
      } catch (e) {
        stop();
        await auth.failed(e);
        throw e;
      }
      stop();
      if (result?.isError) await auth.failed(new Error("tool returned an error result"));
      else await auth.succeeded();
      return result;
    };
    const wrapped = { ...original, handler } as T;
    Object.defineProperty(wrapped, WRAPPED, {
      value: { gate, session: options.session, original },
      enumerable: false,
    });
    return wrapped;
  });
}

// ---------------------------------------------------------------- resuming

/** What resuming a deferred session needs: the SDK's `query` and your base options (mcpServers, hooks...). */
export interface ResumerOptions {
  /** Base options for the resumed run (the same hooks, MCP servers and tools as the original). */
  options?: Options;
  /** The SDK's `query`. Default: imported from `@anthropic-ai/claude-agent-sdk`. */
  query?: (params: { prompt: string | AsyncIterable<SDKUserMessage>; options?: Options }) => AsyncIterable<SDKMessage>;
  onMessage?: (message: SDKMessage, approval: Approval) => void;
  onError?: (error: unknown, approval: Approval) => void;
}

async function* noPrompt(): AsyncGenerator<SDKUserMessage> {
  // Resume without a prompt: the deferred call's PreToolUse fires again and reads the decision from the store.
}

/**
 * An `onDecided` hook that resumes a deferred session when its approval is decided anywhere:
 * `gate.onDecided(resumer({ options }))`. It resumes with `resume: session_id`, no prompt, and the permission mode
 * the session ran in (the SDK does not restore it), in the background.
 */
export function resumer(options: ResumerOptions = {}): (approval: Approval) => void {
  return (approval) => {
    const r = approval.resume;
    if (r?.adapter !== ADAPTER || typeof r.session_id !== "string") return;
    const sessionId = r.session_id;
    void (async () => {
      const run = options.query ?? (await import("@anthropic-ai/claude-agent-sdk")).query;
      const permissionMode = (r.permission_mode as Options["permissionMode"]) ?? options.options?.permissionMode;
      const resumeOptions: Options = {
        ...(options.options ?? {}),
        resume: sessionId,
        ...(permissionMode !== undefined ? { permissionMode } : {}),
        ...(typeof r.cwd === "string" && options.options?.cwd === undefined ? { cwd: r.cwd } : {}),
      };
      for await (const message of run({ prompt: noPrompt(), options: resumeOptions })) {
        options.onMessage?.(message, approval);
      }
    })().catch((e) => options.onError?.(e, approval));
  };
}
