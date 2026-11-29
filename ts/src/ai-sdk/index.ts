/**
 * `@viewportai/hitl/ai-sdk`: Vercel AI SDK (v7) integration.
 *
 * ```ts
 * const result = await generateText({ model, messages, ...approval(gate, { issueRefund }) });
 * // later, after the approval was decided through any channel:
 * const next = await generateText({ model, messages: await responses(gate, messages), ...approval(gate, { issueRefund }) });
 * ```
 *
 * `approval()` returns the tools with an execution wrapper around each `execute` plus the call-level `toolApproval`
 * function (tool-level `needsApproval` is deprecated in v7): allow is `approved`, deny is `denied` with the reason
 * (the model sees it), ask is `user-approval`, so the call ends with `tool-approval-request` parts. The SDK is
 * stateless: the next call carries `tool-approval-response` parts, and those are client data. The execution wrapper
 * therefore never trusts them: right before `execute`, the args must digest to an approved, unconsumed approval in
 * the gate's store, and the approval is consumed. `responses()` writes the store's decisions into the messages.
 */

import type { Tool } from "@viewportai/core";
import { asSchema, jsonSchema, type ModelMessage, type Tool as SdkTool, tool as sdkTool, type ToolSet } from "ai";
import { type JsonSchema, schemaOption, toolInputSchema } from "../gate/schema.js";
import { type Action, type Authorization, type Gate, gatedBy, HitlError } from "../index.js";

const ADAPTER = "ai-sdk";
/** The extra fields an action may carry, derived per call. */
export type ActionFields = Partial<Pick<Action, "actor" | "tenant" | "resource" | "context">>;

/** One tool call as the adapter sees it. */
export interface AiSdkToolCall {
  /** The policy name of the tool: the core tool's name, or the key in the tool set. */
  readonly name: string;
  /** The key the model calls the tool by. */
  readonly key: string;
  readonly args: unknown;
  readonly toolCallId: string;
}

export interface ApprovalOptions {
  /**
   * Who the calls belong to: a conversation or user id. Tool call ids come from the client, so they key
   * approvals only inside this scope. Required unless `action` sets an actor or tenant (`hitl.scope_required`).
   */
  scope?: string;
  /** Per-call action fields: actor, tenant, resource, extra context. */
  action?: (call: AiSdkToolCall) => ActionFields | undefined;
  /** HMAC secret for the SDK's signed approval requests (`experimental_toolApprovalSecret`). */
  secret?: string | Uint8Array;
  /** Setup warnings (provider-executed tools ignore `toolApproval`). Default `console.warn`. */
  onWarning?: (message: string) => void;
}

/** A tool set entry: an AI SDK tool, or a core Tool (gated or not, including `gate.tool(...)` callables). */
// biome-ignore lint/suspicious/noExplicitAny: AI SDK tools are Tool<any, any, any>
export type ToolInput = SdkTool<any, any, any> | Tool;

type Decision = "approved" | { type: "approved" | "denied" | "user-approval"; reason?: string };

/** What `approval()` returns: spread it into `generateText`, `streamText` or `new ToolLoopAgent`. */
export interface ApprovalSettings<T extends Record<string, ToolInput>> {
  // biome-ignore lint/suspicious/noExplicitAny: AI SDK tools are Tool<any, any, any>
  tools: { [K in keyof T]: SdkTool<any, any, any> };
  toolApproval: (options: { toolCall: { toolCallId: string; toolName: string; input: unknown } }) => Promise<Decision>;
  experimental_toolApprovalSecret?: string | Uint8Array;
}

const GATED = Symbol.for("viewportai.hitl.ai-sdk.gated");
const GATED_NAME = Symbol.for("viewportai.hitl.ai-sdk.name");
/** The options `approval()` was built with, so `responses(gate, messages, settings)` uses the same scope. */
const OPTIONS = Symbol.for("viewportai.hitl.ai-sdk.options");

const isCoreTool = (t: unknown): t is Tool =>
  (typeof t === "object" || typeof t === "function") &&
  t !== null &&
  typeof (t as Tool).name === "string" &&
  "input_schema" in (t as object) &&
  typeof (t as Tool).execute === "function";

const schemas = new WeakMap<object, Promise<JsonSchema | undefined>>();

/** The JSON Schema of a tool's input: core `input_schema`, or the SDK tool's `inputSchema` through `asSchema`. */
function schemaOfTool(t: unknown): Promise<JsonSchema | undefined> {
  if ((typeof t !== "object" && typeof t !== "function") || t === null) return Promise.resolve(undefined);
  let hit = schemas.get(t);
  if (hit === undefined) {
    hit = (async () => {
      if (isCoreTool(t)) return toolInputSchema(((gatedBy(t)?.tool ?? t) as Tool).input_schema);
      const s = (t as { inputSchema?: unknown }).inputSchema;
      if (s === undefined || s === null) return undefined;
      try {
        return toolInputSchema(await asSchema(s as never).jsonSchema);
      } catch {
        return toolInputSchema(s);
      }
    })();
    schemas.set(t, hit);
  }
  return hit;
}

const refusal = (auth: Authorization): string => auth.message || `Not approved: ${auth.status}`;

const failText = (e: unknown): string =>
  `Not approved: ${e instanceof HitlError ? e.code : "the approval check failed, so the call was denied"}`;

function buildAction(call: AiSdkToolCall, options: ApprovalOptions): Action {
  const extra = options.action?.(call) ?? {};
  return {
    tool: call.name,
    args: call.args,
    call_id: call.toolCallId,
    ...(extra.actor !== undefined ? { actor: extra.actor } : {}),
    ...(extra.tenant !== undefined ? { tenant: extra.tenant } : {}),
    ...(extra.resource !== undefined ? { resource: extra.resource } : {}),
    ...(extra.context !== undefined ? { context: extra.context } : {}),
  };
}

/** Thrown inside `execute` when the gate refuses: the model gets the message as the tool error. */
export class NotApproved extends Error {
  override readonly name = "NotApproved";
  readonly code: string | undefined;
  constructor(message: string, code: string | undefined) {
    super(message);
    this.code = code;
  }
}

/**
 * The tools with execution-time verification, plus the call-level `toolApproval` function. Gated core tools are
 * unwrapped, so a call is never gated twice.
 */
export function approval<const T extends Record<string, ToolInput>>(
  gate: Gate,
  tools: T,
  options: ApprovalOptions = {},
): ApprovalSettings<T> {
  if (options.scope === undefined && options.action === undefined)
    throw new HitlError(
      "hitl.scope_required",
      "approval(gate, tools, { scope }) needs a scope (a conversation or user id) or an action hook that sets the actor or tenant: tool call ids come from the client",
    );
  const scope = options.scope ?? "-";
  const names = new Map<string, string>();
  // biome-ignore lint/suspicious/noExplicitAny: AI SDK tools are Tool<any, any, any>
  const out: Record<string, SdkTool<any, any, any>> = {};
  const warn = options.onWarning ?? ((m: string) => console.warn(m));

  for (const [key, input] of Object.entries(tools)) {
    if (!isCoreTool(input) && (input as { [GATED]?: Gate })[GATED] === gate) {
      out[key] = input as SdkTool;
      names.set(key, (input as { [GATED_NAME]?: string })[GATED_NAME] ?? key);
      continue;
    }
    // biome-ignore lint/suspicious/noExplicitAny: AI SDK tools are Tool<any, any, any>
    let base: SdkTool<any, any, any>;
    let name: string;
    if (isCoreTool(input)) {
      const inner = (gatedBy(input)?.tool ?? input) as Tool;
      name = inner.name;
      base = sdkTool({
        description: inner.description ?? "",
        inputSchema: jsonSchema((inner.input_schema ?? { type: "object", properties: {} }) as never),
        execute: async (args: unknown, opts: { toolCallId: string }) =>
          inner.execute(args, { callId: opts.toolCallId }),
      } as never);
    } else {
      name = key;
      base = input as SdkTool;
    }
    names.set(key, name);
    if ((base as { type?: string }).type === "provider" && !base.execute) {
      warn(
        `@viewportai/hitl/ai-sdk: "${key}" is provider-executed; the AI SDK ignores toolApproval for it, so the gate cannot stop it`,
      );
      out[key] = base;
      continue;
    }
    const execute = base.execute;
    if (typeof execute !== "function") {
      // No execute: the client provides the result; there is no side effect here to gate.
      out[key] = base;
      continue;
    }
    const wrapped = {
      ...base,
      execute: async (args: unknown, opts: { toolCallId: string; abortSignal?: AbortSignal }) => {
        let auth: Authorization;
        try {
          // Redeem only: tampered args find no approval and are refused without asking anyone again.
          auth = await gate.redeem(buildAction({ name, key, args, toolCallId: opts.toolCallId }, options), {
            adapter: ADAPTER,
            scope,
            ...schemaOption(await schemaOfTool(base)),
            ...(opts.abortSignal ? { signal: opts.abortSignal } : {}),
          });
        } catch (e) {
          throw new NotApproved(failText(e), e instanceof HitlError ? e.code : undefined);
        }
        if (!auth.granted) throw new NotApproved(refusal(auth), auth.code ?? `hitl.${auth.status}`);
        let result: unknown;
        const stop = auth.keepAlive();
        try {
          result = await (execute as (a: unknown, o: unknown) => unknown)(auth.args, opts);
        } catch (e) {
          stop();
          await auth.failed(e);
          throw e;
        }
        stop();
        await auth.succeeded();
        return result;
      },
    };
    Object.defineProperty(wrapped, GATED, { value: gate, enumerable: false });
    Object.defineProperty(wrapped, GATED_NAME, { value: name, enumerable: false });
    out[key] = wrapped as SdkTool;
  }

  const toolApproval: ApprovalSettings<T>["toolApproval"] = async ({ toolCall }) => {
    const name = names.get(toolCall.toolName);
    if (name === undefined) return { type: "denied", reason: `Not approved: unknown tool ${toolCall.toolName}` };
    try {
      const call = { name, key: toolCall.toolName, args: toolCall.input, toolCallId: toolCall.toolCallId };
      const auth = await gate.authorize(buildAction(call, options), {
        wait: false,
        adapter: ADAPTER,
        scope,
        ...schemaOption(await schemaOfTool(out[toolCall.toolName])),
        // Hook mode: a denial is this call's outcome (emitted here); a grant is emitted by the execution wrapper.
        consume: false,
      });
      if (auth.status === "pending") {
        return { type: "user-approval", ...(auth.decision.reason ? { reason: auth.decision.reason } : {}) };
      }
      return auth.granted ? "approved" : { type: "denied", reason: refusal(auth) };
    } catch (e) {
      return { type: "denied", reason: failText(e) };
    }
  };

  const settings: ApprovalSettings<T> = {
    tools: out as ApprovalSettings<T>["tools"],
    toolApproval,
    ...(options.secret !== undefined ? { experimental_toolApprovalSecret: options.secret } : {}),
  };
  Object.defineProperty(settings, OPTIONS, { value: options, enumerable: false });
  return settings;
}

// ---------------------------------------------------------------- responses

interface ApprovalRequestPart {
  type: "tool-approval-request";
  approvalId: string;
  toolCallId: string;
  isAutomatic?: boolean;
}

interface ToolCallPart {
  type: "tool-call";
  toolCallId: string;
  toolName: string;
  input: unknown;
}

interface ApprovalResponsePart {
  type: "tool-approval-response";
  approvalId: string;
  approved: boolean;
  reason?: string;
}

const partsOf = (m: ModelMessage): unknown[] => (Array.isArray(m.content) ? (m.content as unknown[]) : []);

/**
 * The messages with `tool-approval-response` parts written from the gate's store, for the next call. Only open
 * requests (no tool result yet) are answered. Approval responses already in the messages are client data: for those
 * requests they are replaced by the store's decision, or removed while the store says pending. Pass the tool set
 * (or the `approval()` result) when tool keys differ from policy names.
 */
export async function responses(
  gate: Gate,
  messages: readonly ModelMessage[],
  tools?: Record<string, ToolInput> | ApprovalSettings<Record<string, ToolInput>>,
  options: Pick<ApprovalOptions, "action" | "scope"> = {},
): Promise<ModelMessage[]> {
  const set = (tools && "toolApproval" in tools ? tools.tools : tools) as Record<string, unknown> | undefined;
  const from =
    (tools && "toolApproval" in tools ? (tools as { [OPTIONS]?: ApprovalOptions })[OPTIONS] : undefined) ?? {};
  const scopeOf = options.scope ?? from.scope ?? "-";
  if (options.action === undefined && from.action !== undefined) options = { ...options, action: from.action };
  const nameOf = (key: string): string => {
    const t = set?.[key];
    if (t === undefined) return key;
    if (isCoreTool(t)) return ((gatedBy(t)?.tool ?? t) as Tool).name;
    return (t as { [GATED_NAME]?: string })[GATED_NAME] ?? key;
  };
  const calls = new Map<string, ToolCallPart>();
  const requests: ApprovalRequestPart[] = [];
  const resulted = new Set<string>();
  for (const m of messages) {
    if (m.role === "tool") {
      for (const p of partsOf(m))
        if ((p as { type?: string }).type === "tool-result") resulted.add((p as { toolCallId: string }).toolCallId);
      continue;
    }
    if (m.role !== "assistant") continue;
    for (const p of partsOf(m)) {
      const part = p as { type?: string };
      if (part.type === "tool-call") calls.set((p as ToolCallPart).toolCallId, p as ToolCallPart);
      else if (part.type === "tool-approval-request" && !(p as ApprovalRequestPart).isAutomatic)
        requests.push(p as ApprovalRequestPart);
    }
  }
  const decided: ApprovalResponsePart[] = [];
  const handled = new Set<string>();
  for (const req of requests) {
    const call = calls.get(req.toolCallId);
    // Only open requests: a call that already has a result was settled in an earlier turn.
    if (!call || resulted.has(req.toolCallId)) continue;
    handled.add(req.approvalId);
    let response: ApprovalResponsePart | null;
    try {
      const auth = await gate.authorize(
        buildAction(
          { name: nameOf(call.toolName), key: call.toolName, args: call.input, toolCallId: call.toolCallId },
          options,
        ),
        {
          wait: false,
          adapter: ADAPTER,
          scope: scopeOf,
          consume: false,
          ...schemaOption(await schemaOfTool(set?.[call.toolName])),
        },
      );
      response =
        auth.status === "pending"
          ? null
          : auth.granted
            ? { type: "tool-approval-response", approvalId: req.approvalId, approved: true }
            : { type: "tool-approval-response", approvalId: req.approvalId, approved: false, reason: refusal(auth) };
    } catch (e) {
      response = { type: "tool-approval-response", approvalId: req.approvalId, approved: false, reason: failText(e) };
    }
    if (response) decided.push(response);
  }
  // Drop client-supplied responses for the approvals the store answered (or has not answered yet).
  const out: ModelMessage[] = [];
  for (const m of messages) {
    if (m.role !== "tool") {
      out.push(m);
      continue;
    }
    const kept = partsOf(m).filter(
      (p) =>
        !(
          (p as { type?: string }).type === "tool-approval-response" &&
          handled.has((p as ApprovalResponsePart).approvalId)
        ),
    );
    if (kept.length > 0) out.push({ ...m, content: kept } as ModelMessage);
  }
  if (decided.length > 0) out.push({ role: "tool", content: decided } as ModelMessage);
  return out;
}

export type { ToolSet };
