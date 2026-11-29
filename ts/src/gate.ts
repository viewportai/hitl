/**
 * The Gate: policy + approvers + channels + store + receipts + clock. Stateless itself: everything that
 * must survive a restart lives in the store, so any process holding an equivalent gate can answer, resume or sweep.
 *
 * Every path fails closed: errors, unknown results, store failures and missing approvers deny, and an unanswered
 * approval denies by default (`on_timeout: allow` exists).
 *
 * Module map. `Gate` is a thin facade over one shared context and five components (Python mirrors the same split).
 * Dependencies point one way: Gate -> AuthorizeFlow -> Executions -> Approvals -> Evaluation -> GateContext.
 * Each component receives what it calls in its constructor; nothing lower calls back up.
 * - gate/context.ts     GateContext: options, store, clock, ids, channels and approvers, policy resolution per tenant,
 *                       receipt log, logging, the store IO wrapper, background task tracking. Created once here.
 * - gate/evaluation.ts  Evaluation: action normalization, risk, freezing, facts, the policy engine, events, refusals.
 * - gate/approvals.ts   Approvals: approval records, solicitation and deliveries, waiting, status pull, respond,
 *                       cancel, get, pending, reviewer identity, the host reviewer, remembered grants, and the
 *                       finalization that follows every terminal transition.
 * - gate/executions.ts  Executions: settling a decided approval into a consume, execution records and re-entry,
 *                       leases, limit reservations, settle, invariant history, sweep, history remedies.
 * - gate/authorize.ts   AuthorizeFlow: authorize and redeem, evaluate then allow, refuse, or find or create the
 *                       approval and settle it.
 * - gate/redaction.ts   Redaction: redaction keys, masking of stored and shown args, masked paths.
 * - gate/webhooks.ts    The inbound handler behind `gate.webhooks()`.
 */

import {
  type Clock,
  currentSpanId,
  type DefineToolOptions,
  defineTool,
  isoTimestamp,
  type JsonSchemaObject,
  jcs,
  type StandardJsonSchema,
  type Tool,
  type ToolCall,
  type ToolContext,
  type ToolNext,
  toolMiddleware,
  wrapTool,
} from "@viewportai/core";
import { scopeKeys } from "./approval/grants.js";
import type { approvalRequest } from "./approval/request.js";
import type { Authorization } from "./authorization.js";
import type { Channel, RespondResult } from "./channel/types.js";
import { HitlError } from "./errors.js";
import { Approvals } from "./gate/approvals.js";
import { AuthorizeFlow } from "./gate/authorize.js";
import { GateContext } from "./gate/context.js";
import { Evaluation } from "./gate/evaluation.js";
import { Executions } from "./gate/executions.js";
import { errorType } from "./gate/internals.js";
import {
  type AuthorizeOptions,
  GATED,
  type GatedTool,
  type GatedToolOptions,
  type GateOptions,
  gatedBy,
  type PolicyInfo,
  type RespondOptions,
  type Scorer,
  type ToolCallOptions,
} from "./gate/options.js";
import type { ToolArgs } from "./gate/tools.js";
import { type WebhookOptions, webhookHandler } from "./gate/webhooks.js";
import type { Decision } from "./policy/evaluate.js";
import type { Policy, PolicyInput } from "./policy/policy.js";
import type { ApprovalQuery, Execution } from "./store/types.js";
import type { Action, Approval, Grant, ReviewInput } from "./types.js";

/**
 * Puts a policy and, when needed, a human between an agent and its side effects.
 *
 * ```ts
 * const gate = new Gate("policies/refunds.yaml");
 * const issueRefund = gate.tool({ name: "issue_refund", input_schema, execute });
 * ```
 */
export type {
  ApproverRef,
  AuthorizeOptions,
  GatedTool,
  GatedToolOptions,
  GateMode,
  GateOptions,
  IdentityResolver,
  Logger,
  PolicyInfo,
  PolicyResolver,
  RespondOptions,
  Reviewer,
  Scorer,
  ToolCallOptions,
} from "./gate/options.js";
export { gatedBy } from "./gate/options.js";
export type { WebhookOptions } from "./gate/webhooks.js";

/**
 * Every top-level argument as a bracket JSONPath (`$['card']`, `$[0]`), to mask the whole arguments.
 * TODO(core): `call.mask(["$"])` masks nothing (core's applyMasks skips the root path, where the last step is
 * undefined). Switch back to `["$"]` once core masks the root.
 */
export function allArgPaths(args: unknown): string[] {
  if (Array.isArray(args)) return args.map((_, i) => `$[${i}]`);
  if (args === null || typeof args !== "object") return [];
  return Object.keys(args).map((k) => `$['${k.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}']`);
}

/**
 * Policy secret paths are JSONPaths over the action; core masks JSONPaths over the arguments. `$.args...` (or a
 * wildcard in its place) maps to `$...`, and a recursive `$..x` applies to the arguments as is; paths into other parts
 * of the action are not arguments.
 */
export function argPathsOf(actionPaths: readonly string[]): string[] {
  const out = new Set<string>();
  for (const p of actionPaths) {
    const m = /^\$(?:\.args(?=$|[.[])|\['args'\]|\["args"\]|\.\*(?=$|[.[])|\[\*\])(.*)$/.exec(p);
    if (m) out.add(`$${m[1]}`);
    else if (p.startsWith("$..")) out.add(p);
  }
  return [...out];
}

export class Gate {
  readonly #ctx: GateContext;
  readonly #evaluation: Evaluation;
  readonly #approvals: Approvals;
  readonly #executions: Executions;
  readonly #flow: AuthorizeFlow;

  /** Remembered approvals: `gate.grants.revoke(id)`. */
  readonly grants: { revoke(id: string): Promise<boolean>; list(action: Action): Promise<Grant[]> };

  constructor();
  constructor(policy: string | readonly string[] | Policy, options?: Omit<GateOptions, "policy">);
  constructor(options: GateOptions);
  constructor(policy: Record<string, unknown>, options?: Omit<GateOptions, "policy">);
  constructor(first?: PolicyInput | GateOptions, second?: Omit<GateOptions, "policy">) {
    const ctx = new GateContext(first, second);
    this.#ctx = ctx;
    this.#evaluation = new Evaluation(ctx);
    this.#approvals = new Approvals(ctx, this.#evaluation);
    this.#executions = new Executions(ctx, this.#evaluation, this.#approvals);
    this.#flow = new AuthorizeFlow(ctx, this.#evaluation, this.#approvals, this.#executions);
    this.grants = {
      revoke: (id) => ctx.store.revokeGrant(id, isoTimestamp(ctx.baseClock.now())),
      list: (action) =>
        ctx.store.findGrants({
          tenant: action.tenant ?? ctx.options.tenant ?? null,
          scopeKeys: scopeKeys(action),
          tool: action.tool,
          nowIso: isoTimestamp(ctx.baseClock.now()),
        }),
    };
  }

  /** The gate's clock (the fake clock inside `fakeApprovals`). Adapters time their own waits on it. */
  get clock(): Clock {
    return this.#ctx.clock;
  }

  /**
   * Clear a history taint: an operator confirms the scope's history may be trusted again. Recorded as an
   * `operator_action` receipt (`history.clear_taint`) on the scope's tenant chain.
   */
  clearHistoryTaint(scope: string, options: { by: string }): Promise<void> {
    return this.#executions.clearHistoryTaint(scope, options);
  }

  /**
   * Operator remedy for write-ahead history that stays pending (an execution whose settle never finalized it, or an
   * orphan whose execution record was never written): finalize its entries as `ok: false, abandoned: true` and write
   * an `operator_action` receipt (`history.clear_pending`). Until then pending entries stay conservative. Scopes come
   * from the execution record, or `scopes` for an orphan. Returns how many entries changed.
   */
  clearPendingHistory(
    executionKey: string,
    options: { by: string; tenant?: string | null; scopes?: readonly string[] },
  ): Promise<number> {
    return this.#executions.clearPendingHistory(executionKey, options);
  }

  /**
   * Replace the stored redaction key for a tenant (`redactKey: "store"` only; explicit rotation). Markers written
   * before keep their old form; other processes pick the new key up within a minute.
   */
  async rotateRedactKey(tenant: string | null = null): Promise<void> {
    return this.#ctx.redaction.rotate(this.#ctx.env().store, tenant);
  }

  /** The approval timeout used when neither the rule nor the approver sets one (`defaultTimeout`), in ms. */
  get approvalTimeoutMs(): number {
    return this.#ctx.approvalTimeoutMs;
  }

  /** The loaded policy. A gate with `policyResolver` has one per tenant: use `policyFor(tenant)`. */
  get policy(): Policy {
    return this.#ctx.policy;
  }

  /** The policy in force for `tenant` (resolved and cached when the gate has a `policyResolver`). */
  policyFor(tenant: string | null = null): Promise<Policy> {
    return this.#ctx.policyFor(tenant);
  }

  /** Channels by name. */
  get channels(): ReadonlyMap<string, Channel> {
    return this.#ctx.channels;
  }

  /** Register a named risk scorer referenced from YAML `risk: [...]`. */
  scorer(name: string, fn: Scorer): this {
    this.#ctx.scorerMap.set(name, fn);
    return this;
  }

  /** Run `fn` after every terminal transition, wherever `respond` ran. Returns an unsubscribe function. */
  onDecided(fn: (approval: Approval) => void | Promise<void>): () => void {
    this.#ctx.decidedHooks.add(fn);
    return () => this.#ctx.decidedHooks.delete(fn);
  }

  /** Reload policies. A failed reload throws `PolicyError` and keeps the old policy. */
  reload(): PolicyInfo {
    this.#ctx.policyCache.clear();
    this.#ctx.lastResolved.clear();
    if (!this.#ctx.policyValue) return { digest: "", files: [], rules: 0 };
    const next = this.#ctx.loadPolicy();
    this.#ctx.policyValue = next;
    return { digest: next.digest, files: next.files, rules: next.rules.length };
  }

  /** Policy only: loads facts (limit usage, grants), then runs the pure engine. Store failures deny. */
  evaluate(input: Action): Promise<Decision> {
    return this.#evaluation.evaluate(input);
  }

  // ---------------------------------------------------------------- authorize

  /**
   * The full lifecycle: evaluate, create or find the approval, ask approvers, wait or suspend, consume. Never throws
   * for denied, expired or pending outcomes. Throws `HitlError("hitl.key_required")` in suspend mode without a
   * `call_id` or `key`.
   */
  authorize(input: Action, options: AuthorizeOptions = {}): Promise<Authorization> {
    return this.#flow.authorize(input, options);
  }

  /**
   * The execution-time check for adapters with a native approval step: like `authorize` with `consume: true`, but it
   * only redeems an approval that already exists for this exact action and never creates one. Args tampered with
   * after approval are refused (`hitl.not_approved`) without a new pending approval or a channel notification.
   * Allowed actions still pass (and reserve limits); denied ones are refused.
   */
  redeem(input: Action, options: Omit<AuthorizeOptions, "create" | "consume"> = {}): Promise<Authorization> {
    return this.#flow.redeem(input, options);
  }

  /**
   * Extend a derived key's lease while its owner still holds it: compare-and-set on the owner. Returns false when
   * the lease was lost (taken over, settled or unknown).
   */
  renew(key: string, options: { owner: string; tenant?: string | null }): Promise<boolean> {
    return this.#executions.renew(key, options);
  }

  /**
   * Settle an execution: commit (ok) or release (failed) its reservations, append invariant history and write
   * the `executed` receipt, exactly once across processes sharing the store. Idempotent: `changed` is false when it
   * was already settled. Unknown key: `HitlError("hitl.unknown_execution")`.
   */
  settle(
    key: string,
    outcome: { ok: boolean; errorType?: string; tenant?: string | null; owner?: string },
  ): Promise<{ execution: Execution; changed: boolean; reason?: string }> {
    return this.#executions.settle(key, outcome);
  }

  /**
   * Consume an approved approval by id, in a process that has the id but not the original call (a gateway's
   * verify-and-consume). Another tenant's id is `hitl.not_found`. Requires the approval to be approved, re-evaluates
   * the current policy with fresh facts on the approved args (the edited ones, if edited), reserves limits and records
   * the execution under `executionKey`. Re-entrant: the same key and approval return the same grant; another key on a
   * consumed approval is `hitl.already_used`; a bound approval takes only its key (`hitl.execution_key_mismatch`).
   * When the stored args were redacted, pass `args` (they must digest to the approved ones).
   */
  consume(
    approvalId: string,
    options: { executionKey: string; tenant?: string | null; args?: unknown },
  ): Promise<Authorization> {
    return this.#flow.consumeById(approvalId, options);
  }

  /**
   * An execution record by key, tenant-checked (another tenant's record reads as null): how a key ended, for an
   * idempotent verify after settle (a retry or a reconcile).
   */
  execution(key: string, options: { tenant?: string | null } = {}): Promise<Execution | null> {
    return this.#executions.execution(key, options);
  }

  /**
   * Resolves when background work (hook retries) has finished. Call it before shutting down; with a FakeClock,
   * advance the clock first, since retries sleep on it.
   */
  idle(): Promise<void> {
    return this.#ctx.idle();
  }

  // ---------------------------------------------------------------- respond, cancel, read

  /**
   * Record one answer. Compare-and-set, idempotent by `review.id`. Returns `accepted`, `duplicate`, `conflict`
   * (someone already decided), `rejected` (not a member, self approval, wrong digest, expired) or `not_found`.
   */
  respond(approvalId: string, review: ReviewInput, options: RespondOptions = {}): Promise<RespondResult> {
    return this.#approvals.respond(approvalId, review, options);
  }

  /** Cancel a pending approval. Terminal approvals are returned unchanged. */
  cancel(approvalId: string, reason: string, by = "system"): Promise<Approval> {
    return this.#approvals.cancel(approvalId, reason, by);
  }

  /** Read one approval (lazy expiry applied). */
  get(approvalId: string): Promise<Approval | null> {
    return this.#approvals.get(approvalId);
  }

  /** Pending approvals, newest first, across pages. */
  async *pending(query: Omit<ApprovalQuery, "status" | "cursor"> = {}): AsyncGenerator<Approval> {
    yield* this.#approvals.pending(query);
  }

  /** Expire overdue approvals now (lazy expiry makes this optional). Returns how many changed. */
  sweep(limit = 500): Promise<number> {
    return this.#executions.sweep(limit);
  }

  /** The request a channel renders for one approver of an approval (for custom channels and re-delivery). */
  request(approval: Approval, approver: string): ReturnType<typeof approvalRequest> {
    return this.#approvals.request(approval, approver);
  }

  // ---------------------------------------------------------------- tools

  /**
   * ToolMiddleware: `(Tool) => Tool` that authorizes, then executes with the frozen (or edited) args, and settles
   * limits and receipts. Throws `ActionDenied` or `ApprovalPending` when not granted. Already gated tools are
   * returned as is (never gated twice).
   */
  readonly wrap = <A, R>(tool: Tool<A, R>, defaults: GatedToolOptions = {}): Tool<A, R> => {
    const mark = gatedBy(tool);
    if (mark?.gate === this) return tool;
    const inner = (mark?.tool ?? tool) as Tool<A, R>;
    const schema = inner.input_schema;
    const gateCall = async (call: ToolCall, next: ToolNext): Promise<unknown> => {
      const per = (call.context.attributes?.hitl ?? {}) as ToolCallOptions;
      // A resource callback that throws must not drop the field a deny or ask rule may match on: fail closed below.
      let resource = per.resource;
      let resourceError: unknown;
      if (resource === undefined && defaults.resource) {
        try {
          resource = defaults.resource(call.args as never);
        } catch (e) {
          resourceError = e ?? new Error("resource callback failed");
        }
      }
      const action: Action = {
        tool: inner.name,
        args: call.args,
        ...(call.context.callId !== undefined ? { call_id: call.context.callId } : {}),
        ...(per.actor !== undefined ? { actor: per.actor } : {}),
        ...(per.tenant !== undefined ? { tenant: per.tenant } : {}),
        ...(resource !== undefined ? { resource } : {}),
        ...(defaults.context || per.context
          ? { context: { ...(defaults.context ?? {}), ...(per.context ?? {}) } }
          : {}),
      };
      // Policy `secrets:` for this call's tenant are masked in everything core records from it (the refused call's
      // event too). A policy that cannot be resolved masks the whole arguments: fail closed.
      let paths: string[] = ["$"];
      try {
        const env = await this.#ctx.envFor(action.tenant ?? this.#ctx.options.tenant ?? null);
        paths = argPathsOf(env.policy.secretPaths(inner.name));
      } catch {
        // authorize below refuses this tenant (hitl.policy_unavailable); until then the whole arguments are masked.
      }
      if (paths.length > 0) {
        try {
          call.mask(paths.includes("$") ? [...paths.filter((p) => p !== "$"), ...allArgPaths(call.args)] : paths);
        } catch (e) {
          // A path core cannot use (core.path_invalid) never fails open: mask everything and refuse the call.
          call.mask(allArgPaths(call.args));
          throw e;
        }
      }
      // Per-call attributes never pick the execution identity: consume, executionKey and key are host options only.
      const {
        actor: _a,
        tenant: _t,
        context: _c,
        resource: _r,
        consume: _consume,
        executionKey: _executionKey,
        key: _key,
        ...authOptions
      } = per;
      if (resourceError !== undefined) {
        const refused = await this.#flow.refuseHostFailure(
          action,
          "hitl.resource_failed",
          `Not approved: the resource callback failed (${errorType(resourceError)})`,
          authOptions,
        );
        refused.raiseForStatus();
      }
      const auth = await this.#flow.authorize(action, {
        ...authOptions,
        ...(call.context.signal && !authOptions.signal ? { signal: call.context.signal } : {}),
        ...(schema && Object.keys(schema).length > 0 ? { inputSchema: schema } : {}),
        // Middlewares run inside the tool's recording span, so the open span is the `tool_call` event.
        ...(currentSpanId() !== undefined ? { toolCallId: currentSpanId() as string } : {}),
      });
      auth.raiseForStatus();
      // The granted args are what runs. Unedited: the call's own view, no substitution. Edited: core validates them
      // into a fresh view (refusing a validator that would change them again), the view must digest to what the
      // approver approved, and next(view) runs it and records it as the args that ran.
      const granted = auth.args;
      let view: unknown;
      if (jcs(granted as never) !== jcs(call.args as never)) {
        try {
          view = await call.revalidate(granted);
          const approval = auth.approval;
          const approved = approval ? (approval.granted_digest ?? approval.action_digest) : null;
          const presented = approval ? this.#evaluation.digestFor({ ...auth.action, args: view }, approval) : "";
          if (approved === null || presented !== approved)
            throw new HitlError("hitl.digest_mismatch", "The args to run differ from what was approved; nothing ran");
        } catch (e) {
          await auth.failed(e);
          throw e;
        }
      }
      let result: unknown;
      const stop = auth.keepAlive();
      try {
        result = await (view === undefined ? next() : next(view, call.context));
      } catch (e) {
        stop();
        await auth.failed(e);
        throw e;
      }
      stop();
      await auth.succeeded();
      return result;
    };
    // The name core records as `viewport.args.substituted_by` when edited args run.
    Object.defineProperty(gateCall, "name", { value: "hitl" });
    const mw = toolMiddleware(gateCall);
    const wrapped = wrapTool(inner, mw) as Tool<A, R>;
    Object.defineProperty(wrapped, GATED, { value: { gate: this, tool: inner }, enumerable: false });
    return wrapped;
  };

  /** Define a gated core Tool that is also a plain async function: `await issueRefund({ order_id, amount })`. */
  tool<const S extends JsonSchemaObject | StandardJsonSchema, R>(
    options: DefineToolOptions<S, R> & GatedToolOptions,
  ): GatedTool<ToolArgs<S>, Awaited<R>> {
    const { resource, context, ...def } = options;
    const base = defineTool(def as DefineToolOptions<S, R>);
    const gated = this.wrap(base, { ...(resource ? { resource } : {}), ...(context ? { context } : {}) });
    const fn = ((args: ToolArgs<S>, ctx?: ToolContext) => gated.execute(args as never, ctx)) as GatedTool<
      ToolArgs<S>,
      Awaited<R>
    >;
    for (const [k, v] of Object.entries(gated))
      if (k !== "name" && k !== "length") (fn as unknown as Record<string, unknown>)[k] = v;
    Object.defineProperty(fn, "name", { value: gated.name, enumerable: true });
    Object.defineProperty(fn, "tool", { value: gated, enumerable: false });
    Object.defineProperty(fn, GATED, { value: gatedBy(gated), enumerable: false });
    return fn;
  }

  /**
   * One inbound handler for every channel with a receiver: a Fetch `(Request) => Promise<Response>`. Routes by the
   * channel name in the path (`/hitl/slack`). Reads the raw body before anything parses it.
   */
  webhooks(options: WebhookOptions = {}): (request: Request) => Promise<Response> {
    const implicit = this.#ctx.consoleFromEnv();
    return webhookHandler(
      {
        channels: implicit ? new Map([[implicit.name, implicit]]) : this.#ctx.channelMap,
        now: () => this.#ctx.env().clock.now(),
        respond: (id, review, opts) => this.#approvals.respondIn(this.#ctx.env(), id, review, opts),
        get: (id) => this.#approvals.get(id),
        log: (level, message, fields) => this.#ctx.log(level, message, fields),
        reportError: (e) => this.#ctx.reportError(e),
      },
      options,
    );
  }
}
