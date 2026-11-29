import { Authorization } from "../authorization.js";
import { HitlError } from "../errors.js";
import { HISTORY_UNAVAILABLE } from "../invariants/evaluate.js";
import { historyFor, recordApproval } from "../invariants/runtime.js";
import { startSpan, withSpan } from "../otel.js";
import { refusal } from "../policy/evaluate.js";
import type { Action, Approval } from "../types.js";
import type { Approvals } from "./approvals.js";
import type { CallOptions, GateContext } from "./context.js";
import type { Evaluation } from "./evaluation.js";
import type { Executions } from "./executions.js";
import {
  badKey,
  type Env,
  errorType,
  type Frozen,
  isCallIdKey,
  PolicyUnavailable,
  ReceiptFailure,
  StoreFailure,
  storedKey,
} from "./internals.js";
import type { AuthorizeOptions } from "./options.js";
import { approvalEntry, decisionEntry } from "./receipts.js";
import { schemasOf } from "./redaction.js";
import { validateArgs } from "./tools.js";

export class AuthorizeFlow {
  private readonly ctx: GateContext;
  private readonly evaluation: Evaluation;
  private readonly approvals: Approvals;
  private readonly executions: Executions;
  constructor(ctx: GateContext, evaluation: Evaluation, approvals: Approvals, executions: Executions) {
    this.ctx = ctx;
    this.evaluation = evaluation;
    this.approvals = approvals;
    this.executions = executions;
  }

  // ---------------------------------------------------------------- authorize

  /**
   * The full lifecycle: evaluate, create or find the approval, ask approvers, wait or suspend, consume. Never throws
   * for denied, expired or pending outcomes. Throws `HitlError("hitl.key_required")` in suspend mode without a
   * `call_id` or `key`.
   */
  async authorize(input: Action, options: AuthorizeOptions = {}): Promise<Authorization> {
    const action0 = this.evaluation.normalizeAction(input);
    let env: Env;
    try {
      env = await this.ctx.envFor(action0.tenant ?? null);
    } catch (e) {
      if (!(e instanceof PolicyUnavailable)) throw e;
      const err = this.ctx.policyUnavailable(e);
      const d = refusal("", err.message, 0);
      const base = this.ctx.env();
      await this.ctx.receipt(base, decisionEntry(action0, null, d, "authorize", err.code), false);
      const auth = this.evaluation.refuse(action0, d, err.code, err.message);
      this.evaluation.observe(base, auth, options, base.clock.now());
      return auth;
    }
    const wait = options.wait ?? (this.ctx.options.mode ?? "wait") === "wait";
    const started = env.clock.now();
    const span = startSpan("viewport.hitl.gate", {
      "gen_ai.tool.name": action0.tool,
      ...(action0.call_id !== undefined ? { "gen_ai.tool.call.id": action0.call_id } : {}),
      "viewport.hitl.policy_digest": env.policy.digest,
    });
    let auth: Authorization;
    try {
      auth = await withSpan(span, () =>
        this.authorizeInner(env, action0, { ...options, wait, span } satisfies CallOptions, started),
      );
    } catch (e) {
      span.recordError(errorType(e));
      span.end();
      throw e;
    }
    span.setAttribute("viewport.hitl.effect", auth.decision.effect);
    span.setAttribute("viewport.hitl.status", auth.status);
    span.setAttribute("viewport.hitl.rules", auth.decision.rules);
    span.setAttribute("viewport.hitl.risk", auth.decision.risk);
    if (auth.approval) span.setAttribute("viewport.hitl.approval_id", auth.approval.id);
    if (auth.status === "pending")
      span.addEvent("viewport.hitl.approval.requested", { "viewport.hitl.approval_id": auth.approval?.id ?? "" });
    if (auth.code) span.recordError(auth.code);
    span.end();
    if (auth.status !== "pending") {
      const status = auth.status;
      await this.executions.remember(
        env,
        env.policy.invariants.length > 0,
        (opts) =>
          recordApproval(
            env.store,
            env.policy.invariants,
            auth.action,
            status,
            env.clock.now(),
            this.ctx.ids,
            opts,
            options.toolCallId,
          ),
        {
          tool: auth.action.tool,
          ...(auth.action.call_id !== undefined ? { call_id: auth.action.call_id } : {}),
          scopes: historyFor(env.policy.invariants, auth.action)?.scopes ?? [],
        },
      );
    }
    this.evaluation.observe(env, auth, options, started);
    return auth;
  }

  /**
   * Deny an action because a host callback that supplies a field policy may match on failed (a `resource` callback
   * that threw): fail closed, recorded as a deny receipt and outcome event like any refusal. `message` carries the
   * error's type only, never its text.
   */
  async refuseHostFailure(
    input: Action,
    code: string,
    message: string,
    options: AuthorizeOptions = {},
  ): Promise<Authorization> {
    const action = this.evaluation.normalizeAction(input);
    let env: Env;
    try {
      env = await this.ctx.envFor(action.tenant ?? null);
    } catch {
      env = this.ctx.env();
    }
    const d = refusal(env.policy.digest, message, 0);
    await this.ctx.receipt(env, decisionEntry(action, null, d, "authorize", code), false);
    const auth = this.evaluation.refuse(action, d, code, message);
    this.evaluation.observe(env, auth, options, env.clock.now());
    return auth;
  }

  /**
   * The execution-time check for adapters with a native approval step: like `authorize` with `consume: true`, but it
   * only redeems an approval that already exists for this exact action and never creates one. Args tampered with
   * after approval are refused (`hitl.not_approved`) without a new pending approval or a channel notification.
   * Allowed actions still pass (and reserve limits); denied ones are refused.
   */
  redeem(input: Action, options: Omit<AuthorizeOptions, "create" | "consume"> = {}): Promise<Authorization> {
    return this.authorize(input, { wait: false, ...options, create: false, consume: true });
  }

  private async authorizeInner(
    env: Env,
    action0: Action,
    options: CallOptions,
    started: number,
  ): Promise<Authorization> {
    const digest0 = env.policy.digest;
    // 1. Args fail the tool's input schema: deny before any rule runs.
    if (options.inputSchema) {
      const problem = validateArgs(
        options.inputSchema,
        action0.args,
        this.ctx.redaction.masked(action0, schemasOf(options), env.policy.secretPaths(action0.tool)),
      );
      if (problem) {
        const d = refusal(digest0, `Invalid args: ${problem}`);
        await this.ctx.receipt(env, decisionEntry(action0, null, d, "authorize", "hitl.invalid_args"), false);
        return this.evaluation.refuse(action0, d, "hitl.invalid_args", d.reason);
      }
    }
    // A condition on a field the tool does not have would never apply: deny rather than let the gate fall open.
    const dead = this.evaluation.deadFieldProblem(env, action0.tool, options.inputSchema ?? options.secretsSchema);
    if (dead !== null) {
      const d = refusal(digest0, dead);
      await this.ctx.receipt(env, decisionEntry(action0, null, d, "authorize", "hitl.policy_invalid"), false);
      return this.evaluation.refuse(action0, d, "hitl.policy_invalid", d.reason);
    }
    action0.risk = await this.evaluation.score(env, action0);
    // `executionKey: "call_id"`: a key derived from the action's call id, namespaced by tenant, adapter and scope
    // (`callid:<tenant>:<adapter>:<scope>:<call_id>`, `-` for an absent part). Call ids come from the client, so it is
    // a derived key: leased (one holder at a time), not re-entrant. The approval is bound to it.
    if (
      options.executionKey !== undefined &&
      options.executionKey !== "call_id" &&
      options.executionKey.startsWith("callid:")
    ) {
      const d = refusal(digest0, `"callid:" keys are derived by the gate: use executionKey: "call_id"`, action0.risk);
      return this.evaluation.refuse(action0, d, "hitl.key_required", d.reason);
    }
    if (options.executionKey === "call_id") {
      if (action0.call_id === undefined) {
        const d = refusal(digest0, 'executionKey "call_id" needs an action with a call_id', action0.risk);
        return this.evaluation.refuse(action0, d, "hitl.key_required", d.reason);
      }
      const derived = `callid:${action0.tenant ?? "-"}:${options.adapter ?? "-"}:${options.scope ?? "-"}:${action0.call_id}`;
      options.executionKey = derived;
      options.explicitKey = false;
      options.bindExecutionKey ??= derived;
    }
    // A stored idempotency key (`<key>:<action digest>`) passed back as `key` finds its approval: the digest suffix
    // is the gate's, so it is not appended twice.
    if (options.key !== undefined) options.key = options.key.replace(/:sha256:[0-9a-f]{64}$/, "");
    const discriminator =
      action0.call_id !== undefined
        ? null
        : options.key !== undefined
          ? `key:${options.key}`
          : options.executionKey !== undefined
            ? `exec:${options.executionKey}`
            : this.ctx.ids.next("nonce");
    let frozen: Frozen;
    try {
      frozen = this.evaluation.freeze(env, action0, discriminator);
    } catch (e) {
      const d = refusal(digest0, `Invalid args: ${(e as Error).message}`, action0.risk);
      return this.evaluation.refuse(action0, d, "hitl.invalid_args", d.reason);
    }
    const action = frozen.action;
    try {
      // A consume under a known execution key is a re-entry (another process, or a retried step).
      const execKey =
        options.consume === false
          ? undefined
          : (options.executionKey ??
            (options.adapter !== undefined && action.call_id !== undefined
              ? `${options.adapter}:${options.scope ?? "-"}:${action.call_id}:${frozen.digest}`
              : undefined));
      if (execKey !== undefined) {
        if (badKey(execKey)) {
          const d = refusal(digest0, "An execution key may not contain U+001F", action.risk);
          return this.evaluation.refuse(action, d, "hitl.key_required", d.reason);
        }
        // Only a key the host passed is re-entrant (a durable identity such as `<workflow_id>:<step_id>`); keys the
        // gate derives from client-visible ids are leased.
        options.explicitKey ??= options.executionKey !== undefined;
        // Stored per tenant, so tenants never share an execution key.
        options.executionKey = storedKey(execKey, action.tenant);
        const stored = options.executionKey;
        const existing = await this.ctx.io(() => env.store.getExecution(stored));
        if (existing) return await this.executions.reenter(env, existing, action, frozen);
      }
      // 2. Evaluate with fresh facts.
      const key = `${options.key ?? `${options.adapter ?? "gate"}:${options.scope ?? "-"}:${action.call_id ?? discriminator}`}:${frozen.digest}`;
      const facts = await this.evaluation.facts(env, action, frozen, undefined, options.toolCallId);
      let decision = this.evaluation.evaluateWith(env, action, facts, options);
      // A call with an approval of its own resolves (and consumes) that approval, with its granted args: a grant
      // remembered by the same review never turns it into a plain allow of the original args.
      let own: Approval | null = null;
      if (decision.effect === "allow" && decision.rules.some((r) => r.startsWith("grant:"))) {
        own =
          (await this.findCurrent(env, key)) ??
          (discriminator?.startsWith("nonce") === true
            ? null
            : await this.findEdited(env, key.slice(0, key.length - frozen.digest.length), action));
        if (own) decision = this.evaluation.evaluateWith(env, action, { ...facts, grants: [] }, options);
      }
      await this.ctx.receipt(env, decisionEntry(action, frozen, decision, "authorize"), true);
      if (decision.effect === "deny")
        return this.evaluation.refuse(
          action,
          decision,
          decision.reason.includes(HISTORY_UNAVAILABLE) ? HISTORY_UNAVAILABLE : undefined,
          this.evaluation.refusalMessage(null, decision, "denied"),
        );
      if (decision.effect === "allow") {
        if (options.consume === false)
          return new Authorization({
            status: "allowed",
            action,
            args: frozen.args,
            decision,
            approval: null,
            message: "",
          });
        const reserved = await this.executions.reserve(env, action, decision);
        if (reserved === "exceeded") return this.retryOverLimit(env, action0, options, started);
        const put = await this.executions.putExecution(
          env,
          options.executionKey,
          action,
          frozen.digest,
          decision,
          null,
          reserved,
          options.toolCallId,
          options.explicitKey === true,
        );
        if (!put.created) {
          await this.executions.releaseAll(env, reserved.ids);
          return this.executions.reenter(env, put.execution, action, frozen);
        }
        return this.executions.granted(env, put.execution, action, frozen.args, decision, null);
      }
      // 3. Ask: find or create the approval for this exact action.
      if (!options.wait && action.call_id === undefined && options.key === undefined) {
        throw new HitlError(
          "hitl.key_required",
          "Suspend mode needs a call_id on the action or a caller key; the gate refuses to guess",
        );
      }
      let approval = own ?? (await this.findCurrent(env, key));
      const tp = approval?.trace?.traceparent;
      if (typeof tp === "string") options.span?.link(tp);
      if (!approval && options.create === false && discriminator?.startsWith("nonce") !== true)
        approval = await this.findEdited(env, key.slice(0, key.length - frozen.digest.length), action);
      if (!approval && options.create === false) {
        return this.evaluation.refuse(
          action,
          decision,
          "hitl.not_approved",
          "Not approved: no approval exists for this exact action (were the args changed after approval?)",
        );
      }
      if (!approval) {
        const redactKey = await this.ctx.redaction.keyFor(env.store, action.tenant);
        const created = await this.ctx.io(() =>
          env.store.createOrGet(this.approvals.newApproval(env, action, frozen, decision, key, options, redactKey)),
        );
        approval = created.approval;
        if (created.created) {
          await this.ctx.receipt(env, approvalEntry("approval_requested", approval), true);
          approval = await this.approvals.solicit(env, approval, options.wait, options.signal);
        }
      }
      return await this.executions.settleApproval(env, approval, action, frozen, options, started, 0);
    } catch (e) {
      if (e instanceof StoreFailure) {
        this.ctx.reportError(
          new HitlError("hitl.store_unavailable", "The approval store is unavailable", { cause: e.cause }),
        );
        const d = refusal(digest0, "The approval store is unavailable", action.risk ?? 0);
        return this.evaluation.refuse(action, d, "hitl.store_unavailable", d.reason);
      }
      if (e instanceof ReceiptFailure) {
        const d = refusal(digest0, "The audit receipt could not be written", action.risk ?? 0);
        return this.evaluation.refuse(action, d, "hitl.receipt_failed", d.reason);
      }
      throw e;
    }
  }

  private async retryOverLimit(
    env: Env,
    action0: Action,
    options: CallOptions,
    started: number,
  ): Promise<Authorization> {
    const tries = (options.limitTries ?? 0) + 1;
    if (tries > 3) {
      const d = refusal(env.policy.digest, "Limit usage changed while authorizing; try again", action0.risk ?? 0);
      return this.evaluation.refuse(action0, d, "hitl.limit_contention", d.reason);
    }
    return this.authorizeInner(env, { ...action0 }, { ...options, limitTries: tries }, started);
  }

  /** Follow `superseded_by` from the approval stored under `key`. */
  private async findCurrent(env: Env, key: string): Promise<Approval | null> {
    let a = await this.ctx.io(() => env.store.findByKey(key));
    for (let i = 0; a?.superseded_by && i < 32; i++) {
      const next: string = a.superseded_by;
      a = await this.ctx.io(() => env.store.get(next));
    }
    return a ? this.approvals.load(env, a.id) : null;
  }

  /**
   * Redeem with an approver's edited args: the approval of the same call (`<key prefix>`) whose `granted_digest` is
   * the digest of these args. Nothing matching: null (the caller refuses; nothing is created).
   */
  private async findEdited(env: Env, prefix: string, action: Action): Promise<Approval | null> {
    const find = env.store.findByKeyPrefix;
    if (!find) return null;
    const candidates = await this.ctx.io(() => find.call(env.store, prefix, 16));
    for (const c of candidates) {
      const current = await this.findCurrent(env, c.idempotency_key);
      if (!current?.granted_digest) continue;
      let presented: string;
      try {
        presented = this.evaluation.digestFor(action, current);
      } catch {
        continue;
      }
      if (presented === current.granted_digest) return current;
    }
    return null;
  }

  /**
   * Consume an approved approval by id, from any process that has the id (not the original call): load it (another
   * tenant's id is not found), require approved, re-evaluate the current policy on the approved args, reserve limits
   * and record the execution under `executionKey`. Re-entrant like any consume: the same key and approval return the
   * same grant; another key on a consumed approval is `hitl.already_used`; a bound approval takes only its key.
   */
  async consumeById(
    approvalId: string,
    options: { executionKey: string; tenant?: string | null; args?: unknown },
  ): Promise<Authorization> {
    if (typeof options?.executionKey !== "string" || options.executionKey.length === 0 || badKey(options.executionKey))
      throw new HitlError("hitl.key_required", "consume(approvalId) needs an executionKey (without U+001F)");
    const tenant = options.tenant ?? this.ctx.options.tenant ?? null;
    const env = await this.ctx.envFor(tenant);
    const started = env.clock.now();
    const approval = await this.approvals.load(env, approvalId);
    if (!approval || (approval.tenant ?? null) !== tenant)
      throw new HitlError("hitl.not_found", `No approval ${approvalId}`);
    // The stored args are the approved ones unless redaction changed them; then the caller passes them, and the digest
    // check below proves they are the approved args.
    const args = approval.granted_args ?? (approval.redacted === true ? options.args : approval.action.args);
    if (args === undefined)
      throw new HitlError(
        "hitl.args_required",
        "The stored args of this approval are redacted: pass the args to execute (they must digest to the approved ones)",
      );
    const action: Action = { ...approval.action, args };
    const frozen = this.evaluation.freeze(env, action, approval.nonce);
    const key = storedKey(options.executionKey, tenant);
    const call: CallOptions = {
      wait: false,
      consume: true,
      executionKey: key,
      // The bound call-id key (consume by id with the approval's bound_execution_key) stays leased.
      explicitKey: !isCallIdKey(key),
      ...(tenant !== null ? { tenant } : {}),
    };
    try {
      const existing = await this.ctx.io(() => env.store.getExecution(key));
      if (existing) return await this.executions.reenter(env, existing, frozen.action, frozen);
      return await this.executions.settleApproval(env, approval, frozen.action, frozen, call, started, 0);
    } catch (e) {
      if (e instanceof StoreFailure)
        throw new HitlError("hitl.store_unavailable", "The approval store is unavailable", { cause: e.cause });
      throw e;
    }
  }
}
