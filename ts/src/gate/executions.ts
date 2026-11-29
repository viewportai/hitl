/**
 * The execution ledger: settling a decided approval into a consume, execution records and re-entry, leases and keep-alive, limit reservations, settle,
 * invariant history (write-ahead entries, taints), sweep, and the operator remedies for history. Depends on Approvals,
 * Evaluation and the context.
 */

import { emit, isoTimestamp, newId, parseDuration } from "@viewportai/core";
import { Authorization } from "../authorization.js";
import { EDIT_TOUCHES_REDACTED, hasRedactionMarker } from "../channel/hidden.js";
import { HitlError } from "../errors.js";
import {
  appendHistoryEvent,
  DEFAULT_HISTORY_MAX_ENTRIES,
  type HistoryOptions,
  historyFor,
  reserveInvariants,
} from "../invariants/runtime.js";
import { Decision, limitAmount, ruleScopeMatches } from "../policy/evaluate.js";
import { operatorActionEntry, type ReceiptEntry } from "../receipts/chain.js";
import { type Execution, type HeldReservation, type HitlStore, isConflict } from "../store/types.js";
import { type Action, type Approval, type AuthorizationStatus, type Requirement, requirementRules } from "../types.js";
import { sleepOn } from "../util.js";
import type { Approvals } from "./approvals.js";
import type { CallOptions, GateContext } from "./context.js";
import type { Evaluation } from "./evaluation.js";
import {
  badKey,
  callerKey,
  type Env,
  errorType,
  type Frozen,
  isCallIdKey,
  MAX_CAS_RETRIES,
  StoreFailure,
  storedKey,
} from "./internals.js";
import { actionFields, approvalEntry, decisionEntry } from "./receipts.js";

/** Re-entrant only when the host passed the key; a call-id key never is, whatever an older record says. */
const reentrantKey = (e: Execution): boolean => e.reentrant === true && !isCallIdKey(e.key);

export class Executions {
  private readonly ctx: GateContext;
  private readonly evaluation: Evaluation;
  private readonly approvals: Approvals;
  constructor(ctx: GateContext, evaluation: Evaluation, approvals: Approvals) {
    this.ctx = ctx;
    this.evaluation = evaluation;
    this.approvals = approvals;
  }

  /**
   * Clear a history taint: an operator confirms the scope's history may be trusted again. Recorded as an
   * `operator_action` receipt (`history.clear_taint`) on the scope's tenant chain.
   */
  async clearHistoryTaint(scope: string, options: { by: string }): Promise<void> {
    const env = this.ctx.env();
    this.ctx.taintedScopes.delete(scope);
    await env.store.clearTaint?.(scope);
    const tenant = scope.slice(0, scope.indexOf("|"));
    await env.receipts?.append(
      operatorActionEntry({
        action: "history.clear_taint",
        target: scope,
        by: options.by,
        ...(tenant && tenant !== "-" ? { tenant } : {}),
      }),
    );
  }

  /**
   * Operator remedy for write-ahead history that stays pending (an execution whose settle never finalized it, or an
   * orphan whose execution record was never written): finalize its entries as `ok: false, abandoned: true` and write
   * an `operator_action` receipt (`history.clear_pending`). Until then pending entries stay conservative. Scopes come
   * from the execution record, or `scopes` for an orphan. Returns how many entries changed.
   */
  async clearPendingHistory(
    executionKey: string,
    options: { by: string; tenant?: string | null; scopes?: readonly string[] },
  ): Promise<number> {
    const env = this.ctx.env();
    const stored = storedKey(executionKey, options.tenant ?? null);
    const exec = await env.store.getExecution(stored);
    if (exec && (exec.action.tenant ?? null) !== (options.tenant ?? null))
      throw new HitlError("hitl.unknown_execution", `No execution ${executionKey}`);
    const scopes = options.scopes ?? exec?.history?.scopes;
    if (!scopes) throw new HitlError("hitl.unknown_execution", `No execution ${executionKey}; pass its scopes`);
    // Explicit scopes carry the tenant prefix (`<tenant>|<kind>:<id>`); they must be the caller's tenant.
    const prefix = `${exec ? (exec.action.tenant ?? "-") : (options.tenant ?? "-")}|`;
    const foreign = scopes.filter(
      (sc) => !sc.startsWith(prefix) || !/^(thread|session|actor|tenant):/.test(sc.slice(prefix.length)),
    );
    if (foreign.length > 0)
      throw new HitlError(
        "hitl.tenant_mismatch",
        `Scopes outside tenant ${prefix.slice(0, -1)}: ${foreign.join(", ")}`,
      );
    if (!env.store.updateHistory)
      throw new HitlError("hitl.store_unsupported", `store "${env.store.name}" cannot update history`);
    let changed = 0;
    for (const scope of scopes) {
      const id = `wal:${stored}:${scope}`;
      const entry = (await env.store.readHistory(scope)).find((e) => e.id === id);
      if (entry?.event.pending !== true) continue;
      const { pending: _p, ...event } = entry.event;
      if (await env.store.updateHistory(id, { ...event, ok: false, abandoned: true })) changed++;
    }
    // The receipt goes to the execution's tenant chain.
    const tenant = exec ? (exec.action.tenant ?? undefined) : (options.tenant ?? undefined);
    await env.receipts?.append(
      operatorActionEntry({
        action: "history.clear_pending",
        target: executionKey,
        by: options.by,
        ...(tenant ? { tenant } : {}),
      }),
    );
    return changed;
  }

  /**
   * Consume, the last check before the side effect: (1) the args about to run digest to the approved
   * action, (2) the current policy re-evaluated with fresh facts still grants it, (3) limits are reserved, (4)
   * `consumed_at` is set with compare-and-set. A stale approval past `use_by` is asked again.
   */
  async consume(
    env: Env,
    approval: Approval,
    action: Action,
    frozen: Frozen,
    options: CallOptions,
    started: number,
    depth: number,
  ): Promise<Authorization> {
    const pending = this.ctx.inflight.get(approval.id);
    if (pending) await Promise.all([...pending]);
    const now = env.clock.now();
    const decisionOf = () => this.approvals.decisionFromRecord(approval);
    if (approval.consumed_at !== null) {
      return this.evaluation.refuse(
        action,
        decisionOf(),
        "hitl.already_used",
        "This approval was already used",
        approval,
      );
    }
    // A bound approval is consumed only under its execution key.
    const bound = approval.bound_execution_key;
    if (typeof bound === "string" && callerKey(options.executionKey ?? "") !== bound) {
      return this.evaluation.refuse(
        action,
        decisionOf(),
        "hitl.execution_key_mismatch",
        "This approval can only be used under the execution key it was bound to",
        approval,
      );
    }
    // Defense in depth: granted args holding a redaction marker never run (the review path refuses them first).
    if (hasRedactionMarker(approval.granted_args))
      return this.evaluation.refuse(
        action,
        decisionOf(),
        EDIT_TOUCHES_REDACTED.code,
        EDIT_TOUCHES_REDACTED.message,
        approval,
      );
    if (approval.use_by !== null && now > Date.parse(approval.use_by)) {
      if (depth > 2)
        return this.evaluation.refuse(
          action,
          decisionOf(),
          "hitl.approval_stale",
          "The approval was not used in time",
          approval,
          "expired",
        );
      const fresh = this.approvals.newApproval(
        env,
        action,
        frozen,
        this.evaluation.evaluateWith(env, action, await this.evaluation.facts(env, action, frozen), options),
        `${approval.idempotency_key}~${approval.id}`,
        // The re-asked approval keeps the binding of the one it replaces.
        typeof approval.bound_execution_key === "string"
          ? { ...options, bindExecutionKey: approval.bound_execution_key }
          : options,
        await this.ctx.redaction.keyFor(env.store, action.tenant),
      );
      const created = await this.ctx.io(() => env.store.createOrGet(fresh));
      const sup = await this.ctx.io(() =>
        env.store.update(
          { ...approval, version: approval.version + 1, superseded_by: created.approval.id },
          approval.version,
        ),
      );
      if (isConflict(sup)) this.ctx.log("debug", "superseding raced; continuing with the new approval");
      let next = created.approval;
      if (created.created) {
        await this.ctx.receipt(env, approvalEntry("approval_requested", next), true);
        next = await this.approvals.solicit(env, next, options.wait, options.signal);
      }
      return this.settleApproval(env, next, action, frozen, options, started, depth + 1);
    }
    // 1. The action presented now must be the approved one.
    let presented: string;
    try {
      presented = this.evaluation.digestFor(action, approval);
    } catch {
      presented = "";
    }
    if (presented !== approval.action_digest && presented !== approval.granted_digest) {
      return this.evaluation.refuse(
        action,
        decisionOf(),
        "hitl.digest_mismatch",
        "The action differs from what was approved",
        approval,
      );
    }
    const runArgs = approval.granted_args ?? frozen.args;
    const runAction: Action = { ...action, args: runArgs };
    // 2. Re-evaluate the current policy on what will run.
    const fresh = this.evaluation.evaluateWith(
      env,
      runAction,
      await this.evaluation.facts(
        env,
        runAction,
        this.evaluation.freeze(env, runAction, approval.nonce),
        "approved",
        options.toolCallId,
      ),
      options,
    );
    await this.ctx.receipt(
      env,
      { ...decisionEntry(runAction, null, fresh, "consume"), approval_id: approval.id },
      true,
    );
    if (fresh.effect === "deny") {
      return this.evaluation.refuse(
        runAction,
        fresh,
        "hitl.policy_changed",
        this.evaluation.refusalMessage(null, fresh, "denied"),
        approval,
      );
    }
    if (fresh.effect === "ask") {
      const pairs = (r: Requirement) => requirementRules(r).map((rule) => `${rule}\u0000${r.approver}`);
      const have = new Set(approval.requirements.flatMap(pairs));
      const added = fresh.requirements.filter((r) => pairs(r).some((p) => !have.has(p)));
      if (added.length > 0) {
        if (depth > 2)
          return this.evaluation.refuse(
            runAction,
            fresh,
            "hitl.policy_changed",
            "The policy keeps changing; not approved",
            approval,
          );
        const reopened = await this.reopen(env, approval, added);
        const solicited = await this.approvals.solicit(env, reopened, options.wait, options.signal);
        return this.settleApproval(env, solicited, action, frozen, options, started, depth + 1);
      }
    }
    // 3. Reserve limits. Limits that triggered this ask were approved by a human: record without checking.
    const limited = new Set([
      ...fresh.limited,
      ...approval.decision.rules,
      ...approval.requirements.filter((r) => r.satisfied).flatMap(requirementRules),
    ]);
    const reserved = await this.reserve(env, runAction, fresh, limited);
    if (reserved === "exceeded") {
      if (depth > 2)
        return this.evaluation.refuse(
          runAction,
          fresh,
          "hitl.limit_contention",
          "Limit usage changed while authorizing",
          approval,
        );
      const latest = (await this.approvals.load(env, approval.id)) ?? approval;
      return this.consume(env, latest, action, frozen, options, started, depth + 1);
    }
    // 4. Single use. The execution is recorded first, so a crash before the approval is marked used is recovered by
    // a re-entry under the same key (which then marks it).
    const put = await this.putExecution(
      env,
      options.executionKey,
      runAction,
      frozen.digest,
      this.approvals.decisionFromRecord(approval),
      approval.id,
      reserved,
      options.toolCallId,
      options.explicitKey === true,
    );
    if (!put.created) {
      await this.releaseAll(env, reserved.ids);
      return this.reenter(env, put.execution, action, frozen);
    }
    const marked = await this.markUsed(env, approval, put.execution.key);
    if (marked === null) {
      await this.ctx.io(() => env.store.deleteExecution(put.execution.key));
      await this.releaseAll(env, reserved.ids);
      return this.evaluation.refuse(
        action,
        decisionOf(),
        "hitl.already_used",
        "This approval was already used",
        approval,
      );
    }
    return this.granted(env, put.execution, runAction, runArgs, this.approvals.decisionFromRecord(marked), marked);
  }

  /** CAS `consumed_at` (and the execution key that used it). Null when another execution already used it. */
  private async markUsed(env: Env, approval: Approval, stored: string): Promise<Approval | null> {
    const key = callerKey(stored);
    let current = approval;
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      if (current.consumed_at !== null) return current.execution_key === key ? current : null;
      if (current.status !== "approved") return null;
      const next = {
        ...current,
        version: current.version + 1,
        consumed_at: isoTimestamp(env.clock.now()),
        execution_key: key,
      };
      const out = await this.ctx.io(() => env.store.update(next, current.version));
      if (!isConflict(out)) return out;
      if (!out.current) return null;
      current = out.current;
    }
    throw new StoreFailure(new Error("too much contention consuming the approval"));
  }

  async putExecution(
    env: Env,
    key: string | undefined,
    action: Action,
    digest: string,
    decision: Decision,
    approvalId: string | null,
    reservations: { ids: readonly string[]; held: readonly HeldReservation[] },
    toolCallId?: string,
    reentrant0 = false,
  ): Promise<{ execution: Execution; created: boolean }> {
    // A key derived from a call id comes from the client: always leased, never re-entrant, on every path.
    const reentrant = reentrant0 && !(key !== undefined && isCallIdKey(key));
    const fields = actionFields(action, null);
    const execution: Execution = {
      key: key ?? this.ctx.ids.next("exe"),
      approval_id: approvalId,
      action_digest: digest,
      reservations: [...reservations.ids],
      held: [...reservations.held],
      status: "consumed",
      consumed_at: isoTimestamp(env.clock.now()),
      owner: newId("own"),
      lease_until: env.clock.now() + this.ctx.executionLeaseMs,
      reentrant,
      decision: {
        effect: decision.effect,
        rules: [...decision.rules],
        reason: decision.reason,
        risk: decision.risk,
        policy_digest: decision.policy_digest,
      },
      action: {
        ...(fields.action as Execution["action"]),
        ...(fields.tenant !== undefined ? { tenant: fields.tenant } : {}),
      },
      history: historyFor(env.policy.invariants, action, toolCallId),
    };
    // Write-ahead history while the store is up: a pending entry per scope, finalized at settle. Written before
    // the execution record, which remembers whether it landed (wal); if not, settle appends instead (and a lost
    // append taints the scope).
    if (execution.history && env.policy.invariants.length > 0) {
      const h = execution.history;
      let landed = true;
      for (const scope of h.scopes) {
        try {
          await env.store.appendHistory(
            {
              id: `wal:${execution.key}:${scope}`,
              scope,
              at: env.clock.now(),
              event: { ...h.event, pending: true, execution_key: callerKey(execution.key) },
            },
            {
              now: env.clock.now(),
              maxEntries: this.ctx.options.invariants?.maxEntries ?? DEFAULT_HISTORY_MAX_ENTRIES,
              retentionMs: this.ctx.options.invariants?.retention
                ? parseDuration(this.ctx.options.invariants.retention)
                : null,
            },
          );
        } catch (e) {
          landed = false;
          this.ctx.log("warn", "write-ahead history failed; it is appended at settle", { error: errorType(e) });
          break;
        }
      }
      if (landed) execution.wal = true;
    }
    let put: { execution: Execution; created: boolean };
    try {
      put = await env.store.putExecution(execution, { leaseMs: this.ctx.executionLeaseMs });
    } catch (e) {
      await this.releaseAll(env, reservations.ids);
      throw new StoreFailure(e);
    }
    // Reservations of a consumed execution do not expire while it is unsettled.
    if (put.created && env.store.hold) {
      for (const id of reservations.ids) {
        try {
          await env.store.hold(id);
        } catch (e) {
          this.ctx.log("warn", "could not hold a reservation; settle and sweep still commit it", {
            error: errorType(e),
          });
        }
      }
    }
    return put;
  }

  /** A consume under an existing execution key: the same grant, no new reservations, no single-use re-check. */
  async reenter(env: Env, execution0: Execution, action: Action, frozen: Frozen): Promise<Authorization> {
    let execution = execution0;
    const decision = new Decision(
      {
        effect: execution.decision.effect,
        rules: execution.decision.rules,
        reason: execution.decision.reason ?? "",
        risk: execution.decision.risk,
        requirements: [],
        policy_digest: execution.decision.policy_digest,
        limited: [],
        edits: false,
        timeout_ms: null,
        on_timeout: "deny",
      },
      [],
    );
    if (execution.action_digest !== frozen.digest || (execution.action.tenant ?? null) !== (action.tenant ?? null)) {
      return this.evaluation.refuse(
        action,
        decision,
        "hitl.execution_key_mismatch",
        "This execution key was used for a different action",
      );
    }
    // A settled execution already ran: re-granting it would turn a replay into a second side effect.
    if (execution.status === "settled") {
      return this.evaluation.refuse(
        action,
        decision,
        "hitl.already_used",
        execution.approval_id ? "This approval was already used" : "This execution already ran and was settled",
      );
    }
    // A key the gate derived is held by one caller at a time. While its lease is live a second consume is refused
    // (retryable); after the lease, the next consume takes it over by compare-and-set (exactly one wins).
    if (!reentrantKey(execution)) {
      // The store decides whether the lease ran out (on its own clock where it has one).
      const take = env.store.takeoverExecution;
      const taken = take
        ? await this.ctx.io(() =>
            take.call(env.store, execution.key, execution.owner ?? null, newId("own"), this.ctx.executionLeaseMs, {
              now: env.clock.now(),
              expired: true,
            }),
          )
        : null;
      if (!taken)
        return this.evaluation.refuse(
          action,
          decision,
          "hitl.execution_in_progress",
          "This call is already executing elsewhere; retry after it settles",
        );
      execution = taken;
    }
    if (execution.approval_id === null) return this.granted(env, execution, action, frozen.args, decision, null);
    const approval = await this.ctx.io(() => env.store.get(execution.approval_id as string));
    const marked = approval ? await this.markUsed(env, approval, execution.key) : null;
    if (!marked) {
      if (execution.status === "consumed") {
        await this.ctx.io(() => env.store.deleteExecution(execution.key));
        await this.releaseAll(env, execution.reservations);
      }
      return this.evaluation.refuse(action, decision, "hitl.already_used", "This approval was already used", approval);
    }
    return this.granted(
      env,
      execution,
      action,
      marked.granted_args ?? frozen.args,
      this.approvals.decisionFromRecord(marked),
      marked,
    );
  }

  /** New requirements appeared at consume: back to pending until they are met (an edit never inherits approval). */
  private async reopen(env: Env, approval: Approval, added: readonly Requirement[]): Promise<Approval> {
    let a = approval;
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      const next: Approval = {
        ...a,
        status: "pending",
        version: a.version + 1,
        requirements: [...a.requirements, ...added.map((r) => ({ ...r, satisfied: false }))],
        decided_at: null,
        decided_by: null,
        use_by: null,
        expires_at: isoTimestamp(env.clock.now() + this.approvals.useByMs(a)),
      };
      const out = await this.ctx.io(() => env.store.update(next, a.version));
      if (!isConflict(out)) return out;
      if (!out.current) throw new StoreFailure(new Error("approval disappeared"));
      a = out.current;
    }
    throw new StoreFailure(new Error("too much contention reopening the approval"));
  }

  /** Reserve every limit whose rule matches. Returns reservation ids, or `exceeded` after releasing them. */
  async reserve(
    env: Env,
    action: Action,
    decision: Decision,
    approvedLimits: ReadonlySet<string> = new Set(),
  ): Promise<{ ids: string[]; held: HeldReservation[] } | "exceeded"> {
    const ids: string[] = [];
    const held: HeldReservation[] = [];
    const now = env.clock.now();
    for (const rule of env.policy.rules) {
      if (!rule.limit || !ruleScopeMatches(rule, action)) continue;
      const amount = limitAmount(rule, action) ?? 0;
      const unchecked = rule.effect === "allow" || decision.limited.includes(rule.id) || approvedLimits.has(rule.id);
      const limit = rule.limit;
      let r: Awaited<ReturnType<HitlStore["reserve"]>>;
      try {
        r = await env.store.reserve({
          key: this.evaluation.limitKey(rule, action),
          amount,
          max: unchecked ? Number.POSITIVE_INFINITY : limit.max,
          windowMs: limit.perMs,
          ttlMs: this.ctx.reservationTtlMs,
          now,
        });
      } catch (e) {
        await this.releaseAll(env, ids);
        throw new StoreFailure(e);
      }
      if (!r.ok) {
        await this.releaseAll(env, ids);
        return "exceeded";
      }
      ids.push(r.id);
      held.push({ id: r.id, key: this.evaluation.limitKey(rule, action), amount, at: now });
    }
    if (env.policy.invariants.length > 0) {
      let inv: { ids: string[]; exceeded: boolean; held: HeldReservation[] };
      try {
        inv = await reserveInvariants(
          env.store,
          env.policy.invariants,
          action,
          now,
          this.ctx.reservationTtlMs,
          approvedLimits,
        );
      } catch (e) {
        await this.releaseAll(env, ids);
        throw new StoreFailure(e);
      }
      ids.push(...inv.ids);
      held.push(...inv.held);
      if (inv.exceeded) {
        await this.releaseAll(env, ids);
        return "exceeded";
      }
    }
    return { ids, held };
  }

  /** Append invariant history; a failure is reported, never thrown (the outcome already happened). */
  /**
   * Append invariant history. The outcome already happened, so a failure never changes it: the first attempt is
   * inline, then retries run in the background with backoff on the clock, and a final failure is reported as
   * `hitl.history_lost` to onError and to the event sink (later invariant checks may not see this event).
   */
  async remember(
    env: Env,
    enabled: boolean,
    write: (options: HistoryOptions) => Promise<void>,
    about: { tool: string; call_id?: string; scopes: readonly string[] },
  ): Promise<void> {
    if (!enabled) return;
    const opts = {
      maxEntries: this.ctx.options.invariants?.maxEntries ?? DEFAULT_HISTORY_MAX_ENTRIES,
      retentionMs: this.ctx.options.invariants?.retention ? parseDuration(this.ctx.options.invariants.retention) : null,
    };
    try {
      await write(opts);
      return;
    } catch (e) {
      this.ctx.log("warn", "invariant history could not be written; retrying", { error: errorType(e) });
    }
    this.ctx.track(
      (async () => {
        let delay = 100;
        let last: unknown;
        for (let attempt = 2; attempt <= 4; attempt++) {
          await sleepOn(env.clock, delay).catch(() => undefined);
          delay *= 2;
          try {
            await write(opts);
            return;
          } catch (e) {
            last = e;
          }
        }
        // The scopes it was for are tainted, so their invariants deny until an operator clears them.
        for (const scope of about.scopes) this.ctx.taintedScopes.add(scope);
        // The taint must reach the store for other processes; the same outage may block it, so retry with
        // backoff on the clock (1 s doubling to 60 s, 12 attempts) until it lands.
        if (env.store.taint) {
          const taint = env.store.taint.bind(env.store);
          this.ctx.track(
            (async () => {
              let wait = 1000;
              for (let attempt = 0; attempt < 12; attempt++) {
                try {
                  for (const scope of about.scopes) await taint(scope, "hitl.history_lost");
                  return;
                } catch (e) {
                  this.ctx.log("warn", "could not record a history taint in the store; retrying", {
                    error: errorType(e),
                  });
                }
                await sleepOn(env.clock, wait).catch(() => undefined);
                wait = Math.min(wait * 2, 60_000);
              }
            })(),
          );
        }
        this.ctx.reportError(
          new HitlError("hitl.history_lost", "Invariant history for an action was lost after retries", {
            cause: last,
            details: {
              tool: about.tool,
              ...(about.call_id ? { call_id: about.call_id } : {}),
              scopes: [...about.scopes],
            },
          }),
        );
        try {
          const event = {
            type: "hitl.history_lost",
            tool_name: about.tool,
            ...(about.call_id ? { call_id: about.call_id } : {}),
          };
          emit(
            event as unknown as Parameters<typeof emit>[0],
            this.ctx.options.sink ? { sink: this.ctx.options.sink } : {},
          );
        } catch {
          // a broken sink never changes an outcome
        }
      })(),
    );
  }

  async releaseAll(env: Env, ids: readonly string[]): Promise<void> {
    for (const id of ids) {
      try {
        await env.store.release(id);
      } catch (e) {
        this.ctx.log("warn", "could not release a limit reservation; it expires on its own", { error: errorType(e) });
      }
    }
  }

  /**
   * Extend a derived key's lease while its owner still holds it: compare-and-set on the owner. Returns false when
   * the lease was lost (taken over, settled or unknown).
   */
  async renew(key: string, options: { owner: string; tenant?: string | null }): Promise<boolean> {
    return this.renewFor(this.ctx.env(), storedKey(key, options.tenant ?? null), options.owner);
  }

  private async renewFor(env: Env, key: string, owner: string): Promise<boolean> {
    return (await this.tryRenew(env, key, owner)) === "renewed";
  }

  /** `lost` is definite (another owner, settled, unknown, or no takeover support); `error` is worth retrying. */
  private async tryRenew(env: Env, key: string, owner: string): Promise<"renewed" | "lost" | "error"> {
    const take = env.store.takeoverExecution;
    if (!take) return "lost";
    try {
      const renewed = await take.call(env.store, key, owner, owner, this.ctx.executionLeaseMs, {
        now: env.clock.now(),
        expired: false,
      });
      return renewed !== null ? "renewed" : "lost";
    } catch (e) {
      this.ctx.log("warn", "could not renew an execution lease; retrying", { error: errorType(e) });
      return "error";
    }
  }

  /**
   * Finalize the execution's write-ahead entries in place. True when every scope's entry was finalized; false when
   * any was missing (it is appended instead). A store error leaves them pending, which stays conservative.
   */
  private async finalizeHistory(env: Env, exec: Execution, ok: boolean): Promise<boolean> {
    const h = exec.history;
    if (!h || !env.store.updateHistory || exec.wal !== true) return false;
    const event = { ...h.event, ok };
    try {
      for (const scope of h.scopes)
        if (!(await env.store.updateHistory(`wal:${exec.key}:${scope}`, event))) return false;
      return true;
    } catch (e) {
      this.ctx.log("warn", "could not finalize write-ahead history; it stays pending (conservative)", {
        error: errorType(e),
      });
      return true;
    }
  }

  /**
   * Renew every `executionLease / 3` on the clock until stopped or the lease is lost (a failed renewal is retried
   * with backoff until the lease would end; only a definite loss or completion stops it). Returns the stop function.
   */
  private keepAlive(env: Env, key: string, owner: string): () => void {
    const stop = new AbortController();
    const every = Math.max(1, Math.floor(this.ctx.executionLeaseMs / 3));
    this.ctx.track(
      (async () => {
        let leaseEnd = env.clock.now() + this.ctx.executionLeaseMs;
        let wait = every;
        let backoff = Math.min(1000, every);
        for (;;) {
          try {
            await sleepOn(env.clock, wait, stop.signal);
          } catch {
            return;
          }
          if (stop.signal.aborted) return;
          const r = await this.tryRenew(env, key, owner);
          if (r === "lost") return;
          if (r === "renewed") {
            leaseEnd = env.clock.now() + this.ctx.executionLeaseMs;
            wait = every;
            backoff = Math.min(1000, every);
            continue;
          }
          const left = leaseEnd - env.clock.now();
          if (left <= 0) return;
          wait = Math.max(1, Math.min(backoff, left));
          backoff = Math.min(backoff * 2, every);
        }
      })(),
    );
    return () => stop.abort();
  }

  granted(
    env: Env,
    execution: Execution,
    action: Action,
    args: unknown,
    decision: Decision,
    approval: Approval | null,
  ): Authorization {
    void env;
    return new Authorization({
      status: approval ? "approved" : "allowed",
      action,
      args,
      decision,
      approval,
      message: "",
      consumed: true,
      executionKey: callerKey(execution.key),
      ...(!reentrantKey(execution) && execution.owner !== undefined
        ? {
            renew: () => this.renewFor(env, execution.key, execution.owner as string),
            keepAlive: () => this.keepAlive(env, execution.key, execution.owner as string),
          }
        : {}),
      settle: async (ok, error) => {
        await this.settleAs(
          execution.key,
          {
            tenant: execution.action.tenant ?? null,
            ...(!reentrantKey(execution) && execution.owner !== undefined ? { owner: execution.owner } : {}),
            ok,
            ...(!ok && error !== undefined ? { errorType: errorType(error) } : {}),
          },
          false,
        );
      },
    });
  }

  /**
   * Settle an execution: commit (ok) or release (failed) its reservations, append invariant history and write
   * the `executed` receipt, exactly once across processes sharing the store. Idempotent: `changed` is false when it
   * was already settled. Unknown key: `HitlError("hitl.unknown_execution")`.
   */
  async settle(
    key: string,
    outcome: { ok: boolean; errorType?: string; tenant?: string | null; owner?: string },
  ): Promise<{ execution: Execution; changed: boolean; reason?: string }> {
    const r = await this.settleAs(storedKey(key, outcome.tenant ?? null), outcome, false);
    return { ...r, execution: { ...r.execution, key: callerKey(r.execution.key) } };
  }

  /**
   * Settle under the owner rule: an execution under a key the gate derived is settled only by its current owner
   * (the Authorization passes it). A non-owner gets `changed: false, reason: "hitl.execution_lost"`, reported to
   * onError, so a stale holder never releases or fails the winner's execution. `system` (sweep) bypasses it.
   */
  private async settleAs(
    key: string,
    outcome: { ok: boolean; errorType?: string; tenant?: string | null; owner?: string },
    system: boolean,
  ): Promise<{ execution: Execution; changed: boolean; reason?: string }> {
    const env = this.ctx.env();
    let out: { execution: Execution; changed: boolean } | null;
    let found: Execution | null;
    // Execution keys are tenant-scoped: another tenant's key is unknown here, never settled.
    try {
      found = await env.store.getExecution(key);
      if (found && (found.action.tenant ?? null) !== (outcome.tenant ?? null))
        throw new HitlError("hitl.unknown_execution", `No execution ${key}`);
    } catch (e) {
      if (e instanceof HitlError) throw e;
      throw new HitlError("hitl.store_unavailable", "The approval store is unavailable", { cause: e });
    }
    const leased = found !== null && !reentrantKey(found) && !system;
    const lost = (execution: Execution) => {
      this.ctx.reportError(
        new HitlError("hitl.execution_lost", `This process no longer holds execution ${key}; its settle is refused`, {
          details: { execution_key: callerKey(key) },
        }),
      );
      return { execution, changed: false, reason: "hitl.execution_lost" };
    };
    if (leased && found?.status === "consumed" && (outcome.owner === undefined || outcome.owner !== found.owner))
      return lost(found);
    try {
      out = await env.store.settleExecution(key, {
        ok: outcome.ok,
        settled_at: isoTimestamp(env.clock.now()),
        ...(outcome.errorType !== undefined ? { error_type: outcome.errorType } : {}),
        ...(leased && outcome.owner !== undefined ? { owner: outcome.owner } : {}),
        ...(system ? { lease_expired_by: env.clock.now() } : {}),
      });
    } catch (e) {
      throw new HitlError("hitl.store_unavailable", "The approval store is unavailable", { cause: e });
    }
    if (!out) throw new HitlError("hitl.unknown_execution", `No execution ${key}`);
    if (!out.changed && leased && out.execution.status === "consumed") return lost(out.execution);
    if (!out.changed) return out;
    const exec = out.execution;
    // An effect that ran (ok), or may have run (sweep of an unsettled execution), counts.
    const commit = outcome.ok || outcome.errorType === "hitl.unsettled";
    for (const id of exec.reservations) {
      try {
        if (commit)
          await env.store.commit(
            id,
            env.clock.now(),
            exec.held?.find((h) => h.id === id),
          );
        else await env.store.release(id);
      } catch (e) {
        this.ctx.log("warn", "limit reservation could not be settled; it expires on its own", { error: errorType(e) });
      }
    }
    if (exec.history && (await this.finalizeHistory(env, exec, outcome.ok))) {
      // finalized in place
    } else if (exec.history) {
      const h = exec.history;
      await this.remember(
        env,
        true,
        (opts) => appendHistoryEvent(env.store, h, outcome.ok, env.clock.now(), this.ctx.ids, opts),
        {
          tool: exec.action.tool,
          ...(exec.action.call_id !== undefined ? { call_id: exec.action.call_id } : {}),
          scopes: h.scopes,
        },
      );
    }
    await this.executedReceipt(env, exec, outcome.ok, outcome.errorType);
    return out;
  }

  /** The `executed` entry cannot fail the call (the side effect happened): retried, then `hitl.receipt_lost`. */
  private async executedReceipt(
    env: Env,
    exec: Execution,
    ok: boolean,
    errorTypeName: string | undefined,
  ): Promise<void> {
    if (!env.receipts) return;
    const { tenant, ...action } = exec.action;
    const entry: ReceiptEntry = {
      kind: "executed",
      action,
      ...(tenant !== undefined ? { tenant } : {}),
      ...(exec.approval_id ? { approval_id: exec.approval_id } : {}),
      execution_key: callerKey(exec.key),
      ok,
      ...(!ok && errorTypeName !== undefined ? { error_type: errorTypeName } : {}),
    };
    try {
      await env.receipts.append(entry, { attempts: 4, backoffMs: 25 });
    } catch (e) {
      this.ctx.reportError(
        new HitlError("hitl.receipt_lost", "The executed receipt could not be written", { cause: e }),
      );
    }
  }

  /** Expire overdue approvals now (lazy expiry makes this optional). Returns how many changed. */
  async sweep(limit = 500): Promise<number> {
    const env = this.ctx.env();
    const due = await env.store.dueForExpiry(isoTimestamp(env.clock.now()), limit);
    let n = 0;
    for (const a of due) {
      const after = await this.approvals.load(env, a.id);
      if (after && after.status !== "pending") n++;
    }
    // Pending approvals delivered to channels with status pull get their missed answers.
    if ([...this.ctx.channelMap.values()].some((c) => c.status) || this.ctx.consoleFromEnv()?.status) {
      const page = await env.store.list({ status: "pending", limit });
      for (const a of page.items) {
        try {
          const after = await this.approvals.pullStatus(env, a);
          if (after && after.status !== "pending") n++;
        } catch (e) {
          this.ctx.log("warn", "status pull during sweep failed", { error: errorType(e), approval_id: a.id });
        }
      }
    }
    // Executions never settled within the reservation TTL are released and recorded as unsettled.
    // Overdue means unsettled past the reservation TTL AND with an expired lease, so an effect whose holder keeps
    // renewing is never recorded unsettled while it runs.
    const stale = await env.store.dueExecutions(isoTimestamp(env.clock.now() - this.ctx.reservationTtlMs), limit, {
      now: env.clock.now(),
    });
    for (const e of stale) {
      const r = await this.settleAs(
        e.key,
        { ok: false, errorType: "hitl.unsettled", tenant: e.action.tenant ?? null },
        true,
      );
      if (r.changed) n++;
    }
    return n;
  }

  /** Turn the stored approval into an Authorization: wait or suspend, then consume when approved. */
  async settleApproval(
    env: Env,
    approval0: Approval,
    action: Action,
    frozen: Frozen,
    options: CallOptions,
    started: number,
    depth: number,
  ): Promise<Authorization> {
    let approval = approval0;
    const decisionOf = (a: Approval) => this.approvals.decisionFromRecord(a);
    if (approval.status === "pending" && options.wait)
      approval = await this.approvals.waitForDecision(env, approval.id, options.signal);
    if (approval.status === "pending") {
      return new Authorization({
        status: "pending",
        action,
        args: frozen.args,
        decision: decisionOf(approval),
        approval,
        message: `Waiting for approval ${approval.id}`,
      });
    }
    if (approval.status !== "approved") {
      const status = approval.status as AuthorizationStatus;
      return this.evaluation.refuse(
        action,
        decisionOf(approval),
        (approval.denied_code as string | undefined) ?? undefined,
        this.evaluation.refusalMessage(approval, decisionOf(approval), status),
        approval,
        status,
      );
    }
    // Defense in depth: granted args holding a redaction marker never run (the review path refuses them first).
    if (hasRedactionMarker(approval.granted_args))
      return this.evaluation.refuse(
        action,
        decisionOf(approval),
        EDIT_TOUCHES_REDACTED.code,
        EDIT_TOUCHES_REDACTED.message,
        approval,
      );
    if (options.consume === false) {
      const args = approval.granted_args ?? frozen.args;
      return new Authorization({
        status: "approved",
        action,
        args,
        decision: decisionOf(approval),
        approval,
        message: "",
      });
    }
    return this.consume(env, approval, action, frozen, options, started, depth);
  }

  /**
   * Read an execution record by key, tenant-checked: another tenant's record reads as null. The idempotent-verify
   * path after settle (a retry or a reconcile asking how a key ended).
   */
  async execution(key: string, options: { tenant?: string | null } = {}): Promise<Execution | null> {
    const tenant = options.tenant ?? this.ctx.options.tenant ?? null;
    if (badKey(key)) return null;
    let exec: Execution | null;
    try {
      exec = await (await this.ctx.envFor(tenant)).store.getExecution(storedKey(key, tenant));
    } catch (e) {
      throw new HitlError("hitl.store_unavailable", "The execution store is unavailable", { cause: e });
    }
    return exec && (exec.action.tenant ?? null) === tenant ? { ...exec, key: callerKey(exec.key) } : null;
  }
}
