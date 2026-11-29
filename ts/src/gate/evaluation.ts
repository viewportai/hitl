/**
 * Policy evaluation: action normalization, risk scoring, freezing, facts (limit usage, grants, invariant history),
 * the pure engine, events and observation, and refusals. Depends only on the context.
 */

import { didYouMean, isoTimestamp } from "@viewportai/core";
import { scopeKeys } from "../approval/grants.js";
import { Authorization } from "../authorization.js";
import { actionDigest, freezeArgs, matchDigest } from "../digest.js";
import { HitlError } from "../errors.js";
import { emitApproval } from "../events.js";
import { loadInvariantFacts, scopeId } from "../invariants/runtime.js";
import { type Decision, type Facts, limitPartition, refusal, ruleScopeMatches } from "../policy/evaluate.js";
import { argPaths } from "../policy/lint.js";
import type { Rule } from "../policy/normalize.js";
import type { Action, Approval, AuthorizationStatus } from "../types.js";
import { isPlainObject, sleepOn } from "../util.js";
import type { GateContext } from "./context.js";
import { type Env, errorType, type Frozen, PolicyUnavailable, StoreFailure, TIMED_OUT } from "./internals.js";
import type { AuthorizeOptions } from "./options.js";
import { schemasOf } from "./redaction.js";

export class Evaluation {
  private readonly ctx: GateContext;
  constructor(ctx: GateContext) {
    this.ctx = ctx;
  }

  // ---------------------------------------------------------------- actions

  normalizeAction(input: Action): Action {
    if (!isPlainObject(input) || typeof input.tool !== "string" || input.tool.length === 0) {
      throw new HitlError("hitl.action_invalid", "an action needs a non-empty `tool` name");
    }
    const context = { ...(this.ctx.options.context ?? {}), ...(input.context ?? {}) };
    const tenant = input.tenant ?? this.ctx.options.tenant;
    return {
      tool: input.tool,
      // `args: null` means no args, like undefined: `{}` in both languages.
      args: input.args === undefined || input.args === null ? {} : input.args,
      ...(input.call_id !== undefined ? { call_id: input.call_id } : {}),
      ...(input.actor !== undefined ? { actor: input.actor } : {}),
      ...(input.resource !== undefined ? { resource: input.resource } : {}),
      ...(tenant !== undefined ? { tenant } : {}),
      ...(Object.keys(context).length > 0 ? { context } : {}),
      ...(input.risk !== undefined ? { risk: input.risk } : {}),
    };
  }

  async score(env: Env, action: Action): Promise<number> {
    const clock = env.clock;
    let total = typeof action.risk === "number" && Number.isFinite(action.risk) ? action.risk : 0;
    const timeoutMs = this.ctx.options.scorerTimeoutMs ?? 1000;
    for (const name of env.policy.risk) {
      const fn = this.ctx.scorerMap.get(name);
      if (!fn) {
        if (!this.ctx.warned.has(name)) {
          this.ctx.warned.add(name);
          this.ctx.log("error", `risk scorer "${name}" is not registered; it scores 100`, { scorer: name });
        }
        total += 100;
        continue;
      }
      const stop = new AbortController();
      try {
        const timedOut = sleepOn(clock, timeoutMs, stop.signal).then(
          () => TIMED_OUT,
          () => TIMED_OUT,
        );
        const v = await Promise.race([Promise.resolve().then(() => fn(action)), timedOut]);
        if (v === TIMED_OUT) throw new Error("scorer timed out");
        total += typeof v === "number" && Number.isFinite(v) ? v : 100;
      } catch (e) {
        this.ctx.log("warn", `risk scorer "${name}" failed; it scores 100`, { scorer: name, error: errorType(e) });
        total += 100;
      } finally {
        stop.abort();
      }
    }
    return Math.max(0, Math.min(100, Math.round(total)));
  }

  freeze(env: Env, action: Action, discriminator: string | null): Frozen {
    const f = freezeArgs(action.args);
    const boundPaths = env.policy.boundPaths;
    const frozenAction = { ...action, args: f.args };
    return {
      action: frozenAction,
      args: f.args,
      argsDigest: f.digest,
      digest: actionDigest(frozenAction, f.digest, boundPaths, discriminator ?? undefined),
      nonce: discriminator,
      boundPaths,
    };
  }

  /** Recompute an action digest the way an approval bound it. */
  digestFor(action: Action, approval: Pick<Approval, "bound_paths" | "nonce">): string {
    const f = freezeArgs(action.args);
    return actionDigest({ ...action, args: f.args }, f.digest, approval.bound_paths, approval.nonce ?? undefined);
  }

  limitKey(rule: Rule, action: Action): string {
    return `${action.tenant ?? "-"}|${rule.id}|${limitPartition(rule, action)}`;
  }

  async facts(env: Env, action: Action, frozen: Frozen, self?: "approved", toolCallId?: string): Promise<Facts> {
    const now = env.clock.now();
    const invariants = env.policy.invariants;
    const invariantFacts =
      invariants.length === 0
        ? undefined
        : {
            ...(await this.ctx.io(async () => {
              const loaded = await loadInvariantFacts(env.store, invariants, action, now);
              const local = [...new Set(invariants.map((i) => i.scope))].filter((k) => {
                const id = scopeId(k, action);
                return id !== null && this.ctx.taintedScopes.has(id);
              });
              const tainted = [...new Set([...(loaded.tainted ?? []), ...local])];
              return tainted.length > 0 ? { ...loaded, tainted } : loaded;
            })),
            ownOutcomes: this.ctx.options.invariants?.ownApprovals ?? true,
            ...(self ? { self } : {}),
            ...(toolCallId !== undefined ? { toolCallId } : {}),
          };
    const usage: Record<string, number> = {};
    for (const rule of env.policy.rules) {
      if (!rule.limit || !ruleScopeMatches(rule, action)) continue;
      const limit = rule.limit;
      usage[rule.id] = await this.ctx.io(() => env.store.usage(this.limitKey(rule, action), limit.perMs, now));
    }
    const keys = scopeKeys(action);
    const grants =
      keys.length === 0
        ? []
        : await this.ctx.io(() =>
            env.store.findGrants({
              tenant: action.tenant ?? null,
              scopeKeys: keys,
              tool: action.tool,
              nowIso: isoTimestamp(now),
            }),
          );
    return {
      usage,
      grants,
      actionDigest: matchDigest(action, frozen.argsDigest, frozen.boundPaths),
      ...(invariantFacts ? { invariants: invariantFacts } : {}),
    };
  }

  evaluateWith(env: Env, action: Action, facts: Facts, schemas: AuthorizeOptions = {}): Decision {
    return env.policy.evaluate(action, facts, {
      defaultTimeoutMs: this.ctx.defaultTimeoutMs,
      masked: this.ctx.redaction.masked(action, schemasOf(schemas), env.policy.secretPaths(action.tool)) ?? null,
    });
  }

  /** Policy only: loads facts (limit usage, grants), then runs the pure engine. Store failures deny. */
  async evaluate(input: Action): Promise<Decision> {
    const action = this.normalizeAction(input);
    let env: Env;
    try {
      env = await this.ctx.envFor(action.tenant ?? null);
    } catch (e) {
      if (!(e instanceof PolicyUnavailable)) throw e;
      return refusal("", this.ctx.policyUnavailable(e).message, 0);
    }
    action.risk = await this.score(env, action);
    let frozen: Frozen;
    try {
      frozen = this.freeze(env, action, null);
    } catch (e) {
      return refusal(env.policy.digest, `Invalid args: ${(e as Error).message}`, action.risk);
    }
    try {
      return this.evaluateWith(env, frozen.action, await this.facts(env, frozen.action, frozen));
    } catch (e) {
      if (e instanceof StoreFailure)
        return refusal(env.policy.digest, "The approval store is unavailable", action.risk);
      throw e;
    }
  }

  /** One event per gated action at its outcome; the execution point owns it when a hook only checked. */
  emit(auth: Authorization, options: AuthorizeOptions): void {
    const approval = auth.approval;
    const waitMs = approval?.decided_at
      ? Math.max(0, Date.parse(approval.decided_at) - Date.parse(approval.requested_at))
      : undefined;
    try {
      emitApproval({
        tool: auth.action.tool,
        ...(auth.action.call_id !== undefined ? { callId: auth.action.call_id } : {}),
        ...(auth.action.tenant !== undefined ? { tenant: auth.action.tenant } : {}),
        ...(options.toolCallId !== undefined ? { toolCallId: options.toolCallId } : {}),
        status: auth.status,
        decision: auth.decision,
        approval,
        ...(approval && waitMs !== undefined ? { waitMs } : {}),
        ...((options.sink ?? this.ctx.options.sink) ? { sink: options.sink ?? this.ctx.options.sink } : {}),
      });
    } catch (e) {
      this.ctx.log("warn", "an event sink threw", { error: errorType(e) });
    }
  }

  observe(env: Env, auth: Authorization, options: AuthorizeOptions, started: number): void {
    if (auth.status === "pending") {
      // One pending event per approval at suspension; the terminal event carries the same approval_id.
      const id = auth.approval?.id;
      if (id === undefined || this.ctx.observed.has(`pending\u0000${id}`)) return;
      this.ctx.observed.add(`pending\u0000${id}`);
      this.emit(auth, options);
      return;
    }
    if (options.consume === false && auth.granted) return;
    // A hook and an execution wrapper can both reach the same outcome for one call: report it once. Keyed by status
    // too, so a later grant is never hidden behind an earlier refusal.
    if (auth.action.call_id !== undefined) {
      const key = `${options.adapter ?? "gate"}\u0000${options.scope ?? "-"}\u0000${auth.action.tool}\u0000${auth.action.call_id}\u0000${auth.status}`;
      if (this.ctx.observed.has(key)) return;
      this.ctx.observed.add(key);
      if (this.ctx.observed.size > 4096) this.ctx.observed.delete(this.ctx.observed.values().next().value as string);
    }
    this.emit(auth, options);
    const approval = auth.approval;
    env.fake?.record({
      tool: auth.action.tool,
      args: auth.action.args,
      effect: auth.decision.effect,
      status: auth.status,
      rules: auth.decision.rules,
      reason: auth.decision.reason,
      risk: auth.decision.risk,
      approval,
      asked: approval !== null,
    });
    void started;
  }

  refuse(
    action: Action,
    decision: Decision,
    code: string | undefined,
    message: string,
    approval: Approval | null = null,
    status: AuthorizationStatus = "denied",
  ): Authorization {
    const base = new Authorization({ status, action, args: action.args, decision, approval, message, code });
    const custom = this.ctx.options.denyMessage;
    if (!custom) return base;
    let text = message;
    try {
      text = custom(base);
    } catch (e) {
      this.ctx.log("warn", "denyMessage threw; using the default message", { error: errorType(e) });
    }
    return new Authorization({ status, action, args: action.args, decision, approval, message: text, code });
  }

  refusalMessage(approval: Approval | null, decision: Decision, status: AuthorizationStatus): string {
    if (approval?.message) return approval.message;
    if (decision.reason)
      return status === "denied" || status === "allowed"
        ? decision.reason
        : `Not approved: ${status}. ${decision.reason}`;
    return `Not approved: ${status}`;
  }

  /**
   * A misspelled field in an ask or deny condition silently turns the gate off (`amout` instead of `amount`). When
   * the tool's input schema is known (and does not explicitly allow other fields), an ask or deny rule for this tool
   * whose condition names an args field the schema does not have is reported: the call is denied
   * (`hitl.policy_invalid`), never allowed. Cached per (policy, tool, schema).
   */
  deadFieldProblem(env: Env, tool: string, schema: Record<string, unknown> | undefined): string | null {
    // Skipped when the schema explicitly allows other fields (additionalProperties true or a schema).
    const extra = schema?.additionalProperties;
    if (!schema || extra === true || (typeof extra === "object" && extra !== null)) return null;
    if (typeof schema.properties !== "object" || !schema.properties) return null;
    let byKey = deadFields.get(schema);
    if (!byKey) {
      byKey = new Map();
      deadFields.set(schema, byKey);
    }
    const key = `${env.policy.digest}\u0000${tool}`;
    const hit = byKey.get(key);
    if (hit !== undefined) return hit;
    const fields = Object.keys(schema.properties as Record<string, unknown>);
    let problem: string | null = null;
    for (const r of env.policy.rules) {
      if (r.effect === "allow" || r.toolMatcher.match(tool).status === "fail") continue;
      for (const spec of [r.when?.spec, r.unless?.spec]) {
        for (const p of argPaths(spec)) {
          if (fields.includes(p)) continue;
          const close = didYouMean(p, fields);
          problem = `rule ${r.id}: args.${p} is not a field of ${tool}${close ? `; did you mean ${close}?` : ""}`;
          break;
        }
        if (problem) break;
      }
      if (problem) break;
    }
    byKey.set(key, problem);
    return problem;
  }
}

const deadFields = new WeakMap<object, Map<string, string | null>>();
