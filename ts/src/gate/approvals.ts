/**
 * The approval flow: approval records, approvers and channels, solicitation and deliveries, waiting, status pull,
 * respond / cancel / get / pending, reviewer identity and the host reviewer, remembered grants, and the finalization
 * after every terminal transition. Depends on Evaluation and the context.
 */

import { isoTimestamp, parseDuration } from "@viewportai/core";
import { grantFrom } from "../approval/grants.js";
import { applyReview, assignReviews, cancel as cancelTransition, expireIfDue } from "../approval/lifecycle.js";
import { approvalRequest } from "../approval/request.js";
import { type Approver, type ApproverContext, type Deferred, human, isDeferred } from "../approvers/index.js";
import { EDIT_TOUCHES_REDACTED, hasRedactionMarker } from "../channel/hidden.js";
import type { ApprovalRequest, Channel, RespondResult } from "../channel/types.js";
import { actionDigest, freezeArgs } from "../digest.js";
import { HitlError } from "../errors.js";
import { type SpanLike, startSpan } from "../otel.js";
import { Decision } from "../policy/evaluate.js";
import type { ApproverSpec } from "../policy/normalize.js";
import { type ApprovalQuery, isConflict } from "../store/types.js";
import {
  type Action,
  type Approval,
  isTerminal,
  type Requirement,
  type Review,
  type ReviewInput,
  requirementRules,
} from "../types.js";
import { isPlainObject, sleepOn } from "../util.js";
import { type GateContext, IdentityUnavailable } from "./context.js";
import type { Evaluation } from "./evaluation.js";
import {
  type Env,
  errorType,
  type Frozen,
  MAX_CAS_RETRIES,
  PolicyUnavailable,
  StoreFailure,
  TIMED_OUT,
} from "./internals.js";
import type { ApproverRef, AuthorizeOptions, RespondOptions } from "./options.js";
import { approvalEntry, responseEntry } from "./receipts.js";
import { schemasOf } from "./redaction.js";

/** A failure of the stored-outcome wait while asking: rethrown as is, never treated as a channel failure. */
class WaitFailed extends Error {
  override readonly cause: unknown;
  constructor(cause: unknown) {
    super("waiting for the stored outcome failed");
    this.cause = cause;
  }
}

export class Approvals {
  private readonly ctx: GateContext;
  private readonly evaluation: Evaluation;
  constructor(ctx: GateContext, evaluation: Evaluation) {
    this.ctx = ctx;
    this.evaluation = evaluation;
  }

  newApproval(
    env: Env,
    action: Action,
    frozen: Frozen,
    decision: Decision,
    key: string,
    options: AuthorizeOptions,
    redactKey: Uint8Array | string,
  ): Approval {
    const now = env.clock.now();
    const redacted = this.ctx.redaction.args(
      action,
      frozen.argsDigest,
      redactKey,
      schemasOf(options),
      env.policy.secretPaths(action.tool),
    );
    return {
      id: this.ctx.ids.next("apr"),
      idempotency_key: key,
      status: "pending",
      version: 1,
      tenant: action.tenant ?? null,
      action: { ...action, args: redacted.args },
      args_digest: frozen.argsDigest,
      action_digest: frozen.digest,
      decision: {
        effect: decision.effect,
        rules: decision.rules,
        reason: decision.reason,
        risk: decision.risk,
        policy_digest: decision.policy_digest,
      },
      requirements: decision.requirements.map((r) => ({ ...r, satisfied: false })),
      reviews: [],
      granted_args: null,
      granted_digest: null,
      requested_at: isoTimestamp(now),
      expires_at: isoTimestamp(now + (decision.timeout_ms ?? this.ctx.defaultTimeoutMs)),
      on_timeout: decision.on_timeout,
      decided_at: null,
      decided_by: null,
      use_by: null,
      consumed_at: null,
      message: null,
      // Edits replace the whole args: over redacted args they would overwrite values the approver never saw.
      edits: decision.edits && (!redacted.changed || decision.edits_redacted),
      redacted: redacted.changed,
      deliveries: [],
      resume: options.resume ?? null,
      trace: options.trace ?? this.traceOf(options),
      bound_paths: [...frozen.boundPaths],
      nonce: frozen.nonce,
      superseded_by: null,
      ...(options.bindExecutionKey !== undefined ? { bound_execution_key: options.bindExecutionKey } : {}),
    };
  }

  private traceOf(options: AuthorizeOptions & { span?: SpanLike }): Record<string, unknown> | null {
    const tp = options.span?.traceparent();
    return tp ? { traceparent: tp } : null;
  }

  /** The approval's lifetime, used as the default `use_by` window. */
  useByMs(a: Approval): number {
    return Math.max(1, Date.parse(a.expires_at) - Date.parse(a.requested_at));
  }

  /** Read an approval and apply lazy expiry. */
  async load(env: Env, id: string): Promise<Approval | null> {
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      const a = await this.ctx.io(() => env.store.get(id));
      if (!a) return null;
      const next = expireIfDue(a, env.clock.now(), this.useByMs(a));
      if (!next) return a;
      const out = await this.ctx.io(() => env.store.update(next, a.version));
      if (isConflict(out)) continue;
      await this.finalize(env, out);
      return out;
    }
    throw new StoreFailure(new Error("too much contention on approval"));
  }

  // ---------------------------------------------------------------- approvers and delivery

  private resolveApprover(env: Env, name: string): { approver: Approver; spec: ApproverSpec | undefined } | null {
    const spec = env.policy.approvers.get(name);
    if (env.fake) {
      const fake = env.fake;
      return { approver: { name, kind: "code", review: (req, ctx) => fake.answer(req, ctx) }, spec };
    }
    const coded = this.ctx.approverMap.get(name);
    if (coded) return { approver: coded, spec };
    if (spec) {
      const ch =
        this.ctx.channelMap.get(spec.channel) ??
        (spec.channel === "terminal" ? this.ctx.terminal() : undefined) ??
        (spec.channel === "console" ? this.ctx.consoleFromEnv() : undefined);
      return ch ? { approver: human(ch, { name }), spec } : null;
    }
    if (name === "default") {
      const ch = this.ctx.defaultChannel();
      return ch ? { approver: human(ch, { name }), spec } : null;
    }
    return null;
  }

  /**
   * Ask every unsatisfied requirement's approver. Code approvers answer now; humans are delivered to (once, recorded)
   * or prompted in place in wait mode. A requirement nobody can answer denies the approval (`hitl.no_approver`).
   */
  async solicit(env: Env, approval: Approval, wait: boolean, signal: AbortSignal | undefined): Promise<Approval> {
    let current = approval;
    const names = [...new Set(current.requirements.filter((r) => !r.satisfied).map((r) => r.approver))];
    const ac = new AbortController();
    const onAbort = () => ac.abort(signal?.reason);
    signal?.addEventListener("abort", onAbort, { once: true });
    if (signal?.aborted) ac.abort(signal.reason);
    try {
      for (const name of names) {
        if (current.status !== "pending") break;
        const resolved = this.resolveApprover(env, name);
        if (!resolved) {
          return await this.denySystem(
            env,
            current,
            "hitl.no_approver",
            `No approver or channel is available for "${name}"`,
          );
        }
        // Signed links grant access to whoever holds them: only an approver whose own channel issues them gets them,
        // never a Slack or webhook delivery.
        const linkChannel = this.ctx.channelMap.get(
          resolved.spec?.channel ?? (name === "default" ? (this.ctx.defaultChannelName() ?? "") : ""),
        );
        const request =
          env.fake || resolved.approver.kind !== "human" || !linkChannel?.links
            ? approvalRequest(current, name, resolved.spec)
            : await this.withLinks(approvalRequest(current, name, resolved.spec), linkChannel);
        const ctx: ApproverContext = { approval: current, wait, signal: ac.signal, channels: this.ctx.channelMap };
        let result: ReviewInput | Deferred;
        try {
          const asking = resolved.approver.review(request, ctx);
          if (wait) {
            // Only the asking (a prompt waiting for input) races the stored outcome: expiry or a decision from another
            // process ends it. Once an answer is read, recording it below runs to completion; it is never aborted.
            const outcome = await this.askOrDecided(env, current.id, asking, ac);
            if ("decided" in outcome) return outcome.decided;
            result = outcome.review;
          } else result = await asking;
        } catch (e) {
          if (e instanceof WaitFailed) throw e.cause;
          if (signal?.aborted) throw e;
          if (e instanceof HitlError && e.code === "hitl.channel_closed") {
            // The terminal closed: that ends this prompt, not the approval. It stays pending and the wait goes on
            // (a decision from elsewhere, or expiry).
            this.ctx.log("warn", `the ${name} prompt ended without an answer: ${e.message}`);
            continue;
          }
          this.ctx.reportError(
            new HitlError("hitl.channel_failed", `Approver "${name}" failed: ${(e as Error)?.message ?? e}`, {
              cause: e,
            }),
          );
          return await this.denySystem(
            env,
            current,
            "hitl.no_approver",
            `The approval request could not be delivered to "${name}"`,
          );
        }
        if (isDeferred(result)) {
          if (result.deliveries.length > 0) current = await this.recordDeliveries(env, current, name, result);
          continue;
        }
        const review: ReviewInput =
          resolved.approver.kind === "code" && !env.fake
            ? { ...result, by: `auto:${name}` }
            : { ...result, by: result.by ?? `auto:${name}` };
        const out = await this.respondIn(env, current.id, review, {
          trusted: env.fake !== undefined,
          via: resolved.approver.kind === "code" ? "code" : "channel",
        });
        if (out.status === "not_found") break;
        current = out.approval;
        if (out.status === "rejected")
          this.ctx.log("warn", `review from ${review.by} was rejected`, { code: out.code });
      }
      return (await this.load(env, current.id)) ?? current;
    } finally {
      signal?.removeEventListener("abort", onAbort);
    }
  }

  /**
   * The approver's answer, or the stored outcome if the approval is decided or expires first (then the asking is
   * cancelled through `ac`). A failure of the wait itself is wrapped, so it is not mistaken for a channel failure.
   */
  private async askOrDecided(
    env: Env,
    id: string,
    asking: Promise<ReviewInput | Deferred>,
    ac: AbortController,
  ): Promise<{ review: ReviewInput | Deferred } | { decided: Approval }> {
    const stop = new AbortController();
    const waited = this.waitForDecision(env, id, AbortSignal.any([ac.signal, stop.signal])).then(
      (decided) => ({ decided }),
      (e: unknown) => {
        if (stop.signal.aborted || ac.signal.aborted) return new Promise<never>(() => {});
        throw new WaitFailed(e);
      },
    );
    try {
      const outcome = await Promise.race([asking.then((review) => ({ review })), waited]);
      if ("decided" in outcome) ac.abort(new Error("The approval was decided or expired elsewhere"));
      return outcome;
    } finally {
      stop.abort();
    }
  }

  /** Add signed response links from link-producing channels (`web`) so other channels can include them. */
  private async withLinks(request: ApprovalRequest, ch: Channel): Promise<ApprovalRequest> {
    try {
      const links = await ch.links?.(request);
      return links ? { ...request, links } : request;
    } catch (e) {
      this.ctx.reportError(new HitlError("hitl.channel_failed", `Could not sign ${ch.name} links`, { cause: e }));
      return request;
    }
  }

  private async recordDeliveries(
    env: Env,
    approval: Approval,
    approver: string,
    deferred: Deferred,
  ): Promise<Approval> {
    let a = approval;
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      const at = isoTimestamp(env.clock.now());
      const next = {
        ...a,
        version: a.version + 1,
        deliveries: [...a.deliveries, ...deferred.deliveries.map((d) => ({ ...d, approver, at }))],
      };
      const out = await this.ctx.io(() => env.store.update(next, a.version));
      if (!isConflict(out)) return out;
      if (!out.current) return a;
      a = out.current;
    }
    return a;
  }

  /** Deny an approval for a system reason (no approver, undeliverable). */
  private async denySystem(env: Env, approval: Approval, code: string, message: string): Promise<Approval> {
    let a: Approval | null = approval;
    for (let i = 0; a && i < MAX_CAS_RETRIES; i++) {
      if (a.status !== "pending") return a;
      const next: Approval = {
        ...a,
        status: "denied",
        version: a.version + 1,
        decided_at: isoTimestamp(env.clock.now()),
        decided_by: "system",
        message,
        denied_code: code,
      };
      const out = await this.ctx.io(() => env.store.update(next, a?.version ?? 0));
      if (!isConflict(out)) {
        await this.finalize(env, out);
        return out;
      }
      a = out.current;
    }
    return a ?? approval;
  }

  // ---------------------------------------------------------------- waiting and settling

  async waitForDecision(env: Env, id: string, signal: AbortSignal | undefined): Promise<Approval> {
    const min = env.fake ? 1 : (this.ctx.options.pollMs?.min ?? 50);
    const max = env.fake ? 5 : (this.ctx.options.pollMs?.max ?? 2000);
    let delay = min;
    const ac = new AbortController();
    const it = env.store.watch?.(id, ac.signal)[Symbol.asyncIterator]();
    let next: Promise<unknown> | undefined;
    const span = startSpan("viewport.hitl.approval.wait", { "viewport.hitl.approval_id": id });
    const statusEvery = parseDuration(this.ctx.options.statusInterval ?? "30s");
    let lastPull = env.clock.now();
    try {
      for (;;) {
        let a = await this.load(env, id);
        if (!a) throw new StoreFailure(new Error(`approval ${id} disappeared`));
        if (!isTerminal(a.status) && env.clock.now() - lastPull >= statusEvery) {
          lastPull = env.clock.now();
          a = (await this.pullStatus(env, a, signal)) ?? a;
        }
        if (isTerminal(a.status)) return a;
        if (signal?.aborted) throw signal.reason;
        // load() applied expiry, so the deadline is still ahead: sleep on the injected clock until it, a store push, or
        // the next poll (a fake clock fires all three only when advanced).
        const ms = Math.max(1, Math.min(delay, Date.parse(a.expires_at) - env.clock.now()));
        if (it && !next) next = it.next().catch(() => undefined);
        const tick = new AbortController();
        const sleepSignal = signal ? AbortSignal.any([signal, tick.signal]) : tick.signal;
        const slept = sleepOn(env.clock, ms, sleepSignal).then(
          () => false,
          (e: unknown) => {
            if (signal?.aborted) throw e;
            return false;
          },
        );
        let changed: boolean;
        try {
          changed = await Promise.race([slept, ...(next ? [next.then(() => true)] : [])]);
        } finally {
          tick.abort();
        }
        if (changed) next = undefined;
        delay = Math.min(delay * 2, max);
      }
    } finally {
      span.end();
      ac.abort();
      void it?.return?.(undefined)?.catch(() => undefined);
    }
  }

  /**
   * Status pull: ask each delivery's channel (when it has `status`) for answers it holds, and apply
   * them through `respond` (idempotent by review id). Failures are logged; nothing is assumed. Returns the latest.
   */
  async pullStatus(env: Env, approval: Approval, signal?: AbortSignal): Promise<Approval | null> {
    if (env.fake) return approval;
    let changed = false;
    for (const d of approval.deliveries) {
      const ch = this.ctx.channelNamed(d.channel);
      if (!ch?.status) continue;
      let reviews: readonly ReviewInput[];
      try {
        reviews = await ch.status(
          { approval_id: approval.id, digest: approval.granted_digest ?? approval.action_digest, delivery: d },
          signal ? { signal } : {},
        );
      } catch (e) {
        this.ctx.log("warn", `status pull from ${d.channel} failed`, { error: errorType(e), approval_id: approval.id });
        continue;
      }
      for (const review of reviews) {
        if (typeof review?.id !== "string" || review.id.length === 0) {
          this.ctx.log("warn", `${d.channel} returned a review without an id; ignored`, { approval_id: approval.id });
          continue;
        }
        try {
          const out = await this.respondIn(env, approval.id, review, { via: "channel" });
          if (out.status === "accepted") changed = true;
        } catch (e) {
          if (e instanceof StoreFailure) throw e;
          this.ctx.log("warn", `a review pulled from ${d.channel} was invalid`, { error: errorType(e) });
        }
      }
    }
    return changed ? this.load(env, approval.id) : approval;
  }

  decisionFromRecord(a: Approval): Decision {
    return new Decision(
      {
        effect: a.decision.effect,
        rules: a.decision.rules,
        reason: a.decision.reason ?? "",
        risk: a.decision.risk,
        requirements: a.requirements,
        policy_digest: a.decision.policy_digest,
        limited: [],
        edits: a.edits,
        timeout_ms: Math.max(0, Date.parse(a.expires_at) - Date.parse(a.requested_at)),
        on_timeout: a.on_timeout,
      },
      [],
    );
  }

  async rememberGrants(env: Env, a: Approval): Promise<void> {
    const ungrantable = a.requirements.find((q) =>
      requirementRules(q).some((id) => env.policy.rules.find((r) => r.id === id)?.grants === false),
    );
    for (const r of a.reviews) {
      if (r.answer !== "approve" || !r.remember) continue;
      if (ungrantable) {
        this.ctx.log("warn", `rule ${ungrantable.rule} says grants: false; the approval is not remembered`, {
          approval_id: a.id,
        });
        continue;
      }
      try {
        // A grant covers only what this reviewer's own review satisfied (never what others approved).
        const { assigned } = assignReviews(a, {
          approvers: env.policy.approvers,
          defaultChannel: this.ctx.defaultChannelName(),
          codeApprovers: new Set(this.ctx.approverMap.keys()),
          hostReviewed: this.hostReviewed(env),
        });
        const slot = assigned.get(r.id);
        const own = slot === undefined ? [] : slot === -1 ? a.requirements : [a.requirements[slot] as Requirement];
        const grant = grantFrom(a, r.remember, this.ctx.ids.next("grt"), env.clock.now(), own);
        if (grant) await env.store.putGrant(grant);
        else
          this.ctx.log(
            "warn",
            "nothing to remember: no key for the scope, or no quorum-1 requirement this review met",
            {
              approval_id: a.id,
              scope: r.remember.scope,
            },
          );
      } catch (e) {
        this.ctx.log("warn", "could not store a grant", { error: errorType(e) });
      }
    }
  }

  // ---------------------------------------------------------------- respond, cancel, read

  /**
   * Record one answer. Compare-and-set, idempotent by `review.id`. Returns `accepted`, `duplicate`, `conflict`
   * (someone already decided), `rejected` (not a member, self approval, wrong digest, expired) or `not_found`.
   */
  async respond(approvalId: string, review: ReviewInput, options: RespondOptions = {}): Promise<RespondResult> {
    return this.respondIn(this.ctx.env(), approvalId, review, options);
  }

  async respondIn(env0: Env, approvalId: string, input: ReviewInput, options: RespondOptions): Promise<RespondResult> {
    if (!isPlainObject(input) || !["approve", "deny", "escalate"].includes(input.answer as string)) {
      throw new HitlError("hitl.review_invalid", "a review needs answer: approve, deny or escalate");
    }
    if (typeof input.by !== "string" || input.by.length === 0) {
      throw new HitlError(
        "hitl.review_invalid",
        'a review needs `by`, the identity of who answered (e.g. "slack:U01ABC")',
      );
    }
    const reviewId = input.id ?? this.ctx.ids.next("rev");
    let env = env0;
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      const a = await this.load(env, approvalId);
      if (!a) return { status: "not_found" };
      // Membership, edits and re-evaluation use the policy of the approval's own tenant.
      if (!this.ctx.policyValue && env.tenant !== a.tenant) {
        try {
          env = await this.ctx.envFor(a.tenant);
        } catch (e) {
          if (!(e instanceof PolicyUnavailable)) throw e;
          const err = this.ctx.policyUnavailable(e);
          return { status: "rejected", approval: a, code: err.code, message: err.message };
        }
      }
      // Only reviewer-owned fields are taken from the input; server fields (decided_via, eligible_for,
      // edit_digest, at, anything else) are the gate's own.
      const review: Review = {
        id: reviewId,
        answer: input.answer,
        by: input.by,
        digest: typeof input.digest === "string" ? input.digest : (a.granted_digest ?? a.action_digest),
        ...(typeof input.reason === "string" ? { reason: input.reason } : {}),
        ...(typeof input.message === "string" ? { message: input.message } : {}),
        ...(input.edited_args !== undefined ? { edited_args: input.edited_args } : {}),
        ...(input.remember !== undefined ? { remember: input.remember } : {}),
        ...(options.forApprover !== undefined ? { for_approver: options.forApprover } : {}),
        ...(options.via !== undefined
          ? { decided_via: options.via }
          : options.trusted
            ? { decided_via: "resume_payload" }
            : {}),
      } as Review;
      if (review.answer === "approve" && review.edited_args !== undefined && a.redacted === true && !a.edits) {
        const message = "Edits are refused: the approver saw redacted args (a rule allows it with edits: redacted)";
        await this.ctx.receipt(env, responseEntry(a, review, "hitl.edits_redacted"), false);
        return { status: "rejected", approval: a, code: "hitl.edits_redacted", message };
      }
      // An edit built from the masked view would run the marker in place of the secret: refuse it, still pending.
      if (
        review.answer === "approve" &&
        a.edits &&
        review.edited_args !== undefined &&
        hasRedactionMarker(review.edited_args)
      ) {
        await this.ctx.receipt(env, responseEntry(a, review, EDIT_TOUCHES_REDACTED.code), false);
        return { status: "rejected", approval: a, ...EDIT_TOUCHES_REDACTED };
      }
      let edit: Parameters<typeof applyReview>[2]["edit"];
      if (review.answer === "approve" && review.edited_args !== undefined && a.edits) {
        try {
          const f = freezeArgs(review.edited_args);
          const edited: Action = { ...a.action, args: f.args };
          const digest = actionDigest(edited, f.digest, a.bound_paths, a.nonce ?? undefined);
          const d = this.evaluation.evaluateWith(
            env,
            edited,
            await this.evaluation.facts(env, edited, {
              action: edited,
              args: f.args,
              argsDigest: f.digest,
              digest,
              nonce: a.nonce,
              boundPaths: a.bound_paths,
            }),
          );
          edit = { args: f.args, digest, effect: d.effect, requirements: d.requirements, reason: d.reason };
        } catch (e) {
          if (e instanceof StoreFailure) throw e;
          return {
            status: "rejected",
            approval: a,
            code: "hitl.invalid_args",
            message: `Edited args are not valid JSON: ${(e as Error).message}`,
          };
        }
      }
      const actorId = a.action.actor?.id;
      let reviewerIdentity: string | null;
      let actorIdentity: string | null;
      try {
        reviewerIdentity = await this.identity(env, review.by);
        actorIdentity = actorId !== undefined ? await this.identity(env, actorId) : null;
      } catch (e) {
        if (!(e instanceof IdentityUnavailable)) throw e;
        // Who answered cannot be established, so self-approval and membership cannot be checked: reject.
        await this.ctx.receipt(env, responseEntry(a, review, "hitl.identity_unavailable"), false);
        return { status: "rejected", approval: a, code: "hitl.identity_unavailable", message: e.message };
      }
      const ctx = {
        now: env.clock.now(),
        approvers: env.policy.approvers,
        defaultChannel: this.ctx.defaultChannelName(),
        codeApprovers: new Set(this.ctx.approverMap.keys()),
        reviewerIdentity,
        actorIdentity,
        trusted: options.trusted === true,
        useByMs: this.useByMs(a),
        hostReviewed: this.hostReviewed(env),
        ...(edit ? { edit } : {}),
      };
      let outcome = applyReview(a, review, ctx);
      // The host reviewer is asked only after HITL's own checks (digest, expiry, self-approval, declared
      // membership) passed with every host-governed approver provisionally eligible.
      if (ctx.hostReviewed.size > 0 && !ctx.trusted) {
        const names = [...new Set(a.requirements.map((r) => r.approver))].filter((n) => ctx.hostReviewed.has(n));
        const pre = applyReview(a, review, { ...ctx, eligibility: new Map(names.map((n) => [n, true])) });
        if (pre.kind === "accepted") {
          const eligibility = new Map<string, boolean>();
          for (const n of names) eligibility.set(n, await this.askReviewer(env, n, review.by, a));
          outcome = applyReview(a, review, { ...ctx, eligibility });
        } else outcome = pre;
      }
      if (outcome.kind === "duplicate") return { status: "duplicate", approval: outcome.approval };
      if (outcome.kind === "conflict")
        return { status: "conflict", approval: outcome.approval, code: outcome.code, message: outcome.message };
      if (outcome.kind === "rejected") {
        await this.ctx.receipt(env, responseEntry(a, review, outcome.code), false);
        return { status: "rejected", approval: outcome.approval, code: outcome.code, message: outcome.message };
      }
      // Registered before the write is visible: a consume in this process waits for these receipts, so the chain
      // reads approval_response, approval_decided, then the consume's decision.
      const done = this.ctx.recording(approvalId);
      try {
        const out = await this.ctx.io(() => env.store.update(outcome.approval, a.version));
        if (isConflict(out)) continue;
        await this.ctx.receipt(env, responseEntry(out, review), false);
        if (outcome.decided) await this.finalize(env, out, done);
        return { status: "accepted", approval: out, decided: outcome.decided };
      } finally {
        done();
      }
    }
    const latest = await this.load(env, approvalId);
    if (!latest) return { status: "not_found" };
    return {
      status: "conflict",
      approval: latest,
      code: "hitl.contention",
      message: "Too many concurrent answers; try again",
    };
  }

  private hostReviewed(env: Env): Set<string> {
    const out = new Set<string>();
    if (!this.ctx.options.reviewer) return out;
    for (const a of env.policy.approvers.values())
      if (a.permission !== undefined || (a.members?.length ?? 0) > 0) out.add(a.name);
    return out;
  }

  /** The host reviewer's yes; an error, timeout or anything but `true` is a no. */
  private async askReviewer(env: Env, name: string, identity: string, approval: Approval): Promise<boolean> {
    const reviewer = this.ctx.options.reviewer;
    if (!reviewer) return false;
    const spec = env.policy.approvers.get(name);
    const ref: ApproverRef = {
      name,
      ...(spec?.permission !== undefined ? { permission: spec.permission } : {}),
      ...(spec?.members ? { members: spec.members } : {}),
    };
    const stop = new AbortController();
    try {
      const timedOut = sleepOn(env.clock, this.ctx.options.reviewerTimeoutMs ?? 5000, stop.signal).then(
        () => TIMED_OUT,
        () => TIMED_OUT,
      );
      const v = await Promise.race([
        Promise.resolve().then(() => reviewer(ref, identity, structuredClone(approval))),
        timedOut,
      ]);
      if (v === TIMED_OUT) {
        this.ctx.log("warn", "the reviewer timed out; the review is rejected", { approver: name });
        return false;
      }
      return v === true;
    } catch (e) {
      this.ctx.log("warn", "the reviewer threw; the review is rejected", { approver: name, error: errorType(e) });
      return false;
    } finally {
      stop.abort();
    }
  }

  /**
   * The canonical person behind a principal. Without a resolver, raw ids are compared (best effort). A resolver
   * function that throws, returns anything but a non-empty string, or exceeds `identitiesTimeoutMs` fails the review:
   * it never falls back to raw ids. A map without an entry for the principal means the raw id.
   */
  private async identity(env: Env, principal: string): Promise<string> {
    const r = this.ctx.options.identities;
    if (!r) return principal;
    if (typeof r !== "function") {
      const v = r[principal];
      return typeof v === "string" && v.length > 0 ? v : principal;
    }
    const stop = new AbortController();
    try {
      const timedOut = sleepOn(env.clock, this.ctx.options.identitiesTimeoutMs ?? 5000, stop.signal).then(
        () => TIMED_OUT,
        () => TIMED_OUT,
      );
      const v = await Promise.race([Promise.resolve().then(() => r(principal)), timedOut]);
      if (v === TIMED_OUT) throw new IdentityUnavailable("The identities resolver timed out");
      if (typeof v !== "string" || v.length === 0)
        throw new IdentityUnavailable("The identities resolver returned no identity");
      return v;
    } catch (e) {
      if (e instanceof IdentityUnavailable) throw e;
      this.ctx.log("warn", "the identities resolver threw; the review is rejected", { error: errorType(e) });
      throw new IdentityUnavailable("The identities resolver failed");
    } finally {
      stop.abort();
    }
  }

  /** Cancel a pending approval. Terminal approvals are returned unchanged. */
  async cancel(approvalId: string, reason: string, by = "system"): Promise<Approval> {
    const env = this.ctx.env();
    for (let i = 0; i < MAX_CAS_RETRIES; i++) {
      const a = await this.loadOrThrow(env, approvalId);
      const next = cancelTransition(a, reason, env.clock.now(), by);
      if (!next) return a;
      const out = await this.ctx.io(() => env.store.update(next, a.version));
      if (isConflict(out)) continue;
      await this.finalize(env, out);
      return out;
    }
    throw new HitlError("hitl.contention", "Could not cancel under contention; try again");
  }

  private async loadOrThrow(env: Env, id: string): Promise<Approval> {
    let a: Approval | null;
    try {
      a = await this.load(env, id);
    } catch (e) {
      throw new HitlError("hitl.store_unavailable", "The approval store is unavailable", {
        cause: e instanceof StoreFailure ? e.cause : e,
      });
    }
    if (!a) throw new HitlError("hitl.not_found", `No approval ${id}`);
    return a;
  }

  /** Read one approval (lazy expiry applied). */
  async get(approvalId: string): Promise<Approval | null> {
    try {
      return await this.load(this.ctx.env(), approvalId);
    } catch (e) {
      throw new HitlError("hitl.store_unavailable", "The approval store is unavailable", {
        cause: e instanceof StoreFailure ? e.cause : e,
      });
    }
  }

  /** Pending approvals, newest first, across pages. */
  async *pending(query: Omit<ApprovalQuery, "status" | "cursor"> = {}): AsyncGenerator<Approval> {
    const env = this.ctx.env();
    let cursor: string | null = null;
    do {
      const page = await env.store.list({ ...query, status: "pending", cursor });
      for (const a of page.items) {
        const fresh = await this.load(env, a.id);
        if (fresh?.status === "pending") yield fresh;
      }
      cursor = page.next;
    } while (cursor !== null);
  }

  /** The request a channel renders for one approver of an approval (for custom channels and re-delivery). */
  request(approval: Approval, approver: string): ReturnType<typeof approvalRequest> {
    const policy = this.ctx.policyValue ?? this.ctx.lastResolved.get(approval.tenant);
    return approvalRequest(approval, approver, policy?.approvers.get(approver));
  }

  /** After every terminal transition: receipt, hooks, channel updates, grants. Hooks never change outcomes. */
  async finalize(env: Env, a: Approval, receiptsWritten?: () => void): Promise<void> {
    if (!isTerminal(a.status)) return;
    await this.ctx.receipt(env, approvalEntry("approval_decided", a), false);
    receiptsWritten?.();
    if (a.status === "approved") await this.rememberGrants(env, a);
    for (const hook of this.ctx.decidedHooks) {
      try {
        await hook(structuredClone(a));
      } catch (e) {
        this.ctx.log("warn", "an on_decided hook threw; retrying", { error: errorType(e), approval_id: a.id });
        this.ctx.track(this.ctx.retryHook(env, hook, a, e));
      }
    }
    if (env.fake) return;
    const byChannel = new Map<string, typeof a.deliveries>();
    for (const d of a.deliveries) byChannel.set(d.channel, [...(byChannel.get(d.channel) ?? []), d]);
    for (const [name, deliveries] of byChannel) {
      const ch = this.ctx.channelNamed(name);
      if (!ch?.update) continue;
      try {
        await ch.update(a, deliveries);
      } catch (e) {
        this.ctx.reportError(
          new HitlError("hitl.channel_failed", `Could not update the ${name} message`, { cause: e }),
        );
      }
    }
  }
}
