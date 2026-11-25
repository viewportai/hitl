/**
 * Approvers resolve an `ask` (DESIGN 4.3). One answer type for people and code: a Review. A human approver delivers
 * through a Channel and returns `Deferred` (the answer arrives later through `gate.respond`), or prompts in place on
 * interactive channels in wait mode. Code approvers return a Review built with `approve()` / `deny()`.
 */

import type { ApprovalRequest, Channel, Delivered } from "../channel/types.js";
import type { Approval, GrantSpec, ReviewInput } from "../types.js";

/** A human was notified; the answer arrives later. Carries the deliveries to record on the approval. */
export interface Deferred {
  readonly deferred: true;
  readonly deliveries: readonly Delivered[];
}

export const isDeferred = (v: unknown): v is Deferred =>
  typeof v === "object" && v !== null && (v as { deferred?: unknown }).deferred === true;

export interface ApproverContext {
  /** The approval as stored when the approver runs. */
  readonly approval: Approval;
  /** True in wait mode: interactive channels may prompt in place. */
  readonly wait: boolean;
  readonly signal: AbortSignal;
  /** Channels by name, for approvers built from YAML. */
  readonly channels: ReadonlyMap<string, Channel>;
}

/** Something that resolves an ask. Code approvers answer; human approvers deliver and defer. */
export interface Approver {
  readonly name: string;
  /** `human` approvers are what YAML `approvers:` entries construct. */
  readonly kind: "human" | "code";
  review(request: ApprovalRequest, ctx: ApproverContext): Promise<ReviewInput | Deferred>;
}

// ---------------------------------------------------------------- review helpers

export interface ApproveOptions {
  by?: string;
  reason?: string;
  /** Approve with these args instead (needs `edits: true` on the rule). Re-evaluated by policy. */
  edited_args?: unknown;
  /** Remember this approval as a grant ("always allow"). */
  remember?: GrantSpec;
  id?: string;
  digest?: string;
}

export interface DenyOptions {
  by?: string;
  reason?: string;
  /** Returned to the model. */
  message?: string;
  id?: string;
  digest?: string;
}

const defined = <T extends Record<string, unknown>>(o: T): T =>
  Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as T;

/** An approving review: `gate.respond(id, approve({ by: "slack:U1" }))`. */
export const approve = (options: ApproveOptions = {}): ReviewInput =>
  defined({ answer: "approve", ...options }) as ReviewInput;

/** A denying review: `deny({ by, message: "amount looks wrong" })`. Deny is a veto. */
export const deny = (options: DenyOptions = {}): ReviewInput => defined({ answer: "deny", ...options }) as ReviewInput;

/** Abstain and pass to the next approver in a chain. */
export const escalate = (options: { by?: string; reason?: string } = {}): ReviewInput =>
  defined({ answer: "escalate", ...options }) as ReviewInput;

// ---------------------------------------------------------------- built-ins

export interface HumanOptions {
  /** Destination for the channel (`#finance-approvals`, an email address). */
  to?: string;
  /** Override the approver name (default: the channel name). */
  name?: string;
}

/**
 * A person answering through a channel. Delivers the request (recorded on the approval and skipped when already
 * delivered) and defers; on interactive channels (the terminal) in wait mode it prompts in place instead.
 */
export function human(channel: Channel | string, options: HumanOptions = {}): Approver {
  const name = options.name ?? (typeof channel === "string" ? channel : channel.name);
  return {
    name,
    kind: "human",
    async review(request, ctx) {
      const ch = typeof channel === "string" ? ctx.channels.get(channel) : channel;
      if (!ch) throw new Error(`channel "${String(channel)}" is not configured`);
      if (ch.prompt && ctx.wait) {
        const review = await ch.prompt(request, ctx.signal);
        if (review) return review;
        return { deferred: true, deliveries: [] };
      }
      const already = ctx.approval.deliveries.some((d) => d.channel === ch.name && d.approver === request.approver);
      if (already || !ch.deliver) return { deferred: true, deliveries: [] };
      const out = await ch.deliver(request, { signal: ctx.signal });
      return {
        deferred: true,
        deliveries: [{ channel: ch.name, ...(out?.ref !== undefined ? { ref: out.ref } : {}) }],
      };
    },
  };
}

type AutoFn = (request: ApprovalRequest, ctx: ApproverContext) => ReviewInput | Promise<ReviewInput>;

/**
 * Code decides: `auto("kyc", async (req) => (await kyc.ok(req.args) ? approve() : deny({ message: "KYC failed" })))`.
 * Reviews are recorded `by: "auto:<name>"`. Anything other than a Review denies (fail closed).
 */
export function auto(name: string, fn: AutoFn): Approver;
export function auto(fn: AutoFn): Approver;
export function auto(a: string | AutoFn, b?: AutoFn): Approver {
  const name = typeof a === "string" ? a : "auto";
  const fn = (typeof a === "string" ? b : a) as AutoFn;
  return {
    name,
    kind: "code",
    async review(request, ctx) {
      const r = await fn(request, ctx);
      if (!isReview(r)) return deny({ reason: `approver ${name} returned no review`, message: "Not approved" });
      return { ...r, by: `auto:${name}` };
    },
  };
}

const isReview = (v: unknown): v is ReviewInput =>
  typeof v === "object" &&
  v !== null &&
  ["approve", "deny", "escalate"].includes((v as { answer?: unknown }).answer as string);

/**
 * Ask in order; the first answer that is not `escalate` wins; everyone escalating denies (fail closed). A human in
 * the chain defers and their answer decides (timed escalation past a human ships in v0.2).
 */
export function chain(name: string, ...approvers: Approver[]): Approver {
  return {
    name,
    kind: approvers.some((a) => a.kind === "human") ? "human" : "code",
    async review(request, ctx) {
      for (const a of approvers) {
        const r = await a.review(request, ctx);
        if (isDeferred(r)) return r;
        if (r.answer !== "escalate") return { ...r, by: r.by ?? `auto:${a.name}` };
      }
      return deny({ by: `auto:${name}`, reason: "Every approver in the chain escalated", message: "Not approved" });
    },
  };
}

/**
 * `n` approvals across the listed code approvers; any deny vetoes. For several humans use `quorum:` on the
 * approver in YAML (with `members`), which counts distinct people answering through channels.
 */
export function quorum(name: string, n: number, ...approvers: Approver[]): Approver {
  if (!Number.isInteger(n) || n < 1 || n > approvers.length) {
    throw new RangeError(`quorum(${name}): n must be an integer between 1 and ${approvers.length}`);
  }
  return {
    name,
    kind: "code",
    async review(request, ctx) {
      const results = await Promise.all(approvers.map((a) => a.review(request, ctx)));
      const reviews = results.filter((r): r is ReviewInput => !isDeferred(r));
      const veto = reviews.find((r) => r.answer === "deny");
      if (veto) return { ...veto, by: `auto:${name}` };
      const yes = reviews.filter((r) => r.answer === "approve").length;
      if (yes >= n) return approve({ by: `auto:${name}`, reason: `${yes} of ${approvers.length} approved` });
      if (results.some(isDeferred)) {
        return deny({
          by: `auto:${name}`,
          reason: "quorum() counts code approvers; use quorum: in YAML for people",
          message: "Not approved",
        });
      }
      return deny({ by: `auto:${name}`, reason: `only ${yes} of ${n} required approvals`, message: "Not approved" });
    },
  };
}
