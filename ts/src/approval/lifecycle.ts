import { isoTimestamp } from "@viewportai/core";
import { EDIT_TOUCHES_REDACTED, hasRedactionMarker } from "../channel/hidden.js";
import { BAD_REVIEWER, reviewerNamed } from "../channel/identity.js";
import type { ApproverSpec } from "../policy/normalize.js";
import type { Approval, Effect, Requirement, Review } from "../types.js";

/** Everything the pure transition functions need, resolved by the gate beforehand. */
export interface ReviewContext {
  now: number;
  approvers: ReadonlyMap<string, ApproverSpec>;
  /** The channel behind the implicit `default` approver, when one is configured. */
  defaultChannel?: string | undefined;
  /** Names of approvers registered in code; their reviews come `by: "auto:<name>"`. */
  codeApprovers?: ReadonlySet<string>;
  /** Resolved identities for the self-approval check (`null` when unknown). */
  reviewerIdentity?: string | null;
  actorIdentity?: string | null;
  /** Approvers whose membership the host `reviewer` decides (YAML `members: { permission }`, or any when set). */
  hostReviewed?: ReadonlySet<string>;
  /** The host reviewer's answer for this reviewer, by approver name. */
  eligibility?: ReadonlyMap<string, boolean>;
  /** Reviews arriving through a trusted resume payload count for every requirement. */
  trusted?: boolean;
  /** How long an approved approval stays redeemable. */
  useByMs: number;
  /** For an approve with `edited_args`: the gate's re-evaluation of the edited action. */
  edit?: { args: unknown; digest: string; effect: Effect; requirements: readonly Requirement[]; reason: string };
}

export type ReviewOutcome =
  | { kind: "accepted"; approval: Approval; decided: boolean }
  | { kind: "duplicate"; approval: Approval }
  | { kind: "conflict"; approval: Approval; code: string; message: string }
  | { kind: "rejected"; approval: Approval; code: string; message: string };

/**
 * The channel a reviewer identity was authenticated by. Receivers namespace who answered: `slack:U01`,
 * `console:dana`, `terminal:dana@host`, and `webhook:<channel name>:<sender's by>` (a shared secret authenticates the
 * channel, never a person on another channel). For a webhook id the channel is its second segment; otherwise the
 * namespace. Empty when the id has no namespace.
 */
export function identityChannel(by: string): string {
  const i = by.indexOf(":");
  if (i <= 0) return "";
  const namespace = by.slice(0, i);
  if (namespace === "webhook") {
    const j = by.indexOf(":", i + 1);
    // `webhook:<channel>:<by>`: the channel that authenticated it, even with an empty last segment (never another
    // channel). A bare `webhook:<x>` (from code) stays `webhook`.
    if (j > i + 1) return by.slice(i + 1, j);
  }
  return namespace;
}

/** Membership as declared: code approver identity, `members` list, else the channel the identity came through. */
export function structurallyEligible(
  by: string,
  approverName: string,
  ctx: Pick<ReviewContext, "approvers" | "defaultChannel" | "codeApprovers">,
): boolean {
  if (ctx.codeApprovers?.has(approverName)) return by === `auto:${approverName}`;
  const spec = ctx.approvers.get(approverName);
  const channel = identityChannel(by);
  if (spec) {
    if (spec.permission !== undefined) return true; // the host reviewer decides
    if (spec.members && spec.members.length > 0) return spec.members.includes(by);
    return channel !== "" && channel === spec.channel;
  }
  if (approverName === "default" && ctx.defaultChannel !== undefined)
    return channel !== "" && channel === ctx.defaultChannel;
  return false;
}

/**
 * Does a reviewer identity count for an approver? Declared membership, and for approvers the host reviewer governs
 * (`hostReviewed`), also the host's yes for this reviewer (`eligibility`).
 */
export function eligible(
  by: string,
  approverName: string,
  ctx: Pick<ReviewContext, "approvers" | "defaultChannel" | "codeApprovers" | "hostReviewed" | "eligibility">,
): boolean {
  if (!structurallyEligible(by, approverName, ctx)) return false;
  if (ctx.hostReviewed?.has(approverName)) return ctx.eligibility?.get(approverName) === true;
  return true;
}

const pairsOf = (r: Requirement): string[] => (r.rules ?? [r.rule]).map((rule) => `${rule}\u0000${r.approver}`);

type AssignContext = Pick<ReviewContext, "approvers" | "defaultChannel" | "codeApprovers" | "hostReviewed">;

/**
 * The person a review counts as: the resolved identity, else `by`. Every review through one shared-secret webhook
 * channel (`webhook:<channel>:<by>`) is the same person, `webhook:<channel>`: the secret authenticates the
 * channel, never a person.
 */
export const personOf = (r: Review): string => {
  const m = /^webhook:([^:]+):./.exec(r.by);
  return m ? `webhook:${m[1]}` : (r.identity ?? r.by);
};

/**
 * Which requirement each approving review counts toward (review id -> requirement index), and which requirements
 * are satisfied. A person counts once per approval; trusted resume payloads count for every requirement (they map
 * to -1).
 */
export function assignReviews(
  approval: Approval,
  ctx: AssignContext,
  trustedIds: ReadonlySet<string> = new Set(),
): { assigned: Map<string, number>; satisfied: boolean[] } {
  const target = approval.granted_digest ?? approval.action_digest;
  // A review counts for the action it saw, or for the edited action it produced.
  const approvals = approval.reviews.filter(
    (r) => r.answer === "approve" && (r.digest === target || r.edit_digest === target),
  );
  // Maximum bipartite matching of people to requirement slots (quorum slots per requirement), so an early
  // review never blocks a later complete assignment. Deterministic: people in arrival order (their first approving
  // review), requirements in decision order, augmenting paths tried in that order. Trusted resume payloads are the
  // host's own decision and fill a slot in every requirement.
  const reqs = approval.requirements;
  const assigned = new Map<string, number>();
  const filled = reqs.map(() => 0);
  const people: { person: string; review: Review }[] = [];
  const seen = new Set<string>();
  for (const r of approvals) {
    const person = personOf(r);
    if (seen.has(person)) continue;
    seen.add(person);
    if (trustedIds.has(r.id) || r.decided_via === "resume_payload") {
      for (let j = 0; j < reqs.length; j++) filled[j] = (filled[j] as number) + 1;
      assigned.set(r.id, -1);
      continue;
    }
    people.push({ person, review: r });
  }
  const eligibleFor = (r: Review, req: Requirement) =>
    (r.for_approver === undefined || r.for_approver === req.approver) &&
    (ctx.hostReviewed?.has(req.approver)
      ? structurallyEligible(r.by, req.approver, ctx) && (r.eligible_for ?? []).includes(req.approver)
      : structurallyEligible(r.by, req.approver, ctx));
  const edges = people.map((p) => reqs.map((req) => eligibleFor(p.review, req)));
  const slotOf: number[] = people.map(() => -1);
  const holders = reqs.map(() => [] as number[]);
  const tryAssign = (p: number, visited: Set<number>): boolean => {
    for (let j = 0; j < reqs.length; j++) {
      if (!edges[p]?.[j] || visited.has(j)) continue;
      visited.add(j);
      const req = reqs[j] as Requirement;
      const room = req.quorum - (filled[j] as number) - (holders[j] as number[]).length;
      if (room > 0) {
        (holders[j] as number[]).push(p);
        slotOf[p] = j;
        return true;
      }
      for (const q of [...(holders[j] as number[])]) {
        if (tryAssign(q, visited)) {
          holders[j] = (holders[j] as number[]).filter((x) => x !== q);
          (holders[j] as number[]).push(p);
          slotOf[p] = j;
          return true;
        }
      }
    }
    return false;
  };
  for (let p = 0; p < people.length; p++) tryAssign(p, new Set());
  people.forEach((p, k) => {
    if ((slotOf[k] as number) >= 0) assigned.set(p.review.id, slotOf[k] as number);
  });
  return {
    assigned,
    satisfied: reqs.map((req, j) => (filled[j] as number) + (holders[j] as number[]).length >= req.quorum),
  };
}

/** Recompute which requirements are satisfied by distinct eligible approvers whose review matches the target digest. */
export function satisfy(
  approval: Approval,
  ctx: AssignContext,
  trustedIds: ReadonlySet<string> = new Set(),
): Requirement[] {
  const { satisfied } = assignReviews(approval, ctx, trustedIds);
  return approval.requirements.map((req, i) => ({ ...req, satisfied: satisfied[i] === true }));
}

function selfApprovalAllowed(names: readonly string[], approvers: ReadonlyMap<string, ApproverSpec>): boolean {
  return names.length > 0 && names.every((n) => approvers.get(n)?.selfApproval === true);
}

/** Apply one review to a pending approval. Pure: returns the next approval (version + 1) or why not. */
export function applyReview(approval: Approval, review: Review, ctx: ReviewContext): ReviewOutcome {
  // Idempotency first: a replayed answer is a duplicate even after the approval was decided.
  if (approval.reviews.some((r) => r.id === review.id)) return { kind: "duplicate", approval };
  if (approval.status !== "pending") {
    return {
      kind: "conflict",
      approval,
      code: "hitl.already_decided",
      message: `Approval is already ${approval.status}${approval.decided_by ? ` by ${approval.decided_by}` : ""}`,
    };
  }
  if (ctx.now >= Date.parse(approval.expires_at)) {
    return { kind: "rejected", approval, code: "hitl.expired", message: "Approval has expired" };
  }
  const target = approval.granted_digest ?? approval.action_digest;
  if (review.digest !== target) {
    return {
      kind: "rejected",
      approval,
      code: "hitl.digest_mismatch",
      message: "The review is for a different version of this action",
    };
  }
  if (!reviewerNamed(review.by)) return { kind: "rejected", approval, ...BAD_REVIEWER };
  const names = [...new Set(approval.requirements.map((r) => r.approver))];
  // Self-approval runs before membership, so a host reviewer is never asked about the requester themself.
  const declared = names.filter((n) => structurallyEligible(review.by, n, ctx));
  if (
    !ctx.trusted &&
    ctx.reviewerIdentity &&
    ctx.actorIdentity &&
    ctx.reviewerIdentity === ctx.actorIdentity &&
    !selfApprovalAllowed(declared, ctx.approvers)
  ) {
    return {
      kind: "rejected",
      approval,
      code: "hitl.self_approval",
      message: "The requester cannot approve their own action",
    };
  }
  const eligibleNames = ctx.trusted ? names : names.filter((n) => eligible(review.by, n, ctx));
  if (eligibleNames.length === 0) {
    return {
      kind: "rejected",
      approval,
      code: "hitl.not_a_member",
      message: `${review.by} may not answer this approval`,
    };
  }
  const at = isoTimestamp(ctx.now);
  const recorded: Review = {
    ...review,
    ...(ctx.hostReviewed && ctx.hostReviewed.size > 0 && !ctx.trusted ? { eligible_for: eligibleNames } : {}),
    at: review.at ?? at,
    ...(review.edited_args !== undefined && ctx.edit ? { edit_digest: ctx.edit.digest } : {}),
    ...(ctx.reviewerIdentity && ctx.reviewerIdentity !== review.by ? { identity: ctx.reviewerIdentity } : {}),
  };
  const base: Approval = { ...approval, reviews: [...approval.reviews, recorded], version: approval.version + 1 };

  if (review.answer === "escalate") return { kind: "accepted", approval: base, decided: false };
  if (review.answer === "deny") {
    return {
      kind: "accepted",
      decided: true,
      approval: {
        ...base,
        status: "denied",
        decided_at: at,
        decided_by: review.by,
        message: review.message ?? review.reason ?? null,
      },
    };
  }
  let next = base;
  if (review.edited_args !== undefined) {
    if (!approval.edits) {
      return {
        kind: "rejected",
        approval,
        code: "hitl.edits_not_allowed",
        message: "This approval does not allow edits",
      };
    }
    // An edit that still carries a redaction marker would run the marker in place of the secret.
    if (hasRedactionMarker(review.edited_args)) return { kind: "rejected", approval, ...EDIT_TOUCHES_REDACTED };
    const edit = ctx.edit;
    if (!edit) throw new Error("applyReview: edited_args needs ctx.edit (the gate re-evaluates the edited action)");
    if (edit.effect === "deny") {
      return {
        kind: "accepted",
        decided: true,
        approval: {
          ...base,
          status: "denied",
          decided_at: at,
          decided_by: review.by,
          message: `The edited action is denied by policy: ${edit.reason}`,
        },
      };
    }
    const have = new Set(approval.requirements.flatMap(pairsOf));
    const added = edit.requirements
      .filter((r) => pairsOf(r).some((p) => !have.has(p)))
      .map((r) => ({ ...r, satisfied: false }));
    next = {
      ...base,
      granted_args: edit.args,
      granted_digest: edit.digest,
      requirements: [...approval.requirements, ...added],
    };
  }
  const trustedIds = new Set(ctx.trusted ? [review.id] : []);
  const requirements = satisfy(next, ctx, trustedIds);
  next = { ...next, requirements };
  if (requirements.every((r) => r.satisfied)) {
    next = {
      ...next,
      status: "approved",
      decided_at: at,
      decided_by: review.by,
      use_by: isoTimestamp(ctx.now + ctx.useByMs),
    };
    return { kind: "accepted", approval: next, decided: true };
  }
  return { kind: "accepted", approval: next, decided: false };
}

/** Lazy expiry: a pending approval past its deadline becomes expired (or approved, for veto-style on_timeout: allow). */
export function expireIfDue(approval: Approval, now: number, useByMs: number): Approval | null {
  if (approval.status !== "pending" || now < Date.parse(approval.expires_at)) return null;
  const at = isoTimestamp(now);
  if (approval.on_timeout === "allow") {
    return {
      ...approval,
      status: "approved",
      version: approval.version + 1,
      decided_at: at,
      decided_by: "timeout",
      use_by: isoTimestamp(now + useByMs),
    };
  }
  return {
    ...approval,
    status: "expired",
    version: approval.version + 1,
    decided_at: at,
    decided_by: "timeout",
    message: approval.message ?? "The approval request expired",
  };
}

export function cancel(approval: Approval, reason: string, now: number, by = "system"): Approval | null {
  if (approval.status !== "pending") return null;
  return {
    ...approval,
    status: "cancelled",
    version: approval.version + 1,
    decided_at: isoTimestamp(now),
    decided_by: by,
    message: reason,
  };
}
