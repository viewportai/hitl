import { isoTimestamp, parseDuration } from "@viewportai/core";
import { matchDigest } from "../digest.js";
import {
  type Action,
  type Approval,
  type Grant,
  type GrantSpec,
  type Requirement,
  requirementRules,
} from "../types.js";

/** Default lifetime of a remembered approval. */
export const DEFAULT_GRANT_TTL = "8h";

/** The scope key an action has for a grant scope: `session:<session_id>`, `thread:<thread_id>`, `actor:<id>`. */
export function scopeKey(scope: GrantSpec["scope"], action: Action): string | null {
  const ctx = action.context ?? {};
  const v = scope === "actor" ? action.actor?.id : scope === "session" ? ctx.session_id : ctx.thread_id;
  return typeof v === "string" && v.length > 0 ? v : null;
}

/** Every `<scope>:<key>` this action can match grants under. */
export function scopeKeys(action: Action): string[] {
  const out: string[] = [];
  for (const s of ["session", "thread", "actor"] as const) {
    const k = scopeKey(s, action);
    if (k !== null) out.push(`${s}:${k}`);
  }
  return out;
}

/**
 * Build the grant a `remember` review asks for, or null when the action has no key for that scope or there is
 * nothing to grant. `requirements` are the requirements this reviewer's own review satisfied (N1); only quorum-1
 * ones are grantable, each pair recorded with `quorum: 1`.
 */
export function grantFrom(
  approval: Approval,
  spec: GrantSpec,
  id: string,
  now: number,
  requirements: readonly Requirement[] = approval.requirements,
): Grant | null {
  const key = scopeKey(spec.scope, approval.action);
  if (key === null) return null;
  const pairs = requirements
    .filter((r) => r.quorum === 1)
    .flatMap((r) => requirementRules(r).map((rule) => ({ rule, approver: r.approver, quorum: 1 })));
  if (pairs.length === 0) return null;
  const match = spec.match ?? "exact";
  return {
    id,
    tenant: approval.tenant,
    scope: spec.scope,
    scope_key: key,
    tool: approval.action.tool,
    match,
    action_digest: match === "exact" ? matchDigest(approval.action, approval.args_digest, approval.bound_paths) : null,
    approval_id: approval.id,
    requirements: pairs,
    created_at: isoTimestamp(now),
    expires_at: isoTimestamp(now + parseDuration(spec.ttl ?? DEFAULT_GRANT_TTL)),
    revoked_at: null,
  };
}
