import { queryPath } from "@viewportai/core";
import { hiddenPaths } from "../channel/hidden.js";
import type { ApprovalRequest } from "../channel/types.js";
import { pathTarget } from "../policy/evaluate.js";
import type { ApproverSpec } from "../policy/normalize.js";
import type { Approval } from "../types.js";

/** Resolve an approver's `to:`: a literal, or a JSONPath over the action (`$.context.account_owner`). */
export function resolveTo(spec: ApproverSpec | undefined, approval: Approval): string | null {
  const to = spec?.to;
  if (to === undefined) return null;
  if (!to.startsWith("$")) return to;
  const nodes = queryPath(pathTarget(approval.action), to);
  const v = nodes.length === 1 ? nodes[0] : undefined;
  return typeof v === "string" && v.length > 0 ? v : null;
}

/** What a channel renders for one requirement of an approval. Args are the stored (redacted) args. */
export function approvalRequest(approval: Approval, approver: string, spec: ApproverSpec | undefined): ApprovalRequest {
  const args = approval.granted_args ?? approval.action.args ?? {};
  const hidden = hiddenPaths(args);
  return {
    approval_id: approval.id,
    tool: approval.action.tool,
    args,
    args_digest: approval.args_digest,
    digest: approval.granted_digest ?? approval.action_digest,
    risk: approval.decision.risk,
    rules: approval.decision.rules,
    reason: approval.decision.reason ?? "",
    requester: approval.action.actor?.id ?? null,
    tenant: approval.tenant,
    expires_at: approval.expires_at,
    approver,
    to: resolveTo(spec, approval),
    edits: approval.edits,
    redacted: approval.redacted === true,
    ...(hidden.length > 0 ? { hidden } : {}),
    answers: ["approve", "deny"],
  };
}
