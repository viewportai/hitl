/** Receipt entries the gate writes (DESIGN 9.1). Pure builders. */

import { freezeArgs } from "../digest.js";
import type { Decision } from "../policy/evaluate.js";
import type { ReceiptEntry } from "../receipts/chain.js";
import type { Action, Approval, Review } from "../types.js";
import type { Frozen } from "./internals.js";

export function actionFields(action: Action, frozen: Frozen | null): Pick<ReceiptEntry, "action" | "tenant"> {
  let argsDigest: string;
  try {
    argsDigest = frozen?.argsDigest ?? freezeArgs(action.args).digest;
  } catch {
    argsDigest = "sha256:unavailable";
  }
  return {
    action: {
      tool: action.tool,
      args_digest: argsDigest,
      ...(frozen ? { action_digest: frozen.digest } : {}),
      ...(action.call_id !== undefined ? { call_id: action.call_id } : {}),
      ...(action.actor?.id !== undefined ? { actor_id: action.actor.id } : {}),
    },
    ...(action.tenant !== undefined ? { tenant: action.tenant } : {}),
  };
}

export function decisionEntry(
  action: Action,
  frozen: Frozen | null,
  d: Decision,
  phase: "authorize" | "consume",
  code?: string,
): ReceiptEntry {
  return {
    kind: "decision",
    phase,
    ...actionFields(action, frozen),
    policy_digest: d.policy_digest,
    rules: [...d.rules],
    effect: d.effect,
    risk: d.risk,
    ...(code ? { code } : {}),
  };
}

export function approvalEntry(kind: "approval_requested" | "approval_decided", a: Approval): ReceiptEntry {
  return {
    kind,
    approval_id: a.id,
    action: {
      tool: a.action.tool,
      args_digest: a.args_digest,
      action_digest: a.action_digest,
      ...(a.action.call_id !== undefined ? { call_id: a.action.call_id } : {}),
      ...(a.action.actor?.id !== undefined ? { actor_id: a.action.actor.id } : {}),
    },
    ...(a.tenant !== null ? { tenant: a.tenant } : {}),
    policy_digest: a.decision.policy_digest,
    rules: [...a.decision.rules],
    effect: a.decision.effect,
    risk: a.decision.risk,
    status: a.status,
    ...(a.decided_by ? { decided_by: a.decided_by } : {}),
    ...(a.granted_digest ? { granted_digest: a.granted_digest } : {}),
  };
}

export function responseEntry(a: Approval, r: Review, code?: string): ReceiptEntry {
  return {
    kind: "approval_response",
    approval_id: a.id,
    ...(a.tenant !== null ? { tenant: a.tenant } : {}),
    review_id: r.id,
    answer: r.answer,
    by: r.by,
    ...(r.decided_via ? { decided_via: r.decided_via } : {}),
    digest: r.digest,
    ...(r.edited_args !== undefined ? { edited: true } : {}),
    ...(code ? { code } : { status: a.status }),
  };
}
