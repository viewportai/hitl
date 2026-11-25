import { SpecError, type SpecIssue, ViewportError } from "@viewportai/core";
import type { Authorization } from "./authorization.js";
import type { Approval, AuthorizationStatus } from "./types.js";

/** A policy document is invalid. Raised at load time, never at evaluation time. */
export class PolicyError extends SpecError {
  constructor(issues: readonly SpecIssue[], subject?: string) {
    super(issues, { code: "hitl.policy_invalid", ...(subject !== undefined ? { subject } : {}) });
  }
}

/** Misuse or a broken world: `hitl.store_unavailable`, `hitl.channel_failed`, `hitl.signature_invalid`... */
export class HitlError extends ViewportError {}

/** The minimal view of an authorization that the errors carry (avoids a module cycle). */
export interface AuthorizationLike {
  readonly status: AuthorizationStatus;
  readonly message: string;
  readonly approval: Approval | null;
}

/** A gated call that must stop the tool was not granted: policy deny, human deny, expiry or cancel. */
export class ActionDenied extends ViewportError {
  /** The full outcome: decision (rules, reason), refusal `code`, approval. */
  readonly authorization: Authorization;
  readonly status: AuthorizationStatus;
  constructor(authorization: Authorization) {
    super("hitl.denied", authorization.message, { details: { status: authorization.status } });
    this.authorization = authorization;
    this.status = authorization.status;
  }
}

/** Suspend mode: the action is waiting for a human. Hosts persist their state and stop; adapters translate it. */
export class ApprovalPending extends ViewportError {
  readonly authorization: Authorization;
  readonly approval: Approval;
  constructor(authorization: Authorization & { approval: Approval }) {
    super("hitl.approval_pending", `Waiting for approval ${authorization.approval.id}`, {
      details: { approval_id: authorization.approval.id },
    });
    this.authorization = authorization;
    this.approval = authorization.approval;
  }
}
