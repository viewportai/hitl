import { emit, type SinkLike } from "@viewportai/core";
import type { Decision } from "./policy/evaluate.js";
import type { Approval, AuthorizationStatus } from "./types.js";

export interface ApprovalEventInput {
  tool: string;
  callId?: string;
  /** The action's tenant (FOUNDATIONS 12.2). */
  tenant?: string;
  status: AuthorizationStatus;
  decision: Decision;
  approval: Approval | null;
  waitMs?: number;
  /** Id of the recorded `tool_call` event under review. */
  toolCallId?: string;
  sink?: SinkLike;
}

/**
 * `approval` events (FOUNDATIONS 2.3, extended): one at suspension (`status: pending`, with `approval_id`) and one at
 * the terminal outcome, linked by `approval_id` (DESIGN D2).
 */
export function emitApproval(e: ApprovalEventInput): void {
  const event: Record<string, unknown> = {
    type: "approval",
    tool_name: e.tool,
    decision: e.decision.effect,
    status: e.status,
    rules: e.decision.rules,
    reason: e.decision.reason,
    risk: e.decision.risk,
  };
  if (e.status !== "pending") event.decided_by = e.approval?.decided_by ?? "policy";
  if (e.callId !== undefined) event.call_id = e.callId;
  if (e.tenant !== undefined) event.tenant = e.tenant;
  if (e.toolCallId !== undefined) event.tool_call_id = e.toolCallId;
  if (e.approval) event.approval_id = e.approval.id;
  if (e.waitMs !== undefined) event.wait_ms = Math.round(e.waitMs);
  // biome-ignore lint/suspicious/noExplicitAny: the ApprovalEvent type is open; extra fields are additive
  emit(event as any, e.sink ? { sink: e.sink } : {});
}
