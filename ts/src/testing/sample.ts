import { isoTimestamp } from "@viewportai/core";
import type { Approval } from "../types.js";

const T0 = Date.UTC(2026, 10, 25, 10, 0, 0);
let seq = 0;

/** A minimal valid approval record for store tests. */
export function sampleApproval(over: Partial<Approval> = {}): Approval {
  seq++;
  const id = over.id ?? `apr_contract_${Date.now().toString(36)}_${seq}`;
  return {
    id,
    idempotency_key: `key:${id}`,
    status: "pending",
    version: 1,
    tenant: null,
    action: { tool: "issue_refund", args: { amount: 900 } },
    args_digest: `sha256:${"a".repeat(64)}`,
    action_digest: `sha256:${"b".repeat(64)}`,
    decision: { effect: "ask", rules: ["large"], reason: "big", risk: 0, policy_digest: `sha256:${"c".repeat(64)}` },
    requirements: [{ rule: "large", approver: "default", quorum: 1, satisfied: false }],
    reviews: [],
    granted_args: null,
    granted_digest: null,
    requested_at: isoTimestamp(T0 + seq),
    expires_at: isoTimestamp(T0 + 3_600_000),
    on_timeout: "deny",
    decided_at: null,
    decided_by: null,
    use_by: null,
    consumed_at: null,
    message: null,
    edits: false,
    deliveries: [],
    resume: null,
    trace: null,
    bound_paths: [],
    nonce: null,
    superseded_by: null,
    ...over,
  };
}
