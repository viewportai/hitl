/**
 * Wire shapes. Keys are snake_case because these are Viewport documents (FOUNDATIONS 4): they cross processes,
 * languages and files unchanged. Function options elsewhere are camelCase.
 */

export type Effect = "allow" | "ask" | "deny";
export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "cancelled";
export type AuthorizationStatus = "allowed" | "approved" | "denied" | "expired" | "cancelled" | "pending";
export type Answer = "approve" | "deny" | "escalate";

/** Who the agent acts for. */
export interface Actor {
  id: string;
  kind?: string;
  roles?: string[];
  [key: string]: unknown;
}

/** A proposed side effect under review. */
export interface Action {
  tool: string;
  args?: unknown;
  call_id?: string;
  actor?: Actor;
  resource?: string;
  tenant?: string;
  context?: Record<string, unknown>;
  /** Computed by the gate from named scorers; 0..100. */
  risk?: number;
}

export interface Requirement {
  rule: string;
  approver: string;
  quorum: number;
  satisfied?: boolean;
}

export interface GrantSpec {
  scope: "session" | "thread" | "actor";
  ttl?: string;
  match?: "exact" | "tool";
}

/** One answer to an approval, from a person through a channel or from a code approver. */
export interface Review {
  id: string;
  answer: Answer;
  by: string;
  at?: string;
  reason?: string;
  /** Returned to the model on deny. */
  message?: string;
  edited_args?: unknown;
  remember?: GrantSpec;
  /** The action digest the reviewer saw. A mismatch is rejected. */
  digest: string;
  decided_via?: "channel" | "resume_payload" | "cli" | "code" | "api";
  /** Set by the gate when a host reviewer decided membership: the approvers this review counts for. */
  eligible_for?: string[];
  /** Set by the gate on an approve with edits: the digest of the edited action this review produced. */
  edit_digest?: string;
}

export interface Delivery {
  channel: string;
  approver: string;
  ref?: string;
  at: string;
}

export interface DecisionRecord {
  effect: Effect;
  rules: string[];
  reason?: string;
  risk: number;
  policy_digest: string;
}

/** Durable record of a human decision, bound to an action digest. Machine record: unknown fields survive. */
export interface Approval {
  id: string;
  idempotency_key: string;
  status: ApprovalStatus;
  version: number;
  tenant: string | null;
  action: Action;
  args_digest: string;
  action_digest: string;
  decision: DecisionRecord;
  requirements: Requirement[];
  reviews: Review[];
  granted_args: unknown;
  granted_digest: string | null;
  requested_at: string;
  expires_at: string;
  on_timeout: "deny" | "allow";
  decided_at: string | null;
  decided_by: string | null;
  use_by: string | null;
  consumed_at: string | null;
  message: string | null;
  edits: boolean;
  /** The `redact` hook changed the stored args (Console H6). Absent on records written before it existed. */
  redacted?: boolean;
  deliveries: Delivery[];
  resume: Record<string, unknown> | null;
  trace: Record<string, unknown> | null;
  /** Context and actor paths bound into `action_digest` when it was computed (2.1). */
  bound_paths: string[];
  /** Discriminator used instead of `call_id` (caller key in suspend mode, random nonce in wait mode). */
  nonce: string | null;
  /** Set when `use_by` passed unused and the action was asked again: the id of the newer approval. */
  superseded_by: string | null;
  /** The execution key whose consume used this approval (D1); set with `consumed_at`. */
  execution_key?: string;
  [key: string]: unknown;
}

/** What a caller may write in a review: the gate fills `id` (generated) and `digest` (current) when absent. */
export type ReviewInput = Omit<Review, "id" | "digest" | "by"> & { id?: string; digest?: string; by?: string };

export interface Grant {
  id: string;
  tenant: string | null;
  scope: GrantSpec["scope"];
  scope_key: string;
  tool: string;
  match: "exact" | "tool";
  action_digest: string | null;
  approval_id: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export const TERMINAL: ReadonlySet<ApprovalStatus> = new Set(["approved", "denied", "expired", "cancelled"]);
export const isTerminal = (s: ApprovalStatus): boolean => TERMINAL.has(s);
