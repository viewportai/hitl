import type { Approval, Delivery, ReviewInput } from "../types.js";

/** What a channel renders. Args are redacted; digests are over the unredacted frozen args. */
export interface ApprovalRequest {
  approval_id: string;
  tool: string;
  /** Redacted args (the `redact` hook ran). */
  args: unknown;
  args_digest: string;
  /** The digest a reviewer must echo back: the action digest, or the edited action's digest after an edit. */
  digest: string;
  risk: number;
  rules: string[];
  /** Rule reasons from the policy, never model-written text. */
  reason: string;
  /** The actor id the agent acts for. */
  requester: string | null;
  tenant: string | null;
  expires_at: string;
  /** The approver (requirement) this delivery is for, and its resolved destination (`to:`). */
  approver: string;
  to: string | null;
  edits: boolean;
  /** The `redact` hook changed the args shown here. Always set by the gate; never offer edits unless `edits`. */
  redacted?: boolean;
  /** Paths in `args` whose values are hidden (masked), for the "N values hidden" line every card shows. */
  hidden?: string[];
  answers: readonly ("approve" | "deny")[];
  /** Signed response links by answer, when a `web` channel is configured. */
  links?: Readonly<Record<string, string>>;
}

export interface DeliveryContext {
  signal?: AbortSignal;
}

/** What `deliver` reports back; the gate adds approver and time and records it on the approval. */
export interface Delivered {
  channel: string;
  ref?: string;
}

/** Where approvals are shown and answered: CLI, Slack, webhook, web links, your own. */
export interface Channel {
  readonly name: string;
  /** What kind of channel this is (`webhook`, `slack`, `console`, `web`, `terminal`): used by checks such as lint. */
  readonly kind?: string;
  /** Show the request. Returns a reference (message ts, delivery id) used for later updates. */
  deliver?(request: ApprovalRequest, ctx: DeliveryContext): Promise<{ ref?: string } | undefined>;
  /** Reflect the final status in place (edit the Slack card). */
  update?(approval: Approval, deliveries: readonly Delivery[]): Promise<void>;
  /** Interactive channels answer in process (the terminal). `null` means no answer was given. */
  prompt?(request: ApprovalRequest, signal: AbortSignal): Promise<ReviewInput | null>;
  /** Inbound callbacks, mounted by `gate.webhooks()` under `/<name>`. */
  receiver?(): Receiver;
  /** Signed response links for a request (the `web` channel); the gate adds them to every other delivery. */
  links?(request: ApprovalRequest): Promise<Record<string, string>>;
  /**
   * Status pull: ask the far side for answers it holds for one delivery, in case a callback was lost.
   * Returns authenticated reviews, each with a stable `id` (the same id its callback would carry, so a review that
   * arrives both ways counts once); reviews without an id are ignored. Used by the wait loop and `sweep()`.
   */
  status?(query: StatusQuery, ctx: DeliveryContext): Promise<readonly ReviewInput[]>;
}

/** What `Channel.status` is asked about. */
export interface StatusQuery {
  approval_id: string;
  /** The digest reviews must bind to. */
  digest: string;
  delivery: Delivery;
}

/** The status document `gate.webhooks()` serves at `GET <channel>/approvals/<id>`. No args. */
export interface ApprovalStatusDoc {
  approval_id: string;
  status: Approval["status"];
  version: number;
  tenant: string | null;
  tool: string;
  digest: string;
  requested_at: string;
  expires_at: string;
  decided_at: string | null;
  decided_by: string | null;
  message: string | null;
  requirements: { approver: string; quorum: number; satisfied: boolean }[];
}

/** The raw inbound request a receiver verifies. The body is exactly what arrived: signatures cover it. */
export interface InboundRequest {
  method: string;
  /** Path after `/<channel name>`, e.g. `""` or `/approve`. */
  path: string;
  headers: Headers;
  body: string;
  query: URLSearchParams;
}

export interface InboundResponse {
  status: number;
  headers?: Record<string, string>;
  body?: string;
}

export interface Verified {
  readonly ok: true;
  readonly request: InboundRequest;
  /** Whatever the receiver extracted while verifying (parsed claims, payload). */
  readonly data?: unknown;
}

export interface Rejected {
  readonly ok: false;
  readonly status: number;
  readonly code: string;
  readonly reason: string;
}

/** What a verified callback means: a review for an approval, or a direct reply (Slack url_verification). */
export type Inbound =
  | {
      approvalId: string;
      review: ReviewInput;
      /** The one approver this review may count for (a signed web link's `approver` claim). */
      approver?: string;
    }
  | { reply: InboundResponse };

/** Inbound callbacks: verify the signature over the raw body first, then parse into a review. */
export interface Receiver {
  verify(req: InboundRequest, now: number): Promise<Verified | Rejected>;
  parse(verified: Verified): Promise<Inbound>;
  /** Render the outcome for the caller (default: JSON `{ status }`). */
  reply?(result: RespondResult, verified: Verified): InboundResponse | Promise<InboundResponse>;
  /**
   * Authenticate a status read, `GET <channel>/approvals/<id>`. Absent: the channel serves no status.
   * Unauthenticated requests get 401 and never any data.
   */
  verifyStatus?(req: InboundRequest, approvalId: string, now: number): Promise<Verified | Rejected>;
  /** Render (and sign) the status document. Default: plain JSON `{ type: "approval.status", data }`. */
  statusReply?(status: ApprovalStatusDoc, verified: Verified): InboundResponse | Promise<InboundResponse>;
}

export type RespondResult =
  | { status: "accepted"; approval: Approval; decided: boolean }
  | { status: "duplicate"; approval: Approval }
  | { status: "conflict"; approval: Approval; code: string; message: string }
  | { status: "rejected"; approval: Approval; code: string; message: string }
  | { status: "not_found" };

export const isRejected = (v: Verified | Rejected): v is Rejected => !v.ok;
