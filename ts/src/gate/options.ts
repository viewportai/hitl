/** Gate options, per-call options and the gated-tool marker. */

import type { Clock, IdGenerator, SinkLike, Tool, ToolContext } from "@viewportai/core";
import type { Approver } from "../approvers/index.js";
import type { Authorization } from "../authorization.js";
import type { Channel } from "../channel/types.js";
import type { HitlError } from "../errors.js";
import type { Gate } from "../gate.js";
import type { PolicyInput } from "../policy/policy.js";
import type { HitlStore, ReceiptStore } from "../store/types.js";
import type { Action, Approval, Effect, Review } from "../types.js";

/** Structured, silent by default. Args and results are never logged at info level. */
export interface Logger {
  debug?(message: string, fields?: Record<string, unknown>): void;
  info?(message: string, fields?: Record<string, unknown>): void;
  warn?(message: string, fields?: Record<string, unknown>): void;
  error?(message: string, fields?: Record<string, unknown>): void;
}

/** A named risk scorer: `(action) => 0..100`. Errors and timeouts score 100 (unknown means risky). */
export type Scorer = (action: Readonly<Action>) => number | Promise<number>;

/** Maps a principal (`slack:U01ABC`, `user:42`) to a canonical person id, for the self-approval check. */
export type IdentityResolver =
  | ((principal: string) => string | null | undefined | Promise<string | null | undefined>)
  | Readonly<Record<string, string>>;

/** The approver a reviewer is asked about: its name and what YAML declared. */
export interface ApproverRef {
  readonly name: string;
  readonly permission?: string;
  readonly members?: readonly string[];
}

/** `(approver, identity, approval) => boolean`: may `identity` answer for `approver` on this approval? */
export type Reviewer = (approver: ApproverRef, identity: string, approval: Approval) => boolean | Promise<boolean>;

export type GateMode = "wait" | "suspend";

/**
 * Resolves the policy for one tenant (`null`: an action without a tenant). Returns a `Policy`, a path or list of
 * paths, or an inline document. Parsed policies are cached by content (a `Policy`'s digest, a document's JCS digest,
 * a path), never by tenant. A resolver that throws, times out or returns something invalid denies that tenant's
 * actions with `hitl.policy_unavailable`.
 */
export type PolicyResolver = (tenant: string | null) => PolicyInput | Promise<PolicyInput>;

export interface GateOptions {
  /** A path, folder, list, inline document, shorthand mapping or `Policy`. Default: `policies/` (Node). */
  policy?: PolicyInput;
  /** Per-tenant policies. Replaces `policy`: pass one or the other. */
  policyResolver?: PolicyResolver;
  /** Per resolver call. Default 5000 ms, on the gate's clock. */
  policyResolverTimeoutMs?: number;
  /** Overrides the policy files' `default`. */
  default?: Effect;
  /** Approvals, limits and grants. Default: `memory()`. */
  store?: HitlStore;
  /** Channels referenced by name from YAML approvers. */
  channels?: readonly Channel[];
  /** Approvers registered in code, by the name YAML uses (`approver: kyc`). */
  approvers?: Readonly<Record<string, Approver>> | readonly Approver[];
  /** Channel used by the implicit `default` approver. Default: the terminal (TTY), else the only channel. */
  defaultChannel?: string;
  /** Hash-chained receipts: a JSONL path (Node), a ReceiptStore, or `true` for the store's own receipts. */
  receipts?: string | ReceiptStore | boolean;
  /** Deny when a pre-execution receipt cannot be written. Default: true when receipts are on. */
  receiptsRequired?: boolean;
  /** Default `wait`. Adapters pick per call. */
  mode?: GateMode;
  /**
   * Maps a principal to a person for self-approval and distinct-reviewer checks. A function that throws, returns
   * no string, or exceeds `identitiesTimeoutMs` rejects the review (`hitl.identity_unavailable`); without a resolver,
   * raw ids are compared (best effort).
   */
  identities?: IdentityResolver;
  /** Per identities call. Default 5000 ms, on the gate's clock. */
  identitiesTimeoutMs?: number;
  /**
   * Host decision on who may answer: called for approvers whose YAML `members` is `{ permission }` (the host
   * decides) or a list (list membership AND the host's yes). Errors and timeouts reject (`hitl.not_a_member`).
   */
  reviewer?: Reviewer;
  /** Per reviewer call. Default 5000 ms, on the gate's clock. */
  reviewerTimeoutMs?: number;
  scorers?: Readonly<Record<string, Scorer>>;
  /** Per scorer. Default 1000 ms. */
  scorerTimeoutMs?: number;
  /**
   * Runs before args are persisted or sent to a channel. Digests always cover the unredacted args. Default: mask
   * secrets (`redactSecrets`: keys like `password`, `token`, `authorization`, and values like `Bearer ...`, `sk-...`).
   * `false` stores and shows args as given.
   */
  redact?: ((args: unknown, action: Readonly<Action>) => unknown) | false;
  /**
   * Key for the default redaction markers (`[redacted hmac:...]`), at least 16 bytes. Default
   * `VIEWPORT_REDACT_KEY` (`VIEWPORT_HITL_REDACT_KEY` is a deprecated alias), else a key kept in the store per tenant, else a random key per gate. Pass one from a
   * secret manager in production: a reader of the store's secrets could brute-force low-entropy masked values.
   */
  redactKey?: string | Uint8Array;
  /** What to tell the model on refusal. */
  denyMessage?: (authorization: Authorization) => string;
  /**
   * Runs after every terminal transition, at least once: a hook that throws is retried with backoff on the gate's
   * clock (`hookRetry`), so hooks must be idempotent (key on `approval.id`). The shipped resumers are.
   */
  onDecided?: (approval: Approval) => void | Promise<void>;
  /** Retries for failed `onDecided` hooks. Default `{ attempts: 5, backoff: "1s" }` (doubling, capped at 5m). */
  hookRetry?: { attempts?: number; backoff?: string };
  /** `hitl.receipt_lost` and other errors that cannot fail the call. */
  onError?: (error: HitlError) => void;
  logger?: Logger;
  /** Emit `approval` events here instead of the ambient sink. */
  sink?: SinkLike;
  clock?: Clock;
  ids?: IdGenerator;
  /** Merged under every action's `context` (e.g. `{ env: "production" }`). */
  context?: Readonly<Record<string, unknown>>;
  tenant?: string;
  /** Approval timeout when neither rule nor approver sets one. Default `1h`. */
  defaultTimeout?: string;
  /**
   * How long a consume under a key the gate derived (adapter, scope, call id) holds it. While the lease is live a
   * second consume of the same call is refused (`hitl.execution_in_progress`, retryable); after it, the next consume
   * takes over once. Host-passed `executionKey`s are re-entrant instead. Default `5m`.
   */
  executionLease?: string;
  /** How long a limit reservation lives if the process dies before commit. Default `15m`. */
  reservationTtl?: string;
  /** Invariant enforcement: history bounds and whether the gate's own outcomes satisfy approval selectors. */
  invariants?: {
    /** Events kept per scope; the oldest are dropped. Default 10000. */
    maxEntries?: number;
    /** Drop history older than this Duration (`30d`). Default: keep by count only. */
    retention?: string;
    /** A policy allow counts as this call's `allowed` approval outcome. Default true. */
    ownApprovals?: boolean;
  };
  /** How often a waiting approval pulls status from channels that support it (`Channel.status`). Default `30s`. */
  statusInterval?: string;
  /** Wait-mode polling bounds when the store cannot push. */
  pollMs?: { min: number; max: number };
}

export interface AuthorizeOptions {
  /** Wait for a terminal status (default: the gate's mode). `false` returns `pending` immediately. */
  wait?: boolean;
  /** Caller idempotency key. Required in suspend mode when the action has no `call_id`. */
  key?: string;
  /** Adapter slug and scope for the default key `<adapter>:<scope>:<call_id>`. */
  adapter?: string;
  scope?: string;
  /** Consume the approval and reserve limits now (default true). Native hooks pass false; the execution wrapper consumes. */
  consume?: boolean;
  /**
   * Create an approval when the action needs one (default true). `false` only redeems an existing approval for
   * this exact action: with none, the call is refused (`hitl.not_approved`) and nobody is notified. Execution
   * wrappers use it through `gate.redeem`.
   */
  create?: boolean;
  /**
   * Durable execution key. A consume under a key is recorded; consuming again with the same key and action
   * returns the same granted Authorization (crash recovery), and `gate.settle(key)` settles it from any process.
   * Default: `<adapter>:<scope>:<call_id>:<action_digest>` when `adapter` and a call id are given, else generated.
   * `"call_id"` means the action's `call_id` is the key, and the approval is bound to it (as `bindExecutionKey`).
   */
  executionKey?: string;
  /**
   * Bind the approval this call creates to one execution key: any consume with another key (or none) is refused with
   * `hitl.execution_key_mismatch`. Stored on the approval; set when the request is created.
   */
  bindExecutionKey?: string;
  /** Id of the recorded `tool_call` event this action belongs to (set by `gate.wrap`; adapters may pass it). */
  toolCallId?: string;
  signal?: AbortSignal;
  /** What an adapter needs to resume, stored on the approval. */
  resume?: Record<string, unknown>;
  /** Trace context stored on the approval (links spans across a suspend). */
  trace?: Record<string, unknown>;
  /** The tool's input schema: args that fail it are denied with `hitl.invalid_args` before any rule runs. */
  inputSchema?: Record<string, unknown>;
  /**
   * The framework tool's JSON Schema, used only to find declared secrets (`x-viewport-secret`, `writeOnly`,
   * `format: password`) for masking, never to validate. Adapters pass it. Defaults to `inputSchema`.
   */
  secretsSchema?: Record<string, unknown>;
  sink?: SinkLike;
}

export interface RespondOptions {
  /** Count this review for every requirement (trusted resume payloads, `trust_resume`). Recorded on receipts. */
  trusted?: boolean;
  via?: Review["decided_via"];
  /** The review counts only toward this approver's requirement (signed web links carry it). */
  forApprover?: string;
}

export interface PolicyInfo {
  digest: string;
  files: readonly string[];
  rules: number;
}

/** Options for `gate.tool({...})`, on top of core's `defineTool` shape. */
export interface GatedToolOptions {
  /** Resource id for the action, e.g. `(args) => \`order:${args.order_id}\``. */
  resource?: (args: never) => string | undefined;
  /** Extra context for every call of this tool. */
  context?: Readonly<Record<string, unknown>>;
}

/** A gated callable: call it like a function, pass it anywhere a core `Tool` goes. */
export type GatedTool<A, R> = ((args: A, context?: ToolContext) => Promise<R>) &
  Tool<A, R> & { readonly tool: Tool<A, R> };

export const GATED = Symbol.for("viewportai.hitl.gated");

interface GatedMark {
  readonly gate: Gate;
  readonly tool: Tool;
}

/** If `tool` is gated, the gate and the original (ungated) tool. Adapters unwrap so a call is never gated twice. */
export function gatedBy(tool: unknown): GatedMark | undefined {
  if ((typeof tool !== "object" && typeof tool !== "function") || tool === null) return undefined;
  return (tool as { [GATED]?: GatedMark })[GATED];
}

/** Per-call options adapters pass through `ToolContext.attributes.hitl`. */
export interface ToolCallOptions extends AuthorizeOptions {
  actor?: Action["actor"];
  tenant?: string;
  context?: Record<string, unknown>;
  resource?: string;
}

const OPTION_KEYS = new Set([
  "policy",
  "policyResolver",
  "policyResolverTimeoutMs",
  "store",
  "channels",
  "approvers",
  "defaultChannel",
  "receipts",
  "receiptsRequired",
  "mode",
  "identities",
  "identitiesTimeoutMs",
  "reviewer",
  "reviewerTimeoutMs",
  "scorers",
  "scorerTimeoutMs",
  "redact",
  "redactKey",
  "denyMessage",
  "onDecided",
  "hookRetry",
  "onError",
  "logger",
  "sink",
  "clock",
  "ids",
  "context",
  "tenant",
  "defaultTimeout",
  "reservationTtl",
  "executionLease",
  "pollMs",
  "statusInterval",
  "default",
]);

const EFFECTS = new Set(["allow", "ask", "deny"]);

/** An object is a policy document (not options) when it has `rules`/`version` or every value is an effect. */
export function isPolicyDocument(v: Record<string, unknown>): boolean {
  if ("rules" in v || "version" in v || "tests" in v || "$schema" in v || "risk" in v) return true;
  const entries = Object.entries(v);
  if (entries.length > 0 && entries.every(([, x]) => typeof x === "string" && EFFECTS.has(x))) return true;
  return !Object.keys(v).every((k) => OPTION_KEYS.has(k));
}
