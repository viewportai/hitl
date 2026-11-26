import { ActionDenied, ApprovalPending } from "./errors.js";
import type { Decision } from "./policy/evaluate.js";
import type { Action, Approval, AuthorizationStatus } from "./types.js";

export interface AuthorizationInit {
  status: AuthorizationStatus;
  action: Action;
  args: unknown;
  decision: Decision;
  approval: Approval | null;
  message: string;
  code?: string | undefined;
  /** True when the approval was consumed and limits reserved: the caller may execute now. */
  consumed?: boolean;
  /** The execution key this grant was recorded under (D1). */
  executionKey?: string;
  settle?: ((ok: boolean, error?: unknown) => Promise<void>) | undefined;
  /** Extend the lease of a derived execution key (N2). */
  renew?: () => Promise<boolean>;
  /** Start renewing on the gate's clock; returns the stop function. */
  keepAlive?: () => () => void;
}

/**
 * What a caller acts on (DESIGN 2.3). A value: denied, expired and pending are outcomes, not exceptions. After
 * executing a granted action call `succeeded()` or `failed(err)` so limit reservations commit or release and the
 * `executed` receipt is written; `gate.wrap` and `gate.tool` do it for you.
 */
export class Authorization {
  readonly status: AuthorizationStatus;
  readonly action: Action;
  readonly decision: Decision;
  readonly approval: Approval | null;
  /** What to tell the model on refusal. */
  readonly message: string;
  /** Machine reason for refusals, e.g. `hitl.no_approver`, `hitl.invalid_args`, `hitl.already_used`. */
  readonly code: string | undefined;
  /** True when this authorization consumed its approval (or reserved limits for an allow). */
  readonly consumed: boolean;
  /** The execution key to settle from any process: `gate.settle(executionKey, { ok })` (D1). */
  readonly executionKey: string | undefined;
  private readonly frozenArgs: unknown;
  private readonly settleFn: ((ok: boolean, error?: unknown) => Promise<void>) | undefined;
  private readonly renewFn: (() => Promise<boolean>) | undefined;
  private readonly keepAliveFn: (() => () => void) | undefined;
  private settled = false;

  constructor(init: AuthorizationInit) {
    this.status = init.status;
    this.action = init.action;
    this.frozenArgs = init.args;
    this.decision = init.decision;
    this.approval = init.approval;
    this.message = init.message;
    this.code = init.code;
    this.consumed = init.consumed ?? false;
    this.executionKey = init.executionKey;
    this.settleFn = init.settle;
    this.renewFn = init.renew;
    this.keepAliveFn = init.keepAlive;
  }

  /** The args to execute with: the approver's edited args when there were edits. A fresh mutable copy each time. */
  get args(): unknown {
    return this.frozenArgs === undefined ? undefined : structuredClone(this.frozenArgs);
  }

  /**
   * Extend this grant's execution lease (keys the gate derived are leased, N2). False when the lease was lost to a
   * takeover, or when there is nothing to renew (host keys are not leased).
   */
  async renew(): Promise<boolean> {
    return this.renewFn ? this.renewFn() : false;
  }

  /**
   * Renew the lease every `executionLease / 3` while the effect runs; call the returned function when it ends.
   * Execution wrappers (`gate.wrap` and the adapters) do this for you.
   */
  keepAlive(): () => void {
    return this.keepAliveFn ? this.keepAliveFn() : () => {};
  }

  /** True for refusals worth retrying later (`hitl.execution_in_progress`: the same call is executing elsewhere). */
  get retryable(): boolean {
    return this.code === "hitl.execution_in_progress";
  }

  /** True only for allow, or an ask that ended approved. */
  get granted(): boolean {
    return this.status === "allowed" || this.status === "approved";
  }

  get pending(): boolean {
    return this.status === "pending";
  }

  /** Throws `ActionDenied` or `ApprovalPending` when not granted. Returns `this` for chaining. */
  raiseForStatus(): this {
    if (this.granted) return this;
    if (this.status === "pending" && this.approval)
      throw new ApprovalPending(this as Authorization & { approval: Approval });
    throw new ActionDenied(this);
  }

  /** After execution: commit limit reservations and write the `executed` receipt. Idempotent. */
  async succeeded(): Promise<void> {
    if (this.settled) return;
    this.settled = true;
    await this.settleFn?.(true);
  }

  /** After a failed execution: release limit reservations and record the error type. Idempotent. */
  async failed(error?: unknown): Promise<void> {
    if (this.settled) return;
    this.settled = true;
    await this.settleFn?.(false, error);
  }

  toJSON(): Record<string, unknown> {
    return {
      status: this.status,
      granted: this.granted,
      message: this.message,
      ...(this.code ? { code: this.code } : {}),
      decision: this.decision.toJSON(),
      approval_id: this.approval?.id ?? null,
    };
  }
}
