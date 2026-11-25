/** Gate internals shared by its modules. Not public API. */

import type { Clock } from "@viewportai/core";
import { HitlError } from "../errors.js";
import type { Policy } from "../policy/policy.js";
import type { ReceiptLog } from "../receipts/chain.js";
import type { FakeScope } from "../scope.js";
import type { HitlStore } from "../store/types.js";
import type { Action } from "../types.js";

export const DEFAULT_TIMEOUT = "1h";
export const DEFAULT_RESERVATION_TTL = "15m";
export const MAX_CAS_RETRIES = 16;

export interface Env {
  readonly store: HitlStore;
  readonly clock: Clock;
  readonly receipts: ReceiptLog | null;
  readonly fake: FakeScope | undefined;
  /** The policy in force for this call: the gate's, or the one resolved for `tenant`. */
  readonly policy: Policy;
  /** The tenant `policy` was resolved for; absent when the gate has one policy for everyone. */
  readonly tenant?: string | null;
}

export interface Frozen {
  readonly action: Action;
  readonly args: unknown;
  readonly argsDigest: string;
  readonly digest: string;
  readonly nonce: string | null;
  readonly boundPaths: readonly string[];
}

export class StoreFailure extends Error {
  constructor(override readonly cause: unknown) {
    super("store unavailable");
  }
}

/** The policy resolver failed for a tenant: that tenant's actions are denied (`hitl.policy_unavailable`). */
export class PolicyUnavailable extends Error {
  constructor(
    readonly tenant: string | null,
    override readonly cause: unknown,
  ) {
    super(`The policy for tenant ${tenant === null ? "(none)" : JSON.stringify(tenant)} is unavailable`);
  }
}

export class ReceiptFailure extends Error {
  constructor(override readonly cause: unknown) {
    super("receipt append failed");
  }
}

export const TIMED_OUT: unique symbol = Symbol("timed out");

export const errorType = (e: unknown): string =>
  e instanceof HitlError
    ? e.code
    : e instanceof Error
      ? e.constructor.name === "Error"
        ? "Error"
        : e.constructor.name
      : typeof e;
