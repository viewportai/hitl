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
  override readonly cause: unknown;
  constructor(cause: unknown) {
    super("store unavailable");
    this.cause = cause;
  }
}

/** The policy resolver failed for a tenant: that tenant's actions are denied (`hitl.policy_unavailable`). */
export class PolicyUnavailable extends Error {
  readonly tenant: string | null;
  override readonly cause: unknown;
  constructor(tenant: string | null, cause: unknown) {
    super(`The policy for tenant ${tenant === null ? "(none)" : JSON.stringify(tenant)} is unavailable`);
    this.tenant = tenant;
    this.cause = cause;
  }
}

export class ReceiptFailure extends Error {
  override readonly cause: unknown;
  constructor(cause: unknown) {
    super("receipt append failed");
    this.cause = cause;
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

/**
 * Execution keys are tenant-scoped: two tenants may use the same key. A tenant's key is stored as
 * `<key>\u001f<tenant>` (U+001F cannot appear in a caller's key); callers always see and pass the plain key.
 */
const KEY_SEP = "\u001f";
export const storedKey = (key: string, tenant: string | null | undefined): string =>
  tenant === null || tenant === undefined ? key : `${key}${KEY_SEP}${tenant}`;
export const callerKey = (stored: string): string => {
  const i = stored.indexOf(KEY_SEP);
  return i < 0 ? stored : stored.slice(0, i);
};
export const badKey = (key: string): boolean => key.includes(KEY_SEP);

/** A key derived from a call id (`callid:...`, from `executionKey: "call_id"`): always leased, never caller-passed. */
export const isCallIdKey = (key: string): boolean => callerKey(key).startsWith("callid:");
