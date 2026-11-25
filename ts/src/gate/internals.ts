/** Gate internals shared by its modules. Not public API. */

import type { Clock } from "@viewportai/core";
import { HitlError } from "../errors.js";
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
