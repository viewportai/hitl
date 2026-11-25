/**
 * The context-local fake scope (DESIGN 11), reached the same way as core's ambient sink: an AsyncLocalStorage kept on
 * `globalThis[Symbol.for("viewportai.hitl.fake")]` so duplicate copies of this package share it, found through
 * `process.getBuiltinModule("node:async_hooks")` or a global `AsyncLocalStorage`. Without either, a synchronous
 * fallback keeps scopes correct for synchronous code only. Inside a scope every Gate keeps its own policy but
 * answers through the script, a memory store and a FakeClock.
 */

import type { Clock } from "@viewportai/core";
import type { ApproverContext, Deferred } from "./approvers/index.js";
import type { ApprovalRequest } from "./channel/types.js";
import type { HitlStore } from "./store/types.js";
import type { Approval, ReviewInput } from "./types.js";

/** One gated action as the fake saw it. */
export interface FakeRecord {
  readonly tool: string;
  readonly args: unknown;
  readonly effect: "allow" | "ask" | "deny";
  readonly status: string;
  readonly rules: readonly string[];
  readonly reason: string;
  readonly risk: number;
  readonly approval: Approval | null;
  readonly asked: boolean;
}

/** What a gate needs from a fake scope. Implemented by `fakeApprovals` in `@viewportai/hitl/testing`. */
export interface FakeScope {
  readonly store: HitlStore;
  readonly clock: Clock;
  /** Answer one requirement of an approval. */
  answer(request: ApprovalRequest, ctx: ApproverContext): Promise<ReviewInput | Deferred>;
  /** Called once per gated action at its outcome. */
  record(record: FakeRecord): void;
}

interface Storage {
  run<T>(store: FakeScope | undefined, fn: () => T): T;
  getStore(): FakeScope | undefined;
  enterWith?(store: FakeScope | undefined): void;
}

const KEY = Symbol.for("viewportai.hitl.fake");

function createStorage(): Storage {
  type AlsCtor = new () => Storage;
  const g = globalThis as {
    AsyncLocalStorage?: AlsCtor;
    process?: { getBuiltinModule?: (id: string) => { AsyncLocalStorage?: AlsCtor } | undefined };
  };
  const Als = g.process?.getBuiltinModule?.("node:async_hooks")?.AsyncLocalStorage ?? g.AsyncLocalStorage;
  if (Als) return new Als();
  let current: FakeScope | undefined;
  return {
    run(store, fn) {
      const prev = current;
      current = store;
      try {
        return fn();
      } finally {
        current = prev;
      }
    },
    getStore: () => current,
    enterWith(store) {
      current = store;
    },
  };
}

function storage(): Storage {
  const g = globalThis as { [KEY]?: Storage };
  let s = g[KEY];
  if (!s) {
    s = createStorage();
    Object.defineProperty(globalThis, KEY, { value: s, configurable: true, enumerable: false, writable: false });
  }
  return s;
}

interface Entered {
  disposed: boolean;
  parent: FakeScope | undefined;
}
/** Scopes entered with `using`: `enterWith` can leak into the caller's context, so disposal is tracked here. */
const entered = new WeakMap<FakeScope, Entered>();

/** The innermost live fake scope, if any. Disposed `using` scopes are skipped even where their context leaked. */
export function currentFake(): FakeScope | undefined {
  let s = storage().getStore();
  for (let e = s && entered.get(s); s && e?.disposed; e = s && entered.get(s)) s = e.parent;
  return s;
}

/** Run `fn` inside a fake scope. */
export const runInFake = <T>(scope: FakeScope, fn: () => T): T => storage().run(scope, fn);

/** Enter a scope for the rest of the current async context; returns a function restoring the previous one. */
export function enterFake(scope: FakeScope): () => void {
  const s = storage();
  const prev = currentFake();
  if (!s.enterWith) throw new Error("fake scopes with `using` need AsyncLocalStorage; use fakeApprovals.run(opts, fn)");
  const state: Entered = { disposed: false, parent: prev };
  entered.set(scope, state);
  s.enterWith(scope);
  return () => {
    state.disposed = true;
    s.enterWith?.(prev);
  };
}

/** @internal Gate option key that pins a fake scope to one gate (`fakeGate`). */
export const FAKE_SCOPE: unique symbol = Symbol.for("viewportai.hitl.fakeScope") as never;
