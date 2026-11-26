/**
 * The store side of invariant enforcement: loading facts (scope history, limit usage), reserving `limit` invariants
 * like rule limits (so concurrency cannot overshoot), and recording history when actions execute and approvals end.
 */

import { type IdGenerator, jcs } from "@viewportai/core";
import type { HeldReservation, HistoryStore, LimitStore } from "../store/types.js";
import type { Action, AuthorizationStatus } from "../types.js";
import { actionEvent, type InvariantFacts, invariantAmount, resolvePath } from "./evaluate.js";
import type { CompiledInvariant, EventDoc, InvariantScope } from "./schema.js";

/** Default cap on remembered events per scope; the oldest are dropped. */
export const DEFAULT_HISTORY_MAX_ENTRIES = 10_000;
const FOREVER_MS = 100 * 365 * 86_400_000;

export interface HistoryOptions {
  maxEntries: number;
  retentionMs: number | null;
}

/** `<tenant or ->|<kind>:<key>`, or null when the action has no key for that scope (fail closed). */
export function scopeId(kind: InvariantScope, action: Action): string | null {
  const ctx = action.context ?? {};
  const v =
    kind === "thread"
      ? ctx.thread_id
      : kind === "session"
        ? ctx.session_id
        : kind === "actor"
          ? action.actor?.id
          : action.tenant;
  return typeof v === "string" && v.length > 0 ? `${action.tenant ?? "-"}|${kind}:${v}` : null;
}

const applies = (inv: CompiledInvariant, action: Action): boolean =>
  (inv.tenant === undefined || inv.tenant === action.tenant) &&
  (inv.each?.test(actionEvent(action)) ?? "fail") !== "fail";

/** The usage-store key of a limit invariant for this action, or null when it cannot be partitioned. */
export function invariantLimitKey(inv: CompiledInvariant, action: Action): string | null {
  const scope = scopeId(inv.scope, action);
  if (scope === null || !inv.limit) return null;
  let by = "";
  if (inv.limit.by !== undefined) {
    const v = resolvePath(actionEvent(action), inv.limit.by);
    if (v === undefined) return null;
    by = jcs(v);
  }
  return `inv|${inv.name}|${scope}|${by}`;
}

/**
 * `per` window: an earlier event counts when `now - per <= at <= now` (both ends inclusive, so an event in the same
 * millisecond counts). Usage stores count `now - window < at`, so the window passed is `per + 1` ms.
 */
const windowOf = (inv: CompiledInvariant): number =>
  inv.limit?.perMs !== undefined ? inv.limit.perMs + 1 : FOREVER_MS;

/** Load what `checkInvariants` needs. Scopes without a key, and partitions that cannot be computed, stay absent. */
export async function loadInvariantFacts(
  store: HistoryStore & LimitStore,
  invariants: readonly CompiledInvariant[],
  action: Action,
  now: number,
): Promise<InvariantFacts> {
  const usage: Record<string, number> = {};
  const history: Partial<Record<InvariantScope, EventDoc[]>> = {};
  for (const inv of invariants) {
    if (!applies(inv, action)) continue;
    if (inv.kind === "limit") {
      const key = invariantLimitKey(inv, action);
      if (key !== null) usage[inv.name] = await store.usage(key, windowOf(inv), now);
    } else if ((inv.kind === "after" || inv.kind === "not_after") && history[inv.scope] === undefined) {
      const id = scopeId(inv.scope, action);
      if (id !== null) history[inv.scope] = (await store.readHistory(id)).map((e) => e.event);
    }
  }
  // R4: scopes whose history was lost (store side; the gate adds what it knows in process).
  const kinds = [...new Set(invariants.filter((i) => applies(i, action) && i.kind !== "never").map((i) => i.scope))];
  const ids = kinds
    .map((k) => [k, scopeId(k, action)] as const)
    .filter((x): x is readonly [InvariantScope, string] => x[1] !== null);
  const tainted = store.taintedScopes ? await store.taintedScopes(ids.map(([, id]) => id)) : [];
  const taintedKinds = ids.filter(([, id]) => tainted.includes(id)).map(([k]) => k);
  return { usage, history, ...(taintedKinds.length > 0 ? { tainted: taintedKinds } : {}) };
}

/**
 * Reserve every applicable limit invariant at the moment the action is about to execute. `unchecked` names were
 * approved by a human (effect ask) and are recorded without checking. Returns reservation ids or `exceeded`.
 */
export async function reserveInvariants(
  store: LimitStore,
  invariants: readonly CompiledInvariant[],
  action: Action,
  now: number,
  ttlMs: number,
  unchecked: ReadonlySet<string>,
): Promise<{ ids: string[]; exceeded: boolean; held: HeldReservation[] }> {
  const ids: string[] = [];
  const held: HeldReservation[] = [];
  for (const inv of invariants) {
    if (inv.kind !== "limit" || !inv.limit || !applies(inv, action)) continue;
    const key = invariantLimitKey(inv, action);
    const amount = invariantAmount(inv, action);
    if (key === null || amount === undefined) return { ids, exceeded: true, held };
    const r = await store.reserve({
      key,
      amount,
      max: unchecked.has(`invariant:${inv.name}`) ? Number.POSITIVE_INFINITY : inv.limit.max,
      windowMs: windowOf(inv),
      ttlMs,
      now,
    });
    if (!r.ok) return { ids, exceeded: true, held };
    ids.push(r.id);
    held.push({ id: r.id, key, amount, at: now });
  }
  return { ids, exceeded: false, held };
}

/** The args keys history must keep: what correlation paths and look-back selectors read (null: all args). */
function argKeys(invariants: readonly CompiledInvariant[]): Set<string> | null {
  const keys = new Set<string>();
  for (const inv of invariants) {
    if (inv.kind !== "after" && inv.kind !== "not_after") continue;
    if (inv.target?.argKeys === null) return null;
    for (const k of inv.target?.argKeys ?? []) keys.add(k);
    for (const p of inv.same.flatMap((x) => [x.guarded, x.other])) {
      const m = /^\$\.args(?:\.([A-Za-z_][A-Za-z0-9_]*)|\['([^']+)'\]|\["([^"]+)"\])/.exec(p);
      if (m) keys.add((m[1] ?? m[2] ?? m[3]) as string);
      else if (p === "$.args" || p.startsWith("$.args[")) return null;
    }
  }
  return keys;
}

const lookBackScopes = (invariants: readonly CompiledInvariant[]): InvariantScope[] => [
  ...new Set(invariants.filter((i) => i.kind === "after" || i.kind === "not_after").map((i) => i.scope)),
];

async function record(
  store: HistoryStore,
  invariants: readonly CompiledInvariant[],
  action: Action,
  event: EventDoc,
  now: number,
  ids: IdGenerator,
  options: HistoryOptions,
): Promise<void> {
  for (const kind of lookBackScopes(invariants)) {
    const scope = scopeId(kind, action);
    if (scope === null) continue;
    await store.appendHistory({ id: ids.next("hst"), scope, at: now, event }, { now, ...options });
  }
}

/** What to remember about this action when it executes: its look-back scopes and projected event (no `ok` yet). */
export function historyFor(
  invariants: readonly CompiledInvariant[],
  action: Action,
  toolCallId?: string,
): { scopes: string[]; event: EventDoc } | null {
  const kinds = lookBackScopes(invariants);
  if (kinds.length === 0) return null;
  const scopes = kinds.map((k) => scopeId(k, action)).filter((x): x is string => x !== null);
  if (scopes.length === 0) return null;
  const keys = argKeys(invariants);
  const args = action.args;
  const projected =
    keys === null
      ? args
      : typeof args === "object" && args !== null && !Array.isArray(args)
        ? Object.fromEntries(Object.entries(args).filter(([k]) => keys.has(k)))
        : {};
  return {
    scopes,
    event: {
      type: "tool_call",
      tool_name: action.tool,
      ...(toolCallId !== undefined ? { id: toolCallId } : {}),
      ...(action.call_id !== undefined ? { call_id: action.call_id } : {}),
      args: projected,
    },
  };
}

/** Append a prepared history event (from `historyFor`) with its outcome. */
export async function appendHistoryEvent(
  store: HistoryStore,
  h: { scopes: string[]; event: EventDoc },
  ok: boolean,
  now: number,
  ids: IdGenerator,
  options: HistoryOptions,
): Promise<void> {
  for (const scope of h.scopes) {
    await store.appendHistory({ id: ids.next("hst"), scope, at: now, event: { ...h.event, ok } }, { now, ...options });
  }
}

/** Remember an executed tool call (only the projection invariants reference). */
export async function recordToolCall(
  store: HistoryStore,
  invariants: readonly CompiledInvariant[],
  action: Action,
  ok: boolean,
  now: number,
  ids: IdGenerator,
  options: HistoryOptions,
): Promise<void> {
  if (lookBackScopes(invariants).length === 0) return;
  const keys = argKeys(invariants);
  const args = action.args;
  const projected =
    keys === null
      ? args
      : typeof args === "object" && args !== null && !Array.isArray(args)
        ? Object.fromEntries(Object.entries(args).filter(([k]) => keys.has(k)))
        : {};
  await record(
    store,
    invariants,
    action,
    {
      type: "tool_call",
      tool_name: action.tool,
      ...(action.call_id !== undefined ? { call_id: action.call_id } : {}),
      args: projected,
      ok,
    },
    now,
    ids,
    options,
  );
}

/** Remember an approval outcome (`allowed`, `approved`, `denied`, `expired`, `cancelled`) for a call. */
export async function recordApproval(
  store: HistoryStore,
  invariants: readonly CompiledInvariant[],
  action: Action,
  status: Exclude<AuthorizationStatus, "pending">,
  now: number,
  ids: IdGenerator,
  options: HistoryOptions,
  toolCallId?: string,
): Promise<void> {
  if (!invariants.some((i) => (i.kind === "after" || i.kind === "not_after") && "approval" in (i.target?.spec ?? {})))
    return;
  await record(
    store,
    invariants,
    action,
    {
      type: "approval",
      tool_name: action.tool,
      ...(action.call_id !== undefined ? { call_id: action.call_id } : {}),
      ...(toolCallId !== undefined ? { tool_call_id: toolCallId } : {}),
      status,
    },
    now,
    ids,
    options,
  );
}
