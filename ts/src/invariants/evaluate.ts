/**
 * Runtime enforcement of `invariant/v1` before an action runs. Pure: the gate loads the facts (scope history,
 * limit usage) and this decides. Every unknown fails closed: a missing scope key, an unresolved `same` or `by` path,
 * or unavailable usage is a violation.
 */

import { deepEqual, queryPath } from "@viewportai/core";
import type { Action } from "../types.js";
import type { CompiledInvariant, EventDoc, InvariantScope } from "./schema.js";

export interface InvariantFacts {
  /** Prior events per scope, oldest first. A scope that is absent means the action has no key for it. */
  history?: Readonly<Partial<Record<InvariantScope, readonly EventDoc[]>>>;
  /** Executed guarded events already counted for each `limit` invariant, in this action's partition and window. */
  usage?: Readonly<Record<string, number>>;
  /**
   * HITL's own outcome for this call (`allowed` for a policy allow, `approved` at consume), which satisfies
   * approval selectors for this call id.
   */
  self?: "allowed" | "approved";
  /** Id of the guarded `tool_call` event (the gate's `toolCallId`), for approvals correlated by `tool_call_id`. */
  toolCallId?: string;
  /** Scope kinds whose history was lost: their after, not_after and limit invariants deny. */
  tainted?: readonly InvariantScope[];
}

export interface InvariantResult {
  name: string;
  kind: CompiledInvariant["kind"];
  effect: "deny" | "ask";
  status: "pass" | "violated" | "not_applicable";
  why: string;
}

/** The reason prefix of a denial because invariant history was lost. */
export const HISTORY_UNAVAILABLE = "hitl.history_unavailable";

/** The event document an Action is matched as (a `tool_call` event). */
export function actionEvent(action: Action): EventDoc {
  return {
    type: "tool_call",
    tool_name: action.tool,
    tool: action.tool,
    args: action.args ?? {},
    ok: true,
    ...(action.call_id !== undefined ? { call_id: action.call_id } : {}),
  };
}

/** One path resolved on an event; `undefined` when it selects nothing (or several nodes). */
export function resolvePath(doc: EventDoc, path: string): unknown {
  const nodes = queryPath(
    doc.tool_name !== undefined && doc.tool === undefined ? { ...doc, tool: doc.tool_name } : doc,
    path,
  );
  return nodes.length === 1 ? nodes[0] : undefined;
}

/** Check every invariant for one guarded action. */
export function checkInvariants(
  invariants: readonly CompiledInvariant[],
  action: Action,
  facts: InvariantFacts = {},
): InvariantResult[] {
  const guarded = actionEvent(action);
  return invariants.map((inv) => {
    const r = (status: InvariantResult["status"], why: string): InvariantResult => ({
      name: inv.name,
      kind: inv.kind,
      effect: inv.effect,
      status,
      why,
    });
    if (inv.tenant !== undefined && action.tenant !== inv.tenant)
      return r("not_applicable", `only for tenant ${inv.tenant}`);
    if (inv.kind === "followed_by") return r("not_applicable", "followed_by is checked after the run (Viewport Evals)");
    if (inv.kind === "never") {
      const t = inv.target?.test(guarded) ?? "fail";
      return t === "fail"
        ? r("pass", "")
        : r("violated", t === "unknown" ? "might match a never selector (undecidable)" : "matches a never selector");
    }
    if ((inv.each?.test(guarded) ?? "fail") === "fail") return r("not_applicable", "");
    if (facts.tainted?.includes(inv.scope))
      return {
        ...r("violated", `${HISTORY_UNAVAILABLE}: history for this ${inv.scope} was lost; an operator must clear it`),
        effect: "deny",
      };
    if (inv.kind === "limit") {
      const l = inv.limit;
      if (!l) return r("violated", "invalid limit");
      if (l.by !== undefined && resolvePath(guarded, l.by) === undefined)
        return r("violated", `${l.by} resolves nothing on this action`);
      const amount = invariantAmount(inv, action);
      if (amount === undefined) return r("violated", `${l.sum} is not a non-negative number on this action`);
      const used = facts.usage?.[inv.name];
      if (used === undefined) return r("violated", `no ${inv.scope} key for this action, or usage unavailable`);
      return used + amount > l.max
        ? r("violated", `would be ${used + amount} of at most ${l.max}${l.per ? ` per ${l.per}` : ""}`)
        : r("pass", `${used + amount} of ${l.max}`);
    }
    // after / not_after
    const history = facts.history?.[inv.scope];
    if (history === undefined) return r("violated", `no ${inv.scope} key for this action`);
    if (inv.target && "approval" in inv.target.spec && inv.same.some(isCallPair)) {
      const found = approvalByCall(inv, action, history, facts);
      if (typeof found === "string") return r("violated", found);
      if (inv.kind === "not_after") return found ? r("violated", "a matching earlier approval exists") : r("pass", "");
      return found ? r("pass", "") : r("violated", "no approval for this call");
    }
    const want = inv.same.map((p) => resolvePath(guarded, p.guarded));
    const missing = inv.same.find((_, i) => want[i] === undefined);
    if (missing !== undefined) return r("violated", `${missing.guarded} resolves nothing on this action`);
    const self: EventDoc[] = facts.self
      ? [
          {
            type: "approval",
            tool_name: action.tool,
            ...(action.call_id !== undefined ? { call_id: action.call_id } : {}),
            status: facts.self,
          },
        ]
      : [];
    // A write-ahead entry whose effect has not settled may or may not have happened: it counts for not_after
    // (conservative) but never satisfies an after precondition.
    const seen = inv.kind === "after" ? history.filter((e) => e.pending !== true) : history;
    // Unknown never produces an allow: an event that might match satisfies no `after`, and counts for `not_after`.
    const hit = (e: EventDoc) => {
      const t = inv.target?.test(e) ?? "fail";
      return inv.kind === "not_after" ? t !== "fail" : t === "pass";
    };
    const found = [...seen, ...self].some(
      (e) =>
        hit(e) &&
        inv.same.every((p, i) => {
          const v = resolvePath(e, p.other);
          return v !== undefined && deepEqual(v, want[i]);
        }),
    );
    if (inv.kind === "not_after") return found ? r("violated", "a matching earlier event exists") : r("pass", "");
    return found ? r("pass", "") : r("violated", "no matching earlier event");
  });
}

const isCallPair = (p: { guarded: string; other: string }) => p.guarded === "$.call_id" && p.other === "$.call_id";

/**
 * How an approval correlates with a call on `same: $.call_id` (core invariant/v1, shared with Evals):
 * 1. both carry `call_id`: equal ids; 2. else the approval carries `tool_call_id`: equal to the call's event id;
 * 3. the approval carries neither: by order (`order`); otherwise no match.
 */
function correlate(e: EventDoc, callId: unknown, eventId: unknown): boolean | "order" {
  if (callId !== undefined && e.call_id !== undefined) return deepEqual(e.call_id, callId);
  if (e.tool_call_id !== undefined) return eventId !== undefined && deepEqual(e.tool_call_id, eventId);
  return e.call_id === undefined ? "order" : false;
}

/**
 * `after` / `not_after` an approval selector with `same: $.call_id`. Ids correlate first; approvals with neither id
 * are matched by order: each guarded call of the same tool, earliest first, takes the nearest earlier unmatched one
 * (one approval covers one call). Returns whether this call has one, or why it is undecidable.
 */
function approvalByCall(
  inv: CompiledInvariant,
  action: Action,
  history: readonly EventDoc[],
  facts: InvariantFacts,
): boolean | string {
  const guarded = actionEvent(action);
  const rest = inv.same.filter((p) => !isCallPair(p));
  const want = rest.map((p) => resolvePath(guarded, p.guarded));
  const missing = rest.find((_, i) => want[i] === undefined);
  if (missing !== undefined) return `${missing.guarded} resolves nothing on this action`;
  const self: EventDoc[] = facts.self
    ? [
        {
          type: "approval",
          tool_name: action.tool,
          ...(action.call_id !== undefined ? { call_id: action.call_id } : {}),
          ...(facts.toolCallId !== undefined ? { tool_call_id: facts.toolCallId } : {}),
          status: facts.self,
        },
      ]
    : [];
  const events = [...history, ...self];
  // Unknown never produces an allow: for `after` an approval must surely match and a call that might be this tool
  // consumes one; for `not_after` an approval that might match counts and only a surely matching call consumes one.
  const strict = inv.kind !== "not_after";
  const candidate = (e: EventDoc) => {
    const t = inv.target?.test(e) ?? "fail";
    return (
      e.type === "approval" &&
      e.tool_name === action.tool &&
      (strict ? t === "pass" : t !== "fail") &&
      rest.every((p, i) => {
        const v = resolvePath(e, p.other);
        return v !== undefined && deepEqual(v, want[i]);
      })
    );
  };
  const byId = (callId: unknown, eventId: unknown) =>
    events.some((e) => candidate(e) && correlate(e, callId, eventId) === true);
  if (byId(action.call_id, facts.toolCallId)) return true;
  // Order: replay earlier calls of this tool, each consuming the nearest earlier unmatched id-less approval.
  const open: EventDoc[] = [];
  for (const e of events) {
    if (candidate(e) && e.call_id === undefined && e.tool_call_id === undefined) open.push(e);
    else if (
      e.type === "tool_call" &&
      e.tool_name === action.tool &&
      (strict ? (inv.each?.test(e) ?? "fail") !== "fail" : inv.each?.test(e) === "pass") &&
      !byId(e.call_id, e.id)
    )
      open.pop();
  }
  return open.length > 0;
}

/** What this action adds to a `limit` invariant: 1, or the `sum` path's value (undefined when not a number >= 0). */
export function invariantAmount(inv: CompiledInvariant, action: Action): number | undefined {
  if (!inv.limit?.sum) return 1;
  const v = resolvePath(actionEvent(action), inv.limit.sum);
  return typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : undefined;
}
