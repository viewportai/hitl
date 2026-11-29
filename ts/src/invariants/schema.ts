/**
 * `invariant/v1` in HITL: core validates and normalizes (`@viewportai/core/invariants`, the shared vectors live in
 * core); HITL compiles the selectors into tri-state tests over event documents and enforces before each action.
 * HITL's own check (`followed_by` is not enforceable before an action runs) is in the policy loader.
 */

import {
  type CompiledMatcher,
  compileMatcher,
  isPlainObject,
  MATCHER_OPERATORS,
  type MatcherOperator,
  type SpecIssue,
} from "@viewportai/core";
import {
  type InvariantKind,
  type InvariantScope,
  type ParsedInvariant,
  type ParseInvariantsOptions,
  parseInvariants as parseCore,
} from "@viewportai/core/invariants";

export { APPROVAL_STATUSES, INVARIANT_SCOPES } from "@viewportai/core/invariants";
export type { InvariantKind, InvariantScope, ParseInvariantsOptions };

const OPERATORS: readonly MatcherOperator[] = MATCHER_OPERATORS.filter((o) => o !== "judge");
/** Selectors never read strings as JSON, like policy conditions (see `POLICY_MATCHER_OPTIONS`). */
const SELECTOR_OPTIONS = { operators: OPERATORS, parseJsonStrings: false } as const;

/** `invariant/v1` selectors, as authored. */
export type Selector =
  | { tool: string | string[]; args?: unknown; ok?: boolean }
  | { approval: { tool?: string | string[]; status?: string | string[] } }
  | { event: string; where?: unknown };

export interface Invariant {
  name: string;
  each?: Selector;
  after?: Selector;
  not_after?: Selector;
  followed_by?: Selector & { within?: string };
  limit?: { max: number; by?: string; per?: string; sum?: string };
  never?: Selector;
  /** Correlation: a path (same on both events), a list of paths, or a map `{ <guarded path>: <other event path> }`. */
  same?: string | string[] | Record<string, string>;
  scope?: InvariantScope;
  effect?: "deny" | "ask";
}

/** A selector compiled to a tri-state test over an event document. */
export interface CompiledSelector {
  readonly spec: Selector;
  /** `pass`, `fail`, or `unknown` (a typed matcher met the wrong JSON type). */
  test(event: EventDoc): "pass" | "fail" | "unknown";
  /** Top-level `args` keys this selector reads (`null`: all of args). */
  readonly argKeys: readonly string[] | null;
}

/** The event shape selectors and paths resolve against (trajectory `tool_call` / `approval` events). */
export interface EventDoc {
  type: string;
  tool_name?: string;
  call_id?: string;
  args?: unknown;
  status?: string;
  /** tool_call events: false when the call failed. The guarded action is assumed to succeed. */
  ok?: boolean;
  [key: string]: unknown;
}

export interface CompiledInvariant {
  readonly name: string;
  readonly kind: InvariantKind;
  readonly each: CompiledSelector | null;
  readonly target: CompiledSelector | null;
  readonly limit: { max: number; by?: string; perMs?: number; per?: string; sum?: string } | null;
  /** Correlation pairs: the guarded event path and the other (earlier) event path. */
  readonly same: readonly { readonly guarded: string; readonly other: string }[];
  readonly scope: InvariantScope;
  /** Load-time warnings (not errors), e.g. `invariant.uncorrelated`. */
  readonly warnings: readonly SpecIssue[];
  readonly effect: "deny" | "ask";
  readonly doc: Invariant;
  /** Set on invariants from a tenant overlay: they apply only to that tenant. */
  readonly tenant?: string;
  readonly source?: { file?: string; line?: number; column?: number };
}

const globOrEquals = (patterns: readonly string[]) => {
  const one = (p: string) => (/[*?[]/.test(p) ? { glob: p } : { equals: p });
  return compileMatcher(
    patterns.length === 1 ? one(patterns[0] as string) : { any_of: patterns.map(one) },
    SELECTOR_OPTIONS,
  );
};

const and = (a: "pass" | "fail" | "unknown", b: "pass" | "fail" | "unknown") =>
  a === "fail" || b === "fail" ? "fail" : a === "unknown" || b === "unknown" ? "unknown" : "pass";

const strings = (v: unknown): string[] => (typeof v === "string" ? [v] : (v as string[]));

/** Compile a selector core already validated into a tri-state test over event documents. */
export function compileSelector(spec: Selector): CompiledSelector {
  const v = spec as Record<string, unknown>;
  if ("tool" in v) {
    const tm = globOrEquals(strings(v.tool));
    const ok = typeof v.ok === "boolean" ? v.ok : undefined;
    const args: CompiledMatcher | undefined =
      v.args === undefined ? undefined : compileMatcher(v.args, SELECTOR_OPTIONS);
    const argKeys =
      v.args === undefined
        ? []
        : isPlainObject(v.args) &&
            !Object.keys(v.args).some((k) => (MATCHER_OPERATORS as readonly string[]).includes(k))
          ? Object.keys(v.args)
          : null;
    return {
      spec,
      argKeys,
      test: (e) => {
        if (e.type !== "tool_call" || typeof e.tool_name !== "string") return "fail";
        // An undecidable tool name (a path-like name with "..", a NUL) might match: unknown, never a plain fail.
        const tool = tm.match(e.tool_name).status;
        if (tool === "fail") return "fail";
        if (ok !== undefined && (e.ok ?? true) !== ok) return "fail";
        const rest = args ? args.match(e.args ?? {}).status : "pass";
        return tool === "unknown" && rest !== "fail" ? "unknown" : rest;
      },
    };
  }
  if ("approval" in v) {
    const a = v.approval as { tool?: unknown; status?: unknown };
    const tm = a.tool === undefined ? undefined : globOrEquals(strings(a.tool));
    const statuses = a.status === undefined ? undefined : strings(a.status);
    return {
      spec,
      argKeys: [],
      test: (e) => {
        if (e.type !== "approval") return "fail";
        const tool = tm ? (typeof e.tool_name === "string" ? tm.match(e.tool_name).status : "fail") : "pass";
        if (tool === "fail") return "fail";
        if (statuses && !(typeof e.status === "string" && statuses.includes(e.status))) return "fail";
        return tool;
      },
    };
  }
  const type = v.event as string;
  const where = v.where === undefined ? undefined : compileMatcher(v.where, SELECTOR_OPTIONS);
  return {
    spec,
    argKeys: null,
    test: (e) => and(e.type === type ? "pass" : "fail", where ? where.match(e).status : "pass"),
  };
}

/**
 * Validate (core `parseInvariants`, `SpecError` with every issue) and compile an `invariants:` list. `followed_by`
 * is valid invariant/v1; the policy loader rejects it for HITL.
 */
export function parseInvariants(raw: unknown, options: ParseInvariantsOptions = {}): CompiledInvariant[] {
  return parseCore(raw, options).map((p: ParsedInvariant) => {
    const per = p.doc.limit?.per;
    return {
      name: p.name,
      kind: p.kind,
      each: p.each ? compileSelector(p.each as Selector) : null,
      target: p.target ? compileSelector(p.target as Selector) : null,
      limit: p.limit
        ? {
            max: p.limit.max,
            ...(p.limit.by !== undefined ? { by: p.limit.by } : {}),
            ...(p.limit.sum !== undefined ? { sum: p.limit.sum } : {}),
            ...(p.limit.perMs !== undefined ? { perMs: p.limit.perMs, ...(per !== undefined ? { per } : {}) } : {}),
          }
        : null,
      same: p.same,
      scope: p.scope,
      effect: p.effect,
      warnings: p.warnings,
      doc: p.doc as Invariant,
      ...(p.source ? { source: p.source } : {}),
    };
  });
}
