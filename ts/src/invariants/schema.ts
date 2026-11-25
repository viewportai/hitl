/**
 * LOCAL STAND-IN for core's `invariant/v1` schema and `parseInvariants` (filed in `_work/core-requests.md`,
 * "invariant/v1 schema and conformance"). Faithful to the filed shape; swap for core's validator when it lands and
 * keep only the HITL checks (`followed_by` is not enforceable before an action runs).
 */

import {
  type CompiledMatcher,
  compileMatcher,
  isPlainObject,
  MATCHER_OPERATORS,
  type MatcherOperator,
  parseDuration,
  parsePath,
  SpecError,
  type SpecIssue,
} from "@viewportai/core";

const OPERATORS: readonly MatcherOperator[] = MATCHER_OPERATORS.filter((o) => o !== "judge");
const KEYS = [
  "name",
  "each",
  "after",
  "not_after",
  "followed_by",
  "limit",
  "never",
  "same",
  "scope",
  "effect",
] as const;
const KINDS = ["after", "not_after", "followed_by", "limit", "never"] as const;
export const INVARIANT_SCOPES = ["thread", "session", "actor", "tenant"] as const;
export const APPROVAL_STATUSES = ["allowed", "approved", "denied", "expired", "cancelled"] as const;

export type InvariantScope = (typeof INVARIANT_SCOPES)[number];
export type InvariantKind = (typeof KINDS)[number];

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

type Path = readonly (string | number)[];
export interface ParseInvariantsOptions {
  file?: string;
  /** Issue path prefix, e.g. `["invariants"]`. */
  at?: Path;
  locate?: (path: Path) => { line: number; column: number } | undefined;
}

function fmt(path: Path): string {
  let out = "";
  for (const seg of path) {
    if (typeof seg === "number") out += `[${seg}]`;
    else if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(seg)) out += out === "" ? seg : `.${seg}`;
    else out += `[${JSON.stringify(seg)}]`;
  }
  return out;
}

const globOrEquals = (patterns: readonly string[]) => {
  const one = (p: string) => (/[*?[]/.test(p) ? { glob: p } : { equals: p });
  return compileMatcher(patterns.length === 1 ? one(patterns[0] as string) : { any_of: patterns.map(one) }, {
    operators: OPERATORS,
  });
};

const and = (a: "pass" | "fail" | "unknown", b: "pass" | "fail" | "unknown") =>
  a === "fail" || b === "fail" ? "fail" : a === "unknown" || b === "unknown" ? "unknown" : "pass";

/**
 * Validate and compile an `invariants:` list. Throws `SpecError` (`core.spec_invalid` shape, code
 * `invariant_invalid` per issue) listing every problem. `followed_by` is accepted here (it is valid invariant/v1);
 * HITL rejects it separately.
 */
export function parseInvariants(raw: unknown, options: ParseInvariantsOptions = {}): CompiledInvariant[] {
  const at = options.at ?? [];
  const issues: SpecIssue[] = [];
  const add = (path: Path, code: string, message: string) => {
    const pos = options.locate?.(path);
    issues.push({
      path: fmt(path),
      code,
      message,
      ...(options.file !== undefined ? { file: options.file } : {}),
      ...(pos ? { line: pos.line, column: pos.column } : {}),
    });
  };
  const list = (v: unknown, path: Path, what: string): string[] | undefined => {
    const l = typeof v === "string" ? [v] : v;
    if (!Array.isArray(l) || l.length === 0 || !l.every((x) => typeof x === "string" && x.length > 0)) {
      add(path, "type", `expected ${what}: a non-empty string or list of strings`);
      return undefined;
    }
    return l as string[];
  };
  const matcher = (v: unknown, path: Path): CompiledMatcher | undefined => {
    try {
      return compileMatcher(v, {
        at: fmt(path),
        operators: OPERATORS,
        ...(options.file !== undefined ? { file: options.file } : {}),
      });
    } catch (e) {
      if (e instanceof SpecError) issues.push(...e.issues);
      else throw e;
      return undefined;
    }
  };
  const jsonPath = (v: unknown, path: Path): string | undefined => {
    if (typeof v !== "string" || !v.startsWith("$")) {
      add(path, "path_invalid", `expected a JSONPath starting with $, got ${JSON.stringify(v)}`);
      return undefined;
    }
    try {
      parsePath(v);
      return v;
    } catch (e) {
      add(path, "path_invalid", e instanceof SpecError ? (e.issues[0]?.message ?? e.message) : String(e));
      return undefined;
    }
  };
  const selector = (v: unknown, path: Path): CompiledSelector | undefined => {
    if (!isPlainObject(v)) {
      add(path, "type", "expected a selector: { tool, args? }, { approval: { tool?, status? } } or { event, where? }");
      return undefined;
    }
    const keys = Object.keys(v);
    if ("tool" in v) {
      for (const k of keys)
        if (k !== "tool" && k !== "args" && k !== "ok")
          add([...path, k], "unknown_key", "a tool selector has tool, args and ok");
      if (v.ok !== undefined && typeof v.ok !== "boolean") add([...path, "ok"], "type", "expected true or false");
      const ok = typeof v.ok === "boolean" ? v.ok : undefined;
      const tools = list(v.tool, [...path, "tool"], "a tool name or glob");
      const args = v.args === undefined ? undefined : matcher(v.args, [...path, "args"]);
      if (!tools) return undefined;
      const tm = globOrEquals(tools);
      const argKeys =
        v.args === undefined
          ? []
          : isPlainObject(v.args) &&
              !Object.keys(v.args).some((k) => (MATCHER_OPERATORS as readonly string[]).includes(k))
            ? Object.keys(v.args)
            : null;
      return {
        spec: v as Selector,
        argKeys,
        test: (e) => {
          if (e.type !== "tool_call" || typeof e.tool_name !== "string" || !tm.match(e.tool_name).passed) return "fail";
          if (ok !== undefined && (e.ok ?? true) !== ok) return "fail";
          return args ? args.match(e.args ?? {}).status : "pass";
        },
      };
    }
    if ("approval" in v) {
      for (const k of keys) {
        if (k === "ok")
          add([...path, k], "ok_not_allowed", "ok filters tool_call events; approval selectors use status");
        else if (k !== "approval") add([...path, k], "unknown_key", "an approval selector has only approval");
      }
      const a = v.approval;
      if (!isPlainObject(a)) {
        add([...path, "approval"], "type", "expected { tool?, status? }");
        return undefined;
      }
      for (const k of Object.keys(a))
        if (k !== "tool" && k !== "status") add([...path, "approval", k], "unknown_key", "expected tool or status");
      const tools =
        a.tool === undefined ? undefined : list(a.tool, [...path, "approval", "tool"], "a tool name or glob");
      const statuses = a.status === undefined ? undefined : list(a.status, [...path, "approval", "status"], "a status");
      for (const s of statuses ?? []) {
        if (!(APPROVAL_STATUSES as readonly string[]).includes(s))
          add(
            [...path, "approval", "status"],
            "enum",
            `unknown status "${s}"; expected ${APPROVAL_STATUSES.join(", ")}`,
          );
      }
      const tm = tools ? globOrEquals(tools) : undefined;
      return {
        spec: v as Selector,
        argKeys: [],
        test: (e) => {
          if (e.type !== "approval") return "fail";
          if (tm && !(typeof e.tool_name === "string" && tm.match(e.tool_name).passed)) return "fail";
          if (statuses && !(typeof e.status === "string" && statuses.includes(e.status))) return "fail";
          return "pass";
        },
      };
    }
    if ("event" in v) {
      for (const k of keys) {
        if (k === "ok") add([...path, k], "ok_not_allowed", "ok filters tool_call events only");
        else if (k !== "event" && k !== "where")
          add([...path, k], "unknown_key", "an event selector has event and where");
      }
      if (typeof v.event !== "string" || v.event.length === 0) {
        add([...path, "event"], "type", "expected an event type");
        return undefined;
      }
      const type = v.event;
      const where = v.where === undefined ? undefined : matcher(v.where, [...path, "where"]);
      return {
        spec: v as Selector,
        argKeys: null,
        test: (e) => and(e.type === type ? "pass" : "fail", where ? where.match(e).status : "pass"),
      };
    }
    add(path, "selector_invalid", "a selector needs tool, approval or event");
    return undefined;
  };

  if (!Array.isArray(raw)) {
    add(at, "type", "expected a list of invariants");
    throw new SpecError(issues, { code: "core.spec_invalid" });
  }
  const out: CompiledInvariant[] = [];
  const names = new Set<string>();
  raw.forEach((inv, i) => {
    const path = [...at, i];
    if (!isPlainObject(inv)) {
      add(path, "type", "expected an invariant mapping");
      return;
    }
    for (const k of Object.keys(inv))
      if (!(KEYS as readonly string[]).includes(k))
        add([...path, k], "unknown_key", `unknown key; expected one of ${KEYS.join(", ")}`);
    const name = inv.name;
    if (typeof name !== "string" || name.length === 0) add([...path, "name"], "required", "an invariant needs a name");
    else if (names.has(name)) add([...path, "name"], "duplicate_name", `invariant "${name}" is defined twice`);
    else names.add(name);
    const kinds = KINDS.filter((k) => inv[k] !== undefined);
    if (kinds.length !== 1) {
      add(
        path,
        kinds.length === 0 ? "operator_missing" : "operator_ambiguous",
        "an invariant has exactly one of after, followed_by, limit, never",
      );
      return;
    }
    const kind = kinds[0] as InvariantKind;
    if (kind === "never" && inv.each !== undefined)
      add([...path, "each"], "unexpected", "never selects its own events; drop each");
    if (kind !== "never" && inv.each === undefined)
      add([...path, "each"], "required", `${kind} needs each: the guarded events`);
    const each = kind === "never" || inv.each === undefined ? null : (selector(inv.each, [...path, "each"]) ?? null);
    let targetSpec = inv[kind];
    if (kind === "followed_by" && isPlainObject(targetSpec) && "within" in targetSpec) {
      const { within, ...rest } = targetSpec;
      try {
        parseDuration(within as string);
      } catch {
        add([...path, kind, "within"], "duration_invalid", `expected a duration, got ${JSON.stringify(within)}`);
      }
      targetSpec = rest;
    }
    const target = kind === "limit" ? null : (selector(targetSpec, [...path, kind]) ?? null);
    let limit: CompiledInvariant["limit"] = null;
    if (kind === "limit") {
      const l = inv.limit;
      if (!isPlainObject(l)) add([...path, "limit"], "type", "expected { max, by?, per? }");
      else {
        for (const k of Object.keys(l))
          if (!["max", "by", "per", "sum"].includes(k))
            add([...path, "limit", k], "unknown_key", "expected max, by, per or sum");
        const sum = l.sum === undefined ? undefined : jsonPath(l.sum, [...path, "limit", "sum"]);
        if (
          typeof l.max !== "number" ||
          !Number.isFinite(l.max) ||
          l.max < 0 ||
          (l.sum === undefined && !Number.isInteger(l.max))
        ) {
          add([...path, "limit", "max"], "type", "expected a number >= 0 (an integer when counting)");
        }
        const by = l.by === undefined ? undefined : jsonPath(l.by, [...path, "limit", "by"]);
        let perMs: number | undefined;
        if (l.per !== undefined) {
          try {
            perMs = parseDuration(l.per as string);
          } catch {
            add(
              [...path, "limit", "per"],
              "duration_invalid",
              `expected a duration like 30s, 15m, 24h, got ${JSON.stringify(l.per)}`,
            );
          }
        }
        if (typeof l.max === "number") {
          limit = {
            max: l.max,
            ...(by !== undefined ? { by } : {}),
            ...(sum !== undefined ? { sum } : {}),
            ...(perMs !== undefined ? { perMs, per: l.per as string } : {}),
          };
        }
      }
    }
    let same: { guarded: string; other: string }[] = [];
    if (isPlainObject(inv.same)) {
      const entries = Object.entries(inv.same);
      if (entries.length === 0)
        add([...path, "same"], "type", "expected a non-empty map of guarded path to other path");
      same = entries.map(([g, o]) => ({
        guarded: jsonPath(g, [...path, "same", g]) ?? g,
        other: jsonPath(o, [...path, "same", g]) ?? String(o),
      }));
    } else if (inv.same !== undefined) {
      same = (list(inv.same, [...path, "same"], "a JSONPath, a list of them, or a map") ?? []).map((p, j) => {
        const v = jsonPath(p, [...path, "same", ...(Array.isArray(inv.same) ? [j] : [])]) ?? p;
        return { guarded: v, other: v };
      });
    }
    if (inv.same !== undefined && kind !== "after" && kind !== "not_after" && kind !== "followed_by") {
      add([...path, "same"], "unexpected", "same correlates after, not_after and followed_by");
    }
    if (inv.scope !== undefined && !(INVARIANT_SCOPES as readonly unknown[]).includes(inv.scope))
      add([...path, "scope"], "enum", `expected ${INVARIANT_SCOPES.join(", ")}`);
    if (inv.effect !== undefined && inv.effect !== "deny" && inv.effect !== "ask")
      add([...path, "effect"], "enum", "expected deny or ask");
    const pos = options.locate?.(path);
    const warnings: SpecIssue[] =
      (kind === "after" || kind === "not_after") && same.length === 0
        ? [
            {
              path: fmt(path),
              code: "invariant.uncorrelated",
              message: `${kind} has no same: one earlier event covers every later guarded event`,
              ...(options.file !== undefined ? { file: options.file } : {}),
              ...(pos ? { line: pos.line, column: pos.column } : {}),
            },
          ]
        : [];
    out.push({
      warnings,
      name: typeof name === "string" ? name : "",
      kind,
      each,
      target,
      limit,
      same,
      scope: (inv.scope as InvariantScope | undefined) ?? "thread",
      effect: (inv.effect as "deny" | "ask" | undefined) ?? "deny",
      doc: inv as unknown as Invariant,
      ...(options.file !== undefined || pos
        ? { source: { ...(options.file !== undefined ? { file: options.file } : {}), ...(pos ?? {}) } }
        : {}),
    });
  });
  if (issues.length > 0) throw new SpecError(issues, { code: "core.spec_invalid" });
  return out;
}
