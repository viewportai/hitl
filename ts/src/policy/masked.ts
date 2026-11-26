/**
 * Review H6-4: messages about values that are masked in this action (declared secrets and heuristically masked
 * values) never embed the value. Failure lines for such paths are rebuilt from the structured MatchFailure (path,
 * operator, status) and the value's type, not by string replacement.
 */
import { formatPath, joinPath, type MatchFailure, type PathSegment } from "@viewportai/core";
import { redactionMarker, redactSecrets } from "../redact.js";
import { maskDeclared } from "../redact-declared.js";
import type { Action } from "../types.js";
import { isPlainObject } from "../util.js";

export interface Masked {
  /** Paths over the match target (`args.card`, `args.items[2]`) whose value the redacted args do not show. */
  readonly paths: ReadonlySet<string>;
  /** The type of every node under `args`, by path. */
  readonly types: ReadonlyMap<string, string>;
  /** String forms of the masked values (4+ characters), as a second check on messages. */
  readonly values: readonly string[];
}

const typeOf = (v: unknown): string =>
  v === null ? "null" : Array.isArray(v) ? "array" : isPlainObject(v) ? "object" : typeof v;

function leaves(v: unknown, out: string[]): void {
  if (Array.isArray(v)) for (const x of v) leaves(x, out);
  else if (isPlainObject(v)) for (const x of Object.values(v)) leaves(x, out);
  else if (v !== null && v !== undefined) {
    const s = String(v);
    if (s.length >= 4) out.push(s);
  }
}

/** Compare the args with their redacted form: every node the redaction changed is masked. Undefined when none. */
export function maskedPaths(original: unknown, redacted: unknown): Masked | undefined {
  const paths = new Set<string>();
  const types = new Map<string, string>();
  const values: string[] = [];
  const walk = (o: unknown, r: unknown, at: PathSegment[]): void => {
    const path = formatPath(at);
    types.set(path, typeOf(o));
    if (Array.isArray(o) && Array.isArray(r) && o.length === r.length) {
      for (let i = 0; i < o.length; i++) walk(o[i], r[i], [...at, i]);
      return;
    }
    if (Array.isArray(o)) for (let i = 0; i < o.length; i++) types.set(formatPath([...at, i]), typeOf(o[i]));
    if (isPlainObject(o) && isPlainObject(r)) {
      for (const [k, x] of Object.entries(o)) walk(x, k in r ? r[k] : undefined, [...at, k]);
      return;
    }
    if (o === r) return;
    paths.add(path);
    leaves(o, values);
  };
  walk(original, redacted, ["args"]);
  return paths.size === 0 ? undefined : { paths, types, values };
}

const under = (path: string, parent: string): boolean =>
  parent === "" || path === parent || path.startsWith(`${parent}.`) || path.startsWith(`${parent}[`);

/** Does a failure at `path` concern a masked value (the value itself, inside it, or a container holding it)? */
export function touchesMasked(masked: Masked, path: string): boolean {
  for (const m of masked.paths) if (under(path, m) || under(m, path)) return true;
  return false;
}

const article = (t: string): string => (/^[aeiou]/.test(t) ? `an ${t}` : `a ${t}`);

/** `path: message`, or for a masked path a message rebuilt from the failure's structure without the value. */
export function failureLine(f: MatchFailure, masked: Masked | undefined): string {
  if (!masked) return `${f.path || "value"}: ${f.message}`;
  // A json_schema failure names the first failing instance location in its message: use it as the path.
  const inner =
    f.operator === "json_schema" ? /^does not match the schema: ([^\s:]+): /.exec(f.message)?.[1] : undefined;
  const path = inner !== undefined ? joinPath(f.path, inner) : f.path;
  if (!touchesMasked(masked, path) && !masked.values.some((v) => f.message.includes(v)))
    return `${f.path || "value"}: ${f.message}`;
  const where = path || "value";
  const type = masked.types.get(path);
  const verdict = f.status === "unknown" ? "could not be decided" : "did not match";
  return `${where}: ${f.operator} ${verdict}${type ? ` on ${article(type)}` : ""} (value masked)`;
}

/** A throwaway key: only which values the redaction changes matters here. */
const PROBE_KEY = "viewport-hitl-mask-probe-0000000000000000";

/**
 * The paths the default redaction masks in this action (M7-1): input schema secrets, the policy's `secrets:` paths
 * and the default rules. The policy engine uses it when the caller (the gate) does not say, so `explain` and `test`
 * never print a declared secret either.
 */
export function maskedForAction(
  action: Action,
  secretPaths: readonly string[],
  schemas: readonly Record<string, unknown>[] = [],
): Masked | undefined {
  const mark = (v: string) => redactionMarker(v, PROBE_KEY);
  try {
    let out: unknown = structuredClone(action.args);
    for (const inputSchema of schemas) out = maskDeclared(out, mark, { inputSchema });
    out = maskDeclared(out, mark, { paths: secretPaths });
    const scope =
      schemas.length === 0 ? {} : { inputSchema: schemas.length === 1 ? schemas[0] : { allOf: [...schemas] } };
    return maskedPaths(action.args, redactSecrets(out, PROBE_KEY, scope));
  } catch {
    // Unredactable args: withhold every value.
    return maskedPaths(action.args, "[redacted]");
  }
}
