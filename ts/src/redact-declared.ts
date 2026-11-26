/**
 * Declared secrets (the redaction guarantee, DESIGN "Redaction guarantee"): fields declared secret are always masked,
 * in every shape. Declared in the tool's input schema (`"x-viewport-secret": true`, `"writeOnly": true`,
 * `"format": "password"`, at any depth) or in the policy (`secrets:` tool patterns to JSONPaths over the Action
 * document, e.g. `$.args.card.number`). Scalars are masked by value; objects and arrays are masked whole, one marker
 * over their canonical JSON. Runs before the heuristics, and again after a custom redact function.
 */

import { jcs, parsePath, queryPathNodes } from "@viewportai/core";
import { isPlainObject } from "./util.js";

type Schema = Record<string, unknown>;

const isSecretSchema = (s: unknown): boolean =>
  isPlainObject(s) && (s["x-viewport-secret"] === true || s.writeOnly === true || s.format === "password");

/** The marker for a whole declared value: scalars by value, objects and arrays by their JCS. Null stays null. */
function markWhole(v: unknown, mark: (s: string) => string): unknown {
  if (v === null || v === undefined) return v;
  if (typeof v === "string") return mark(v);
  if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") return mark(String(v));
  try {
    return mark(jcs(v));
  } catch {
    return mark(String(v));
  }
}

/** Property schemas of an object schema, including those reached through allOf / anyOf / oneOf. */
function propertySchemas(schema: Schema): Map<string, unknown[]> {
  const out = new Map<string, unknown[]>();
  const visit = (s: unknown) => {
    if (!isPlainObject(s)) return;
    if (isPlainObject(s.properties))
      for (const [k, v] of Object.entries(s.properties)) out.set(k, [...(out.get(k) ?? []), v]);
    for (const k of ["allOf", "anyOf", "oneOf"]) if (Array.isArray(s[k])) for (const x of s[k] as unknown[]) visit(x);
  };
  visit(schema);
  return out;
}

function itemSchemas(schema: Schema): unknown[] {
  const out: unknown[] = [];
  const visit = (s: unknown) => {
    if (!isPlainObject(s)) return;
    if (s.items !== undefined) out.push(...(Array.isArray(s.items) ? s.items : [s.items]));
    for (const k of ["allOf", "anyOf", "oneOf"]) if (Array.isArray(s[k])) for (const x of s[k] as unknown[]) visit(x);
  };
  visit(schema);
  return out;
}

function applySchema(value: unknown, schemas: readonly unknown[], mark: (s: string) => string): unknown {
  if (schemas.some(isSecretSchema)) return markWhole(value, mark);
  if (Array.isArray(value)) {
    const items = schemas.flatMap((s) => (isPlainObject(s) ? itemSchemas(s) : []));
    return items.length === 0 ? value : value.map((x) => applySchema(x, items, mark));
  }
  if (isPlainObject(value)) {
    const props = new Map<string, unknown[]>();
    for (const s of schemas)
      if (isPlainObject(s)) for (const [k, v] of propertySchemas(s)) props.set(k, [...(props.get(k) ?? []), ...v]);
    if (props.size === 0) return value;
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      const ps = props.get(k);
      out[k] = ps ? applySchema(v, ps, mark) : v;
    }
    return out;
  }
  return value;
}

/** Validate a declared secret path (a JSONPath over the Action document). Throws core's SpecError. */
export function checkSecretPath(path: string): void {
  parsePath(path);
}

/**
 * Mask declared secrets in `args`. `paths` are JSONPaths over the Action document (`{ args }`); only nodes inside
 * `args` are masked. Returns a new value.
 */
export function maskDeclared(
  args: unknown,
  mark: (s: string) => string,
  options: { inputSchema?: unknown; paths?: readonly string[] } = {},
): unknown {
  let out = options.inputSchema === undefined ? args : applySchema(args, [options.inputSchema], mark);
  if (options.paths && options.paths.length > 0) {
    const doc = { args: structuredClone(out) } as Record<string, unknown>;
    for (const p of options.paths) {
      let nodes: { segments: (string | number)[] }[];
      try {
        nodes = queryPathNodes(doc, p);
      } catch {
        continue;
      }
      // Deepest first, so masking a parent whole never hides a child path being set afterwards.
      nodes.sort((a, b) => b.segments.length - a.segments.length);
      for (const n of nodes) {
        if (n.segments[0] !== "args") continue;
        if (n.segments.length === 1) {
          doc.args = markWhole(doc.args, mark);
          continue;
        }
        let parent: unknown = doc;
        for (const seg of n.segments.slice(0, -1)) {
          parent = (parent as Record<string | number, unknown> | undefined)?.[seg];
          if (parent === null || typeof parent !== "object") break;
        }
        const last = n.segments[n.segments.length - 1] as string | number;
        if (parent !== null && typeof parent === "object" && last in (parent as object))
          (parent as Record<string | number, unknown>)[last] = markWhole(
            (parent as Record<string | number, unknown>)[last],
            mark,
          );
      }
    }
    out = doc.args;
  }
  return out;
}
