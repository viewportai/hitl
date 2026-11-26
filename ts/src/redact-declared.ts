/**
 * Declared secrets (the redaction guarantee, DESIGN "Redaction guarantee"): fields declared secret are always masked,
 * in every shape. Declared in the tool's input schema (`"x-viewport-secret": true`, `"writeOnly": true`,
 * `"format": "password"`, at any depth) or in the policy (`secrets:` tool patterns to JSONPaths over the Action
 * document, e.g. `$.args.card.number`). Scalars are masked by value; objects and arrays are masked whole, one marker
 * over their canonical JSON. Runs before the heuristics, and again after a custom redact function.
 */

import { compileMatcher, jcs, parsePath, queryPathNodes } from "@viewportai/core";
import { isPlainObject } from "./util.js";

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

/** Marks a schema that must be treated as secret because it cannot be resolved (fail closed). */
const UNRESOLVED = { "x-viewport-secret": true } as const;

/** Resolve a local `$ref` (`#/...` JSON pointer) against the root schema; remote or broken refs are secret. */
function resolveRef(ref: string, root: unknown): unknown {
  if (!ref.startsWith("#")) return UNRESOLVED;
  let node: unknown = root;
  for (const raw of ref.slice(1).split("/").slice(1)) {
    const key = decodeURIComponent(raw).replace(/~1/g, "/").replace(/~0/g, "~");
    if (!isPlainObject(node) && !Array.isArray(node)) return UNRESOLVED;
    node = (node as Record<string, unknown>)[key];
    if (node === undefined) return UNRESOLVED;
  }
  return node;
}

/**
 * Expand a schema into the flat set of schemas that apply at the same location: itself, its `$ref` target, every
 * `allOf` / `anyOf` / `oneOf` branch, and `if` / `then` / `else` (all three: masking more is the safe side), with a
 * cycle guard on refs. A property is secret when ANY of them is.
 */
function expand(schema: unknown, root: unknown, seen: ReadonlySet<string> = new Set()): unknown[] {
  if (!isPlainObject(schema)) return [];
  const out: unknown[] = [schema];
  if (typeof schema.$ref === "string") {
    if (seen.has(schema.$ref)) return out;
    out.push(...expand(resolveRef(schema.$ref, root), root, new Set([...seen, schema.$ref])));
  }
  for (const k of ["allOf", "anyOf", "oneOf"])
    if (Array.isArray(schema[k])) for (const b of schema[k] as unknown[]) out.push(...expand(b, root, seen));
  for (const k of ["if", "then", "else"]) if (schema[k] !== undefined) out.push(...expand(schema[k], root, seen));
  return out;
}

/** A patternProperties regex (RE2, through core's matcher), or undefined when it cannot be compiled. */
function compiled(pattern: string): { test(key: string): boolean } | undefined {
  try {
    const m = compileMatcher({ regex: pattern });
    return { test: (key) => m.match(key).passed };
  } catch {
    return undefined;
  }
}

/** The schemas that apply to member `key` of an object governed by `schemas`. */
function memberSchemas(schemas: readonly unknown[], key: string): unknown[] {
  const out: unknown[] = [];
  for (const s of schemas) {
    if (!isPlainObject(s)) continue;
    let matched = false;
    if (isPlainObject(s.properties) && key in s.properties) {
      out.push(s.properties[key]);
      matched = true;
    }
    if (isPlainObject(s.patternProperties))
      for (const [pattern, ps] of Object.entries(s.patternProperties)) {
        const re = compiled(pattern);
        // An unusable pattern could have matched: treat its schema as applying (fail closed).
        if (!re || re.test(key)) {
          out.push(re ? ps : UNRESOLVED);
          matched = true;
        }
      }
    if (!matched) {
      if (s.additionalProperties !== undefined && typeof s.additionalProperties !== "boolean")
        out.push(s.additionalProperties);
      if (s.unevaluatedProperties !== undefined && typeof s.unevaluatedProperties !== "boolean")
        out.push(s.unevaluatedProperties);
    }
  }
  return out;
}

/** The schemas that apply to the whole object because of `dependentSchemas` triggered by present keys. */
function dependentSchemas(schemas: readonly unknown[], value: Record<string, unknown>): unknown[] {
  const out: unknown[] = [];
  for (const s of schemas)
    if (isPlainObject(s) && isPlainObject(s.dependentSchemas))
      for (const [k, ds] of Object.entries(s.dependentSchemas)) if (k in value) out.push(ds);
  return out;
}

/** The schemas that apply to element `i` of an array governed by `schemas`. */
function elementSchemas(schemas: readonly unknown[], i: number): unknown[] {
  const out: unknown[] = [];
  for (const s of schemas) {
    if (!isPlainObject(s)) continue;
    const prefix = Array.isArray(s.prefixItems)
      ? (s.prefixItems as unknown[])
      : Array.isArray(s.items)
        ? (s.items as unknown[])
        : [];
    if (i < prefix.length) out.push(prefix[i]);
    else if (isPlainObject(s.items)) out.push(s.items);
    else if (Array.isArray(s.items) && s.additionalItems !== undefined && typeof s.additionalItems !== "boolean")
      out.push(s.additionalItems);
    if (isPlainObject(s.contains)) out.push(s.contains);
  }
  return out;
}

function applySchema(
  value: unknown,
  schemas0: readonly unknown[],
  root: unknown,
  mark: (s: string) => string,
): unknown {
  let schemas = schemas0.flatMap((s) => expand(s, root));
  if (schemas.some(isSecretSchema)) return markWhole(value, mark);
  if (Array.isArray(value)) return value.map((x, i) => applySchema(x, elementSchemas(schemas, i), root, mark));
  if (isPlainObject(value)) {
    const deps = dependentSchemas(schemas, value).flatMap((s) => expand(s, root));
    if (deps.some(isSecretSchema)) return markWhole(value, mark);
    schemas = [...schemas, ...deps];
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      const ms = memberSchemas(schemas, k);
      out[k] = ms.length > 0 ? applySchema(v, ms, root, mark) : v;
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
  let out =
    options.inputSchema === undefined ? args : applySchema(args, [options.inputSchema], options.inputSchema, mark);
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
