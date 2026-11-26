/** Tool helpers for `gate.wrap` and `gate.tool`. */

import {
  compileMatcher,
  type defineTool,
  type JsonSchemaObject,
  joinPath,
  type StandardJsonSchema,
  type Tool,
} from "@viewportai/core";
import { failureLine, type Masked } from "../policy/masked.js";

/** The argument type `defineTool` infers from an `input_schema`. */
export type ToolArgs<S extends JsonSchemaObject | StandardJsonSchema> =
  ReturnType<typeof defineTool<S, unknown>> extends Tool<infer A, unknown> ? A : never;

export function safeCall<T>(fn: (args: never) => T, args: unknown): T | undefined {
  try {
    return fn(args as never);
  } catch {
    return undefined;
  }
}

const schemaCache = new WeakMap<object, ReturnType<typeof compileMatcher> | null>();

/**
 * Validate args against a tool's JSON Schema with core's `json_schema` matcher. Returns the problem, one line per
 * failure with paths over the action (`args.card`); lines about masked values are rebuilt without the value (H6-4).
 */
export function validateArgs(schema: Record<string, unknown>, args: unknown, masked?: Masked): string | null {
  let m = schemaCache.get(schema);
  if (m === undefined) {
    try {
      m = compileMatcher({ json_schema: schema }, { parseJsonStrings: false });
    } catch {
      m = null;
    }
    schemaCache.set(schema, m);
  }
  if (m === null) return null;
  const r = m.match(args);
  if (r.status === "pass") return null;
  if (r.failures.length === 0) return r.message;
  return r.failures.map((f) => failureLine({ ...f, path: joinPath("args", f.path) }, masked)).join("\n");
}
