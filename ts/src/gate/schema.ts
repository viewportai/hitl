/**
 * The JSON Schema of a framework tool's input, for `authorize` / `redeem` (`secretsSchema`), so declared secrets
 * (`x-viewport-secret`, `writeOnly`, `format: password`) apply in every adapter (review H6-2).
 *
 * Accepts a JSON Schema object, a Standard JSON Schema (zod 4, valibot, arktype: `~standard.jsonSchema`), or a
 * zod raw shape (`{ field: z.string() }`, the Claude Agent SDK MCP tool form). Returns undefined when the input is
 * none of these or cannot be converted; the default (heuristic) redaction still applies then.
 */

export type JsonSchema = Record<string, unknown>;

interface StandardJson {
  "~standard": { jsonSchema: { input(options: { target: string }): unknown } };
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null;

const isStandardJson = (v: unknown): v is StandardJson =>
  isObject(v) && typeof (v["~standard"] as StandardJson["~standard"] | undefined)?.jsonSchema?.input === "function";

/** A Standard Schema (validating) value: zod, valibot and arktype schemas all carry `~standard.validate`. */
const isStandardSchema = (v: unknown): boolean =>
  isObject(v) && typeof (v["~standard"] as { validate?: unknown } | undefined)?.validate === "function";

function fromStandard(s: StandardJson): JsonSchema | undefined {
  const out = s["~standard"].jsonSchema.input({ target: "draft-2020-12" });
  return isObject(out) ? out : undefined;
}

/** True when the field accepts `undefined` (optional), checked through its synchronous Standard Schema validator. */
function optional(field: unknown): boolean {
  const validate = (field as { "~standard"?: { validate?: (v: unknown) => unknown } })["~standard"]?.validate;
  if (typeof validate !== "function") return false;
  const r = validate(undefined) as { issues?: unknown } | PromiseLike<unknown>;
  return !(r && typeof (r as PromiseLike<unknown>).then === "function") && !(r as { issues?: unknown }).issues;
}

const cache = new WeakMap<object, JsonSchema | null>();

export function toolInputSchema(schema: unknown): JsonSchema | undefined {
  if (!isObject(schema) && typeof schema !== "function") return undefined;
  const key = schema as object;
  const hit = cache.get(key);
  if (hit !== undefined) return hit ?? undefined;
  let out: JsonSchema | undefined;
  try {
    if (isStandardJson(schema)) out = fromStandard(schema);
    else if (isStandardSchema(schema)) out = undefined;
    else if (isObject(schema)) {
      const values = Object.values(schema);
      if (values.length > 0 && values.every(isStandardJson)) {
        // A raw shape: one Standard JSON Schema per field.
        const properties: Record<string, unknown> = {};
        const required: string[] = [];
        for (const [k, v] of Object.entries(schema)) {
          properties[k] = fromStandard(v as StandardJson) ?? {};
          if (!optional(v)) required.push(k);
        }
        out = { type: "object", properties, ...(required.length > 0 ? { required } : {}) };
      } else if (values.some(isStandardSchema)) out = undefined;
      else out = schema;
    }
  } catch {
    out = undefined;
  }
  cache.set(key, out ?? null);
  return out;
}

/** `{ secretsSchema }` for an authorize / redeem options spread (masking only, never validation), or nothing. */
export const schemaOption = (schema: JsonSchema | undefined): { secretsSchema?: JsonSchema } =>
  schema !== undefined && Object.keys(schema).length > 0 ? { secretsSchema: schema } : {};
