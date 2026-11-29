/**
 * The args a tool executes with must equal (by JCS) the args the gate digested and the human approved.
 * Frameworks validate (and may transform: zod `.transform`, `.default`, coercion, stripped keys) both before the gate
 * sees a call and again when the granted args are handed back to the tool. When the second validation is not
 * idempotent, what runs would differ from what was approved. `stableArgs` runs that validation up front and refuses
 * the call when it changes the granted args, so the tool never runs with something nobody approved. Used by the
 * adapters that hand args to a framework's own tool; core tools go through `call.revalidate` and `next(view)` instead.
 */
import { jcs } from "@viewportai/core";
import { HitlError } from "../errors.js";

export type ParseArgs = (args: unknown) => unknown;

/** Core's per-tool argument validator (`defineTool` / `wrapTool`), stored under a registered symbol. */
export const CORE_PARSE = Symbol.for("viewportai.tool.parse");

export const coreParser = (tool: unknown): ParseArgs | undefined => {
  const p = (tool as { [CORE_PARSE]?: unknown } | null | undefined)?.[CORE_PARSE];
  return typeof p === "function" ? (p as ParseArgs) : undefined;
};

/** Validate `granted` the way the tool will, and return the validated value only when it equals `granted`. */
export async function stableArgs(parse: ParseArgs | undefined, granted: unknown, tool: string): Promise<unknown> {
  if (!parse) return granted;
  const parsed = await parse(granted);
  if (jcs(parsed as never) !== jcs(granted as never))
    throw new HitlError(
      "hitl.args_unstable",
      `Not approved: ${tool}'s input schema changes the approved args when it validates them again (a non-idempotent transform), so they would not run as approved`,
    );
  return parsed;
}

type Validate = (v: unknown) => unknown;
const validatorOf = (s: unknown): Validate | undefined => {
  const v = (s as { "~standard"?: { validate?: unknown } } | null | undefined)?.["~standard"]?.validate;
  return typeof v === "function" ? (v as Validate) : undefined;
};

async function run(validate: Validate, value: unknown): Promise<unknown> {
  const r = (await validate(value)) as { value?: unknown; issues?: unknown };
  if (r.issues) throw new HitlError("hitl.invalid_args", "Invalid args for the tool's input schema");
  return r.value;
}

/**
 * The validator of a Standard Schema, or of a raw shape (`{ field: z.string() }`, Claude Agent SDK MCP tools) parsed
 * the way an object schema in strip mode does: each known field through its schema, unknown keys dropped.
 */
export function standardParser(schema: unknown): ParseArgs | undefined {
  const whole = validatorOf(schema);
  if (whole) return (args) => run(whole, args);
  if (typeof schema !== "object" || schema === null) return undefined;
  const fields = Object.entries(schema).map(([k, f]) => [k, validatorOf(f)] as const);
  if (fields.length === 0 || fields.some(([, v]) => !v)) return undefined;
  return async (args) => {
    if (typeof args !== "object" || args === null || Array.isArray(args))
      throw new HitlError("hitl.invalid_args", "Tool input must be an object");
    const out: Record<string, unknown> = {};
    for (const [k, v] of fields) {
      const value = await run(v as Validate, (args as Record<string, unknown>)[k]);
      if (value !== undefined) out[k] = value;
    }
    return out;
  };
}
