import { jcs, jcsDigest, queryPath } from "@viewportai/core";
import { HitlError } from "./errors.js";
import type { Action } from "./types.js";

/**
 * Every integer-valued number must be exactly representable in both languages: |n| <= 2^53 - 1
 * (Number.MAX_SAFE_INTEGER). Larger ones (and bigint) are refused rather than rounded into another value.
 */
function checkIntegers(v: unknown, path: string): void {
  if (typeof v === "bigint")
    throw new HitlError("hitl.invalid_args", `${path || "args"}: bigint is not JSON; pass a string or a safe integer`);
  if (typeof v === "number") {
    if (Number.isInteger(v) && !Number.isSafeInteger(v))
      throw new HitlError(
        "hitl.invalid_args",
        `${path || "args"}: integer beyond +/-(2^53 - 1) cannot be represented exactly`,
      );
    return;
  }
  if (Array.isArray(v)) {
    for (const [i, x] of v.entries()) checkIntegers(x, `${path}[${i}]`);
  } else if (v && typeof v === "object")
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) checkIntegers(x, `${path}.${k}`);
}

/**
 * Freeze args: canonical JSON (RFC 8785) and back. Later mutation of the caller's object changes nothing. Args that
 * cannot be canonical JSON (unsafe integers, bigint, NaN, cycles) throw `HitlError("hitl.invalid_args")`.
 */
export function freezeArgs(args: unknown): { args: unknown; text: string; digest: string } {
  checkIntegers(args, "");
  let text: string;
  try {
    text = jcs(args === undefined || args === null ? {} : args);
  } catch (e) {
    throw new HitlError("hitl.invalid_args", `args are not canonical JSON: ${(e as Error).message}`, { cause: e });
  }
  return { args: deepFreeze(JSON.parse(text)), text, digest: jcsDigest(JSON.parse(text)) };
}

function deepFreeze<T>(v: T): T {
  if (v && typeof v === "object") {
    for (const k of Object.keys(v)) deepFreeze((v as Record<string, unknown>)[k]);
    Object.freeze(v);
  }
  return v;
}

/** The projection of context and actor onto the paths the policy reads. */
export function boundContext(action: Action, boundPaths: readonly string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const root = { context: action.context, actor: action.actor };
  for (const p of boundPaths) {
    const nodes = queryPath(root, `$.${p}`);
    if (nodes.length === 1 && nodes[0] !== undefined) out[p] = nodes[0];
  }
  return out;
}

/**
 * What approvals bind to: tool, args digest, actor id, resource, tenant, call id (or a nonce), and the context
 * the policy reads. A staging approval never matches a production action.
 */
export function actionDigest(
  action: Action,
  argsDigest: string,
  boundPaths: readonly string[],
  nonce?: string,
): string {
  const doc: Record<string, unknown> = {
    tool: action.tool,
    args_digest: argsDigest,
    bound: boundContext(action, boundPaths),
  };
  if (action.actor?.id !== undefined) doc.actor_id = action.actor.id;
  if (action.resource !== undefined) doc.resource = action.resource;
  if (action.tenant !== undefined) doc.tenant = action.tenant;
  if (action.call_id !== undefined) doc.call_id = action.call_id;
  else if (nonce !== undefined) doc.nonce = nonce;
  return jcsDigest(doc);
}

/**
 * The digest an `exact` grant binds: like `actionDigest` but without the call id or nonce, so "always allow this
 * exact action" matches later calls with the same tool, args, actor, resource, tenant and bound context.
 */
export function matchDigest(action: Action, argsDigest: string, boundPaths: readonly string[]): string {
  const { call_id: _c, ...rest } = action;
  return actionDigest(rest, argsDigest, boundPaths);
}

export const shortDigest = (d: string): string => d.replace(/^sha256:/, "").slice(0, 12);
