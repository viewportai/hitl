/** Shared helpers for built-in channels. Edge safe. */

import { HitlError } from "../errors.js";

export type FetchLike = (
  input: string,
  init: { method: string; headers: Record<string, string>; body: string; signal?: AbortSignal },
) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
  text(): Promise<string>;
}>;

/** An environment variable, when the runtime has `process.env`. */
export function env(name: string): string | undefined {
  const v = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.[name];
  return v === undefined || v === "" ? undefined : v;
}

export function required(value: string | undefined, what: string, envName: string): string {
  if (value === undefined || value === "") {
    throw new HitlError("hitl.channel_config", `${what} is required: pass it in code or set ${envName}`);
  }
  return value;
}

export function defaultFetch(): FetchLike {
  const f = (globalThis as { fetch?: FetchLike }).fetch;
  if (!f) throw new HitlError("hitl.channel_config", "fetch is not available; pass `fetch` in the channel options");
  return f;
}

const cps = (s: string): number => [...s].length;

/** The shortest a cut value gets: below it a card cannot show every key and must not offer Approve. */
export const MIN_FIELD_CHARS = 40;

/** A value cut to `b` code points, with what was left out. */
function cutValue(text: string, b: number): string {
  const chars = [...text];
  if (chars.length <= b) return text;
  return `${chars.slice(0, b).join("")}…(${chars.length - b} more chars; full value covered by the digest)`;
}

/**
 * Pretty JSON for humans that always shows every top-level key: when the whole does not fit, each value is cut to the
 * same cap `b` (the largest that fits, never under MIN_FIELD_CHARS) with a note of what was left out; the digest
 * covers the full args. `fits` is false when even the smallest cap is too long: the reviewer cannot see every key.
 * `ok` adds a size test of the caller's own (Slack measures the escaped text).
 */
export function renderArgs(
  args: unknown,
  max: number,
  ok: (text: string) => boolean = () => true,
): { text: string; truncated: boolean; fits: boolean } {
  const fitsIn = (t: string) => cps(t) <= max && ok(t);
  const full = JSON.stringify(args, null, 2) ?? "null";
  if (fitsIn(full)) return { text: full, truncated: false, fits: true };
  if (args === null || typeof args !== "object" || Array.isArray(args)) {
    // No keys to keep: one value, cut like a field.
    let lo = 0;
    let hi = cps(full);
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (fitsIn(cutValue(full, mid))) lo = mid;
      else hi = mid - 1;
    }
    return { text: cutValue(full, lo), truncated: true, fits: true };
  }
  const entries = Object.entries(args as Record<string, unknown>).map(
    ([k, v]) => [JSON.stringify(k), (JSON.stringify(v, null, 2) ?? "null").replace(/\n/g, "\n  ")] as const,
  );
  const render = (b: number) => `{\n${entries.map(([k, v]) => `  ${k}: ${cutValue(v, b)}`).join(",\n")}\n}`;
  const longest = Math.max(0, ...entries.map(([, v]) => cps(v)));
  if (!fitsIn(render(MIN_FIELD_CHARS))) return { text: render(MIN_FIELD_CHARS), truncated: true, fits: false };
  let lo = MIN_FIELD_CHARS;
  let hi = longest;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (fitsIn(render(mid))) lo = mid;
    else hi = mid - 1;
  }
  return { text: render(lo), truncated: true, fits: true };
}
