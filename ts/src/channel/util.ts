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

/** Pretty JSON for humans, truncated by code points with a label (the digest identifies the full args). */
export function renderArgs(args: unknown, max: number): { text: string; truncated: boolean } {
  const full = JSON.stringify(args, null, 2) ?? "null";
  const cps = [...full];
  if (cps.length <= max) return { text: full, truncated: false };
  return { text: `${cps.slice(0, max).join("")}\n... (truncated; the digest covers the full args)`, truncated: true };
}
