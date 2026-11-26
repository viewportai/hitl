/**
 * Default secret redaction (DESIGN 10.10, review M3): what the gate stores and shows when no `redact` hook is given.
 * Digests always cover the unredacted args; this only changes what is persisted and delivered.
 */

export const REDACTED = "[redacted]";

/** Keys whose values are masked, compared case-insensitively and exactly. Same list in both languages. */
export const SECRET_KEYS: readonly string[] = [
  "api_key",
  "apikey",
  "secret",
  "password",
  "passwd",
  "token",
  "access_token",
  "refresh_token",
  "authorization",
  "cookie",
  "private_key",
  "client_secret",
];

/** String values that look like credentials: bearer tokens and common key prefixes. */
const SECRET_VALUE = /^(?:bearer\s+\S|sk-|sk_live_|ghp_|xox[abp]-)/i;
const KEYS = new Set(SECRET_KEYS);

/** Mask secrets by key and by value, recursively. Returns a new value; the input is not changed. */
export function redactSecrets(args: unknown): unknown {
  if (typeof args === "string") return SECRET_VALUE.test(args) ? REDACTED : args;
  if (Array.isArray(args)) return args.map(redactSecrets);
  if (args && typeof args === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(args as Record<string, unknown>))
      out[k] = KEYS.has(k.toLowerCase()) && v !== null && v !== undefined ? REDACTED : redactSecrets(v);
    return out;
  }
  return args;
}
