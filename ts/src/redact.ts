/**
 * Default secret redaction (DESIGN 10.10, reviews M3 and N4): what the gate stores and shows when no `redact` hook is
 * given. Digests always cover the unredacted args; this only changes what is persisted and delivered.
 *
 * Masking must never hide an attacker-chosen value from the approver, so values are masked only when the WHOLE string
 * is a credential token (anchored, no free text), and a masked value shows a short digest so different values stay
 * distinguishable: `[redacted sha256:<first 12 hex>]`.
 */

import { jcs, sha256Hex } from "@viewportai/core";

/** The mask for one value: `[redacted sha256:<first 12 hex of sha256 of the value>]`. */
export const REDACTED = (value: string): string => `[redacted sha256:${sha256Hex(value).slice(0, 12)}]`;

/**
 * Keys whose values are masked. Compared case-insensitively, with `-` and `_` treated alike, exactly; plus any key
 * ending in one of `SECRET_KEY_SUFFIXES`. Same lists in both languages (spec/conformance/redact).
 */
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
  "x_api_key",
  "x_auth_token",
  "auth_token",
  "aws_secret_access_key",
  "db_password",
  "session",
  "set_cookie",
];
export const SECRET_KEY_SUFFIXES: readonly string[] = ["_password", "_secret", "_token"];

/** Whole-string credential tokens (anchored). Free text containing a token-like substring is never masked. */
const TOKENS: readonly RegExp[] = [
  /^(?:Bearer|Basic) [A-Za-z0-9._~+/=-]{8,}$/,
  /^sk-[A-Za-z0-9_-]{20,}$/,
  /^sk_(?:live|test)_[A-Za-z0-9]{16,}$/,
  /^gh[pousr]_[A-Za-z0-9]{30,}$/,
  /^github_pat_[A-Za-z0-9_]{40,}$/,
  /^xox[abp]-[A-Za-z0-9-]{10,}$/,
  /^AKIA[0-9A-Z]{16}$/,
  /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/,
  /^-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*-----END [A-Z ]*PRIVATE KEY-----\s*$/,
];
/** A URL with userinfo: only the password part is masked. */
const USERINFO_URL = /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s:/@]*:)([^\s@/]+)(@\S*)$/;

const KEYS = new Set(SECRET_KEYS);
const normalizeKey = (k: string): string => k.toLowerCase().replace(/-/g, "_");
const secretKey = (k: string): boolean => {
  const n = normalizeKey(k);
  return KEYS.has(n) || SECRET_KEY_SUFFIXES.some((s) => n.endsWith(s) && n.length > s.length);
};

function maskValue(v: unknown): unknown {
  if (v === null || v === undefined) return v;
  if (typeof v === "string") return REDACTED(v);
  try {
    return REDACTED(jcs(v));
  } catch {
    return REDACTED(String(v));
  }
}

function maskString(s: string): string {
  if (TOKENS.some((re) => re.test(s))) return REDACTED(s);
  const url = USERINFO_URL.exec(s);
  if (url) return `${url[1]}${REDACTED(url[2] as string)}${url[3]}`;
  return s;
}

/** Mask secrets by key and by whole-string value, recursively. Returns a new value; the input is not changed. */
export function redactSecrets(args: unknown): unknown {
  if (typeof args === "string") return maskString(args);
  if (Array.isArray(args)) return args.map(redactSecrets);
  if (args && typeof args === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(args as Record<string, unknown>))
      out[k] = secretKey(k) ? maskValue(v) : redactSecrets(v);
    return out;
  }
  return args;
}
