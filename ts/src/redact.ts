/**
 * Default secret redaction (DESIGN 10.10, reviews M3, N4, R1): what the gate stores and shows when no `redact` hook is
 * given. Digests always cover the unredacted args; this only changes what is persisted and delivered.
 *
 * Masking must never hide an attacker-chosen value from the approver, so values are masked only when the WHOLE string
 * is a credential token (anchored, no free text). A masked value shows a keyed marker,
 * `[redacted hmac:<first 12 hex of HMAC-SHA256(key, value)>]`: approvers can tell values apart, and without the key
 * nobody can brute-force low-entropy secrets (PINs, short passwords) from it.
 */

import { sha256Hex } from "@viewportai/core";

const encoder = new TextEncoder();
const fromHex = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (b) => Number.parseInt(b, 16));

/** HMAC-SHA256, synchronous (core's SHA-256), hex. RFC 2104. */
export function hmacSha256Hex(key: Uint8Array | string, message: string): string {
  let k = typeof key === "string" ? encoder.encode(key) : key;
  if (k.length > 64) k = fromHex(sha256Hex(k));
  const block = new Uint8Array(64);
  block.set(k);
  const inner = new Uint8Array(64 + encoder.encode(message).length);
  const outer = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    inner[i] = (block[i] as number) ^ 0x36;
    outer[i] = (block[i] as number) ^ 0x5c;
  }
  inner.set(encoder.encode(message), 64);
  outer.set(fromHex(sha256Hex(inner)), 64);
  return sha256Hex(outer);
}

/** The marker for one masked value: `[redacted hmac:<first 12 hex of HMAC-SHA256(key, value)>]`. */
export const redactionMarker = (value: string, key: Uint8Array | string): string =>
  `[redacted hmac:${hmacSha256Hex(key, value).slice(0, 12)}]`;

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
/** Exact names match everywhere; suffixes match only keys the tool's schema declares, when it has one (R5). */
const secretKey = (k: string, declared: ReadonlySet<string> | undefined): boolean => {
  const n = normalizeKey(k);
  if (KEYS.has(n)) return true;
  if (declared && !declared.has(k)) return false;
  return SECRET_KEY_SUFFIXES.some((s) => n.endsWith(s) && n.length > s.length);
};

/** Every property name a JSON Schema declares, at any depth (`properties` of objects, arrays and combinators). */
export function declaredKeys(schema: unknown, out: Set<string> = new Set()): Set<string> {
  if (Array.isArray(schema)) {
    for (const s of schema) declaredKeys(s, out);
    return out;
  }
  if (schema && typeof schema === "object") {
    const o = schema as Record<string, unknown>;
    if (o.properties && typeof o.properties === "object")
      for (const [k, v] of Object.entries(o.properties as Record<string, unknown>)) {
        out.add(k);
        declaredKeys(v, out);
      }
    for (const k of ["items", "additionalProperties", "anyOf", "oneOf", "allOf", "$defs", "definitions"])
      if (o[k] !== undefined)
        declaredKeys(k === "$defs" || k === "definitions" ? Object.values(o[k] as object) : o[k], out);
  }
  return out;
}

/**
 * Mask secrets by key and by whole-string value, recursively, with markers keyed by `key` (at least 16 bytes; the
 * gate passes its redaction key). Returns a new value; the input is not changed.
 */
export function redactSecrets(
  args: unknown,
  key: Uint8Array | string,
  options: { inputSchema?: unknown } = {},
): unknown {
  const declared = options.inputSchema === undefined ? undefined : declaredKeys(options.inputSchema);
  const mark = (v: string) => redactionMarker(v, key);
  // R5: under a secret-looking key, a value is masked only when it looks like a secret: a string with no whitespace
  // of at most 512 characters, or a number or boolean. Free text is shown; nested structures are walked.
  const maskValue = (v: unknown): unknown => {
    if (v === null || v === undefined) return v;
    if (typeof v === "string") return /\s/.test(v) || [...v].length > 512 ? maskString(v) : mark(v);
    if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") return mark(String(v));
    return walk(v);
  };
  const maskString = (s: string): string => {
    if (TOKENS.some((re) => re.test(s))) return mark(s);
    const url = USERINFO_URL.exec(s);
    if (url) return `${url[1]}${mark(url[2] as string)}${url[3]}`;
    return s;
  };
  const walk = (v: unknown): unknown => {
    if (typeof v === "string") return maskString(v);
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v as Record<string, unknown>))
        out[k] = secretKey(k, declared) ? maskValue(x) : walk(x);
      return out;
    }
    return v;
  };
  return walk(args);
}
