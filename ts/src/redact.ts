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

/**
 * The per-tenant redaction key derived from a master key (F2): HMAC-SHA256(master, "viewport.hitl.redact:" + tag),
 * tag `t:<tenant>` or `none`. Nothing is stored.
 */
export function deriveRedactKey(master: Uint8Array | string, tenant: string | null | undefined): Uint8Array {
  const tag = tenant === null || tenant === undefined ? "none" : `t:${tenant}`;
  return fromHex(hmacSha256Hex(master, `viewport.hitl.redact:${tag}`));
}

/** The marker for one masked value: `[redacted hmac:<first 12 hex of HMAC-SHA256(key, value)>]`. */
export const redactionMarker = (value: string, key: Uint8Array | string): string =>
  `[redacted hmac:${hmacSha256Hex(key, value).slice(0, 12)}]`;

/**
 * Keys whose values are masked. Compared case-insensitively, with `-` and `_` treated alike, exactly; plus any key
 * ending in one of `SECRET_KEY_SUFFIXES`. Same lists in both languages (spec/conformance/redact).
 */
export const SECRET_KEYS: readonly string[] = [
  "session_token",
  "security_token",
  "secret_key",
  "signing_key",
  "encryption_key",
  "master_key",
  "private_key_pem",
  "password",
  "passwd",
  "passphrase",
  "pin",
  "passcode",
  "otp",
  "cvv",
  "cvc",
  "secret",
  "client_secret",
  "api_key",
  "apikey",
  "x_api_key",
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "auth_token",
  "x_auth_token",
  "authorization",
  "proxy_authorization",
  "cookie",
  "set_cookie",
  "private_key",
  "aws_secret_access_key",
  "db_password",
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
/**
 * Key normalization (G1): split camelCase and PascalCase (`accessToken` -> `access_token`, `APIKey` -> `api_key`),
 * lowercase, map every run of non-alphanumerics to one `_`, trim `_`.
 */
export function normalizeKey(k: string): string {
  return k
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}
/**
 * How a key is treated (F1): `exact` (an exact secret key, or a suffix key the tool's schema declares) masks any
 * scalar; `shaped` (a suffix key in a free-form map or not declared) masks only a secret-shaped string; `none`.
 */
const keyKind = (k: string, declared: ReadonlySet<string> | undefined): "exact" | "shaped" | "none" => {
  const n = normalizeKey(k);
  if (KEYS.has(n)) return "exact";
  if (!SECRET_KEY_SUFFIXES.some((s) => n.endsWith(s) && n.length > s.length)) return "none";
  return declared?.has(k) ? "exact" : "shaped";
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
  // F1: an exact secret key masks any scalar whatever it contains (a passphrase has spaces); objects and arrays under
  // it are walked. A suffix key without a declaring schema masks only a secret-shaped string (no whitespace, at most
  // 512 code points), so attacker free text under such a key stays visible.
  const maskExact = (v: unknown): unknown => {
    if (v === null || v === undefined) return v;
    if (typeof v === "string") return mark(v);
    if (typeof v === "number" || typeof v === "boolean" || typeof v === "bigint") return mark(String(v));
    return walk(v);
  };
  const maskShaped = (v: unknown): unknown =>
    typeof v === "string" && !/\s/.test(v) && [...v].length <= 512 ? mark(v) : walk(v);
  const maskString = (s: string): string => {
    if (TOKENS.some((re) => re.test(s))) return mark(s);
    const url = USERINFO_URL.exec(s);
    if (url) return `${url[1]}${mark(url[2] as string)}${url[3]}`;
    return s;
  };
  const byKind = (k: string, v: unknown): unknown => {
    const kind = keyKind(k, declared);
    return kind === "exact" ? maskExact(v) : kind === "shaped" ? maskShaped(v) : walk(v);
  };
  // G2: `NAME=value` with a secret NAME masks the value (exact names any value; suffix names a secret-shaped value).
  const envString = (s: string): string | undefined => {
    const m = /^([^\s=]+)=([\s\S]*)$/.exec(s);
    if (!m) return undefined;
    const kind = keyKind(m[1] as string, declared);
    const value = m[2] as string;
    if (kind === "exact" || (kind === "shaped" && !/\s/.test(value) && [...value].length <= 512))
      return `${m[1]}=${mark(value)}`;
    return undefined;
  };
  const walk = (v: unknown): unknown => {
    if (typeof v === "string") {
      const t = maskString(v);
      return t !== v ? t : (envString(v) ?? v);
    }
    if (Array.isArray(v)) {
      // G2: a [name, value] pair with a secret name.
      if (v.length === 2 && typeof v[0] === "string" && keyKind(v[0], declared) !== "none")
        return [v[0], byKind(v[0], v[1])];
      return v.map(walk);
    }
    if (v && typeof v === "object") {
      const o = v as Record<string, unknown>;
      // G2: { name | key, value } records (HAR headers, k8s env) with a secret name.
      const named = typeof o.name === "string" ? o.name : typeof o.key === "string" ? o.key : undefined;
      if (named !== undefined && "value" in o && keyKind(named, declared) !== "none") {
        const out: Record<string, unknown> = {};
        for (const [k, x] of Object.entries(o)) out[k] = k === "value" ? byKind(named, x) : walk(x);
        return out;
      }
      const out: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        const kind = keyKind(k, declared);
        out[k] = kind === "exact" ? maskExact(x) : kind === "shaped" ? maskShaped(x) : walk(x);
      }
      return out;
    }
    return v;
  };
  return walk(args);
}
