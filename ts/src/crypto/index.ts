/**
 * WebCrypto-only primitives (edge safe: Node >= 22, Workers, Deno, Bun, browsers). HMAC-SHA256 signing, constant-time
 * comparison, Standard Webhooks signatures and signed single-use link tokens. Nothing here touches Node built-ins.
 */

import { jcs } from "@viewportai/core";

const encoder = new TextEncoder();

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("WebCrypto (crypto.subtle) is not available in this runtime");
  return s;
}

const keyCache = new Map<string, Promise<CryptoKey>>();

function hmacKey(secret: Uint8Array | string): Promise<CryptoKey> {
  const bytes = typeof secret === "string" ? encoder.encode(secret) : secret;
  const cacheKey = typeof secret === "string" ? `s:${secret}` : `b:${toBase64(bytes)}`;
  let key = keyCache.get(cacheKey);
  if (!key) {
    key = subtle().importKey("raw", bytes as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    if (keyCache.size > 256) keyCache.clear();
    keyCache.set(cacheKey, key);
  }
  return key;
}

/** HMAC-SHA256 of `message` (UTF-8) with `secret` (UTF-8 text or raw bytes). */
export async function hmacSha256(secret: Uint8Array | string, message: string | Uint8Array): Promise<Uint8Array> {
  const data = typeof message === "string" ? encoder.encode(message) : message;
  return new Uint8Array(await subtle().sign("HMAC", await hmacKey(secret), data as BufferSource));
}

/** Constant-time equality over strings or bytes. Length differences return false without early exit on content. */
export function timingSafeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  const x = typeof a === "string" ? encoder.encode(a) : a;
  const y = typeof b === "string" ? encoder.encode(b) : b;
  const len = Math.max(x.length, y.length);
  let diff = x.length ^ y.length;
  for (let i = 0; i < len; i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/** Decodes standard or URL-safe base64. Throws on invalid input. */
export function fromBase64(text: string): Uint8Array {
  const std = text.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(std + "=".repeat((4 - (std.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export const toBase64Url = (bytes: Uint8Array): string =>
  toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/** Cryptographically random bytes. */
export function randomBytes(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

// ---------------------------------------------------------------- Standard Webhooks

/** Seconds of clock skew accepted on either side of a timestamp. */
export const DEFAULT_TOLERANCE_S = 300;

export type SignatureCheck = { ok: true } | { ok: false; code: string; reason: string };

/**
 * A Standard Webhooks secret: `whsec_<base64>` decodes to raw key bytes; any other string is used as UTF-8 bytes.
 * https://www.standardwebhooks.com
 */
export function webhookSecretBytes(secret: string): Uint8Array {
  if (secret.startsWith("whsec_")) return fromBase64(secret.slice(6));
  return encoder.encode(secret);
}

/** `v1,<base64 HMAC-SHA256("{id}.{timestamp}.{body}")>`. */
export async function signStandardWebhook(
  secret: string,
  id: string,
  timestampS: number,
  body: string,
): Promise<string> {
  const mac = await hmacSha256(webhookSecretBytes(secret), `${id}.${timestampS}.${body}`);
  return `v1,${toBase64(mac)}`;
}

/** Headers for a signed Standard Webhooks request. */
export async function standardWebhookHeaders(
  secret: string,
  id: string,
  timestampS: number,
  body: string,
): Promise<Record<string, string>> {
  return {
    "webhook-id": id,
    "webhook-timestamp": String(timestampS),
    "webhook-signature": await signStandardWebhook(secret, id, timestampS, body),
  };
}

/**
 * Verify Standard Webhooks headers over the raw body: timestamp inside the tolerance window, then any `v1,` signature
 * in the space-separated list matching in constant time. Replays are the caller's job (dedupe by `webhook-id`).
 */
export async function verifyStandardWebhook(
  secret: string,
  headers: Headers,
  body: string,
  nowMs: number,
  toleranceS = DEFAULT_TOLERANCE_S,
): Promise<SignatureCheck> {
  const id = headers.get("webhook-id");
  const ts = headers.get("webhook-timestamp");
  const sig = headers.get("webhook-signature");
  if (!id || !ts || !sig)
    return {
      ok: false,
      code: "hitl.signature_missing",
      reason: "missing webhook-id, webhook-timestamp or webhook-signature",
    };
  if (!/^[0-9]{1,12}$/.test(ts))
    return { ok: false, code: "hitl.signature_invalid", reason: "webhook-timestamp is not a number" };
  if (Math.abs(nowMs / 1000 - Number(ts)) > toleranceS) {
    return { ok: false, code: "hitl.signature_stale", reason: "webhook-timestamp is outside the tolerance window" };
  }
  const expected = await signStandardWebhook(secret, id, Number(ts), body);
  let match = false;
  for (const candidate of sig.split(" ")) if (timingSafeEqual(candidate, expected)) match = true;
  return match ? { ok: true } : { ok: false, code: "hitl.signature_invalid", reason: "no webhook-signature matches" };
}

/**
 * What a status read signs instead of a body (Console H7): `GET approvals/<approval_id>`. Binding the approval id
 * means a captured signature cannot read another approval.
 */
export const statusRequestPayload = (approvalId: string): string => `GET approvals/${approvalId}`;

// ---------------------------------------------------------------- Standard Webhooks, asymmetric (v1a, Ed25519)

const keyText = (text: string): string =>
  text
    .trim()
    .replace(/ /g, "+")
    .replace(/^whpk_/, "")
    .replace(/^whsk_/, "");

/**
 * An Ed25519 public key for verifying: a `CryptoKey`, 32 raw bytes, or text (`whpk_<base64>`, or bare base64 or
 * base64url of the 32 raw bytes). Throws on anything else.
 */
export async function ed25519PublicKey(key: string | Uint8Array | CryptoKey): Promise<CryptoKey> {
  if (typeof key === "object" && !(key instanceof Uint8Array)) {
    if (key.algorithm?.name !== "Ed25519" || key.type !== "public")
      throw new Error("expected an Ed25519 public CryptoKey");
    return key;
  }
  let bytes: Uint8Array;
  try {
    bytes = typeof key === "string" ? fromBase64(keyText(key)) : key;
  } catch {
    throw new Error("the Ed25519 public key is not base64");
  }
  if (bytes.length !== 32) throw new Error(`an Ed25519 public key is 32 bytes, got ${bytes.length}`);
  return subtle().importKey("raw", bytes as BufferSource, { name: "Ed25519" }, false, ["verify"]);
}

/** `whpk_<base64>` text for an Ed25519 public key (what Console prints and `?k=` carries, URL-encoded). */
export async function ed25519PublicKeyText(key: CryptoKey): Promise<string> {
  return `whpk_${toBase64(new Uint8Array(await subtle().exportKey("raw", key)))}`;
}

/** `v1a,<base64 Ed25519 signature over "{id}.{timestamp}.{payload}">` (Standard Webhooks asymmetric). */
export async function signEd25519Webhook(
  privateKey: CryptoKey,
  id: string,
  timestampS: number,
  payload: string,
): Promise<string> {
  const sig = await subtle().sign("Ed25519", privateKey, encoder.encode(`${id}.${timestampS}.${payload}`));
  return `v1a,${toBase64(new Uint8Array(sig))}`;
}

/** Headers for an Ed25519-signed Standard Webhooks message. */
export async function ed25519WebhookHeaders(
  privateKey: CryptoKey,
  id: string,
  timestampS: number,
  payload: string,
): Promise<Record<string, string>> {
  return {
    "webhook-id": id,
    "webhook-timestamp": String(timestampS),
    "webhook-signature": await signEd25519Webhook(privateKey, id, timestampS, payload),
  };
}

/**
 * Verify Ed25519 (`v1a,`) Standard Webhooks headers over the raw payload: timestamp inside the window, then any
 * `v1a,` signature in the space-separated list verifying under `publicKey`. HMAC (`v1,`) entries never count.
 */
export async function verifyEd25519Webhook(
  publicKey: CryptoKey,
  headers: { get(name: string): string | null },
  payload: string,
  nowMs: number,
  toleranceS = DEFAULT_TOLERANCE_S,
): Promise<SignatureCheck> {
  const id = headers.get("webhook-id");
  const ts = headers.get("webhook-timestamp");
  const sig = headers.get("webhook-signature");
  if (!id || !ts || !sig)
    return {
      ok: false,
      code: "hitl.signature_missing",
      reason: "missing webhook-id, webhook-timestamp or webhook-signature",
    };
  if (!/^[0-9]{1,12}$/.test(ts))
    return { ok: false, code: "hitl.signature_invalid", reason: "webhook-timestamp is not a number" };
  if (Math.abs(nowMs / 1000 - Number(ts)) > toleranceS)
    return { ok: false, code: "hitl.signature_stale", reason: "webhook-timestamp is outside the tolerance window" };
  const data = encoder.encode(`${id}.${ts}.${payload}`);
  for (const candidate of sig.split(" ")) {
    if (!candidate.startsWith("v1a,")) continue;
    let bytes: Uint8Array;
    try {
      bytes = fromBase64(candidate.slice(4));
    } catch {
      continue;
    }
    if (bytes.length !== 64) continue;
    try {
      if (await subtle().verify("Ed25519", publicKey, bytes as BufferSource, data as BufferSource)) return { ok: true };
    } catch {
      // a malformed signature is a mismatch
    }
  }
  return { ok: false, code: "hitl.signature_invalid", reason: "no v1a webhook-signature verifies" };
}

// ---------------------------------------------------------------- Slack request signing

/** Slack v0 signature: `v0=` + hex HMAC-SHA256 over `v0:{timestamp}:{raw_body}`. */
export async function signSlack(signingSecret: string, timestampS: number | string, body: string): Promise<string> {
  return `v0=${toHex(await hmacSha256(signingSecret, `v0:${timestampS}:${body}`))}`;
}

/** Verify Slack's `x-slack-signature` and `x-slack-request-timestamp` (5 minute window, constant-time compare). */
export async function verifySlack(
  signingSecret: string,
  headers: Headers,
  body: string,
  nowMs: number,
  toleranceS = DEFAULT_TOLERANCE_S,
): Promise<SignatureCheck> {
  const ts = headers.get("x-slack-request-timestamp");
  const sig = headers.get("x-slack-signature");
  if (!ts || !sig) return { ok: false, code: "hitl.signature_missing", reason: "missing Slack signature headers" };
  if (!/^[0-9]{1,12}$/.test(ts)) return { ok: false, code: "hitl.signature_invalid", reason: "bad Slack timestamp" };
  if (Math.abs(nowMs / 1000 - Number(ts)) > toleranceS) {
    return { ok: false, code: "hitl.signature_stale", reason: "Slack timestamp is outside the 5 minute window" };
  }
  const expected = await signSlack(signingSecret, ts, body);
  return timingSafeEqual(sig, expected)
    ? { ok: true }
    : { ok: false, code: "hitl.signature_invalid", reason: "Slack signature does not match" };
}

// ---------------------------------------------------------------- link tokens

/** What a signed approval link binds. `exp` is epoch seconds. */
export interface LinkClaims {
  /** Approval id. */
  apr: string;
  /** Approver (requirement) name the link was issued for. */
  approver: string;
  /** The action digest the link holder will approve or deny. */
  digest: string;
  /** Identity of the person the link was sent to, e.g. `email:dana@example.com`. */
  sub: string;
  /** Expiry, epoch seconds. */
  exp: number;
  /** Unique token id; doubles as the review id, so a token can be used once. */
  jti: string;
  /** When set, the link can only give this answer. */
  ans?: "approve" | "deny";
}

/**
 * `<base64url(JCS(claims))>.<base64url(HMAC-SHA256(secret, "viewport-hitl-link." + payload))>`. RFC 8785 JCS makes
 * the token byte-identical across languages. Compact and URL safe.
 */
export async function signLinkToken(secret: string, claims: LinkClaims): Promise<string> {
  const payload = toBase64Url(encoder.encode(jcs(claims)));
  const mac = toBase64Url(await hmacSha256(secret, `viewport-hitl-link.${payload}`));
  return `${payload}.${mac}`;
}

export type LinkCheck = { ok: true; claims: LinkClaims } | { ok: false; code: string; reason: string };

/** Verify a link token's signature (constant time) and expiry. Single use is enforced by the gate (review id). */
export async function verifyLinkToken(secret: string, token: string, nowMs: number): Promise<LinkCheck> {
  const dot = token.indexOf(".");
  if (dot <= 0 || dot !== token.lastIndexOf("."))
    return { ok: false, code: "hitl.signature_invalid", reason: "malformed token" };
  const payload = token.slice(0, dot);
  const expected = toBase64Url(await hmacSha256(secret, `viewport-hitl-link.${payload}`));
  if (!timingSafeEqual(token.slice(dot + 1), expected))
    return { ok: false, code: "hitl.signature_invalid", reason: "token signature does not match" };
  let claims: LinkClaims;
  try {
    claims = JSON.parse(new TextDecoder().decode(fromBase64(payload))) as LinkClaims;
  } catch {
    return { ok: false, code: "hitl.signature_invalid", reason: "token payload is not JSON" };
  }
  const fields = ["apr", "approver", "digest", "sub", "jti"] as const;
  if (!fields.every((f) => typeof claims[f] === "string") || typeof claims.exp !== "number") {
    return { ok: false, code: "hitl.signature_invalid", reason: "token claims are incomplete" };
  }
  if (nowMs / 1000 >= claims.exp) return { ok: false, code: "hitl.link_expired", reason: "token expired" };
  return { ok: true, claims };
}
