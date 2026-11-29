/**
 * `@viewportai/hitl/console`: approvals answered in Viewport Console.
 *
 * One setting, `VIEWPORT_HITL_CONSOLE_URL=<scheme>://<source_id>:<delivery_secret>@<host>[/<base>]?k=<public key>`:
 * - Deliveries (`approval.requested`, `approval.decided`) are POSTed to `<base>/hooks/hitl/<source_id>`, signed per
 *   Standard Webhooks with the delivery secret (HMAC, `v1,`).
 * - Reviews come back to `gate.webhooks()` under `/<channel name>` (default `/console`) signed by Console with an
 *   Ed25519 key that never leaves Console (`v1a,`); the gate holds only the public key, so a reader of the app's env
 *   can deliver requests but cannot forge answers. `by` is forced into `<channel name>:<user>` (default `console:<user>`), every message has a checked
 *   `type`, and the review id is `console:<webhook-id>`, so a replay is a duplicate.
 * - Status pull both ways: the gate asks Console (`GET .../approvals/<id>`, HMAC-signed; the answer must be
 *   Ed25519-signed), and Console asks the gate (Ed25519-signed; the answer is HMAC-signed).
 *
 * Explicit options win over the environment; `VIEWPORT_HITL_CONSOLE_PUBLIC_KEY` and the URL's `k` must agree.
 * Edge safe (WebCrypto only).
 */

import { newId } from "@viewportai/core";
import type { ApprovalRequest, Channel, Inbound, Receiver, StatusQuery } from "../channel/types.js";
import { env } from "../channel/util.js";
import {
  DEFAULT_TOLERANCE_S,
  ed25519PublicKey,
  fromBase64,
  standardWebhookHeaders,
  statusRequestPayload,
  toBase64,
  verifyEd25519Webhook,
} from "../crypto/index.js";
import { HitlError } from "../errors.js";
import type { ReviewInput } from "../types.js";
import { isPlainObject } from "../util.js";

export const CONSOLE_URL_ENV = "VIEWPORT_HITL_CONSOLE_URL";
export const CONSOLE_PUBLIC_KEY_ENV = "VIEWPORT_HITL_CONSOLE_PUBLIC_KEY";

/** The fetch surface the console channel uses (it reads response headers to verify Console's signatures). */
export type ConsoleFetch = (
  input: string,
  init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal },
) => Promise<{ ok: boolean; status: number; headers: { get(name: string): string | null }; text(): Promise<string> }>;

export interface ConsoleOptions {
  /** `<scheme>://<source_id>:<delivery_secret>@<host>[/<base>]?k=<public key>`. Default `VIEWPORT_HITL_CONSOLE_URL`. */
  url?: string;
  /**
   * Console's Ed25519 review key: `whpk_<base64>`, base64url of the 32 raw bytes, the bytes, or a `CryptoKey`.
   * Default: the URL's `k`, then `VIEWPORT_HITL_CONSOLE_PUBLIC_KEY`.
   */
  publicKey?: string | Uint8Array | CryptoKey;
  /** Channel name used by YAML `channel:` and the `gate.webhooks()` route. Default `console`. */
  name?: string;
  fetch?: ConsoleFetch;
  /** Clock for signatures (ms). Default `Date.now`. */
  now?: () => number;
  toleranceS?: number;
}

export interface ConsoleUrl {
  /** Where Console listens, without credentials or query: `https://console.example.com/base`. */
  endpoint: string;
  sourceId: string;
  secret: string;
  /** The URL's `k`, when present. */
  publicKey?: string;
}

const config = (message: string) => new HitlError("hitl.channel_config", `console channel: ${message}`);

/** Parse a `VIEWPORT_HITL_CONSOLE_URL`. Throws `hitl.channel_config` naming what is wrong (never the secret). */
export function parseConsoleUrl(text: string): ConsoleUrl {
  let u: URL;
  try {
    u = new URL(text);
  } catch {
    throw config("the URL is not valid; expected <scheme>://<source_id>:<secret>@<host>?k=<public key>");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw config("the URL must be http or https");
  const sourceId = decodeURIComponent(u.username);
  const secret = decodeURIComponent(u.password);
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(sourceId)) throw config("the URL needs the source id as its user name");
  if (secret.length === 0) throw config("the URL needs the delivery secret as its password");
  const k = u.searchParams.get("k");
  const path = u.pathname.replace(/\/+$/, "");
  return {
    endpoint: `${u.protocol}//${u.host}${path}`,
    sourceId,
    secret,
    ...(k !== null && k !== "" ? { publicKey: k.replace(/ /g, "+") } : {}),
  };
}

/** Two key texts name the same bytes (standard or URL-safe base64, with or without `whpk_`). */
function sameKey(a: string, b: string): boolean {
  const bytes = (t: string) => {
    try {
      return toBase64(
        fromBase64(
          t
            .trim()
            .replace(/ /g, "+")
            .replace(/^whpk_/, ""),
        ),
      );
    } catch {
      return t;
    }
  };
  return bytes(a) === bytes(b);
}

/** Resolve options against the environment (explicit wins), checked eagerly so a misconfiguration fails at start. */
function resolve(options: ConsoleOptions): { url: ConsoleUrl; key: string | Uint8Array | CryptoKey } {
  const raw = options.url ?? env(CONSOLE_URL_ENV);
  if (raw === undefined) throw config(`set ${CONSOLE_URL_ENV} or pass url`);
  const url = parseConsoleUrl(raw);
  if (options.publicKey !== undefined) return { url, key: options.publicKey };
  if (options.url !== undefined && url.publicKey !== undefined) return { url, key: url.publicKey };
  const fromEnv = env(CONSOLE_PUBLIC_KEY_ENV);
  if (fromEnv !== undefined && url.publicKey !== undefined && !sameKey(fromEnv, url.publicKey))
    throw config(`${CONSOLE_PUBLIC_KEY_ENV} and the URL's k disagree; remove one`);
  const key = fromEnv ?? url.publicKey;
  if (key === undefined)
    throw config(`Console's review key is required: the URL's k, ${CONSOLE_PUBLIC_KEY_ENV}, or publicKey`);
  return { url, key };
}

/**
 * A Console user id as `by`: always in the channel's namespace (`<channel name>:<user>`, default `console:`),
 * printable, bounded. Null when unusable.
 */
export function consoleBy(by: unknown, name = "console"): string | null {
  if (typeof by !== "string") return null;
  const user = by.startsWith(`${name}:`) ? by.slice(name.length + 1) : by;
  // biome-ignore lint/suspicious/noControlCharactersInRegex: rejecting control characters is the point
  if (user.length === 0 || [...user].length > 256 || /[\u0000-\u001f\u007f-\u009f]/.test(user)) return null;
  return `${name}:${user}`;
}

/** One review message from Console (`data` of `approval.review`, or an entry of `approval.status`.reviews). */
function toReview(d: unknown, id: string, name: string): ReviewInput | string {
  if (!isPlainObject(d)) return "expected an object";
  if (d.answer !== "approve" && d.answer !== "deny") return "answer must be approve or deny";
  const by = consoleBy(d.by, name);
  if (by === null) return "by must be a Console user id";
  if (typeof d.digest !== "string" || !d.digest.startsWith("sha256:")) return "digest is required";
  return {
    id,
    answer: d.answer,
    by,
    digest: d.digest,
    ...(typeof d.reason === "string" ? { reason: d.reason } : {}),
    ...(typeof d.message === "string" ? { message: d.message } : {}),
    ...(d.edited_args !== undefined && d.answer === "approve" ? { edited_args: d.edited_args } : {}),
  };
}

const defaultFetch = (): ConsoleFetch => {
  const f = (globalThis as { fetch?: ConsoleFetch }).fetch;
  if (!f) throw config("fetch is not available; pass fetch");
  return f;
};

/** The Console channel. `consoleChannel` is the same function (`console` shadows the global in your module). */
export function console(options: ConsoleOptions = {}): Channel {
  const name = options.name ?? "console";
  const { url, key } = resolve(options);
  const publicKey = ed25519PublicKey(key);
  // Surface a bad key at start, not at the first review.
  publicKey.catch(() => undefined);
  const now = options.now ?? (() => Date.now());
  const tolerance = options.toleranceS ?? DEFAULT_TOLERANCE_S;
  const hooks = `${url.endpoint}/hooks/hitl/${encodeURIComponent(url.sourceId)}`;
  const fetch = () => options.fetch ?? defaultFetch();
  const keyOrReject = async () => {
    try {
      return { key: await publicKey };
    } catch (e) {
      return { error: (e as Error).message };
    }
  };

  async function post(type: string, data: unknown, signal?: AbortSignal): Promise<string> {
    const id = newId("msg");
    const body = JSON.stringify({ type, timestamp: new Date(now()).toISOString(), data });
    const headers = await standardWebhookHeaders(url.secret, id, Math.floor(now() / 1000), body);
    const res = await fetch()(hooks, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body,
      ...(signal ? { signal } : {}),
    });
    if (!res.ok) throw new HitlError("hitl.channel_failed", `Console answered ${res.status} to ${type}`);
    return id;
  }

  const receiver: Receiver = {
    async verify(req, at) {
      if (req.method !== "POST")
        return { ok: false, status: 405, code: "hitl.method_not_allowed", reason: "POST only" };
      const k = await keyOrReject();
      if (!k.key) return { ok: false, status: 401, code: "hitl.signature_invalid", reason: k.error as string };
      const check = await verifyEd25519Webhook(k.key, req.headers, req.body, at, tolerance);
      if (!check.ok) return { ok: false, status: 401, code: check.code, reason: check.reason };
      return { ok: true, request: req };
    },
    async parse(verified): Promise<Inbound> {
      let body: unknown;
      try {
        body = JSON.parse(verified.request.body);
      } catch {
        return { reply: { status: 400, body: "body is not JSON" } };
      }
      if (!isPlainObject(body) || body.type !== "approval.review")
        return { reply: { status: 400, body: 'expected type "approval.review"' } };
      const d = body.data;
      if (!isPlainObject(d) || typeof d.approval_id !== "string")
        return { reply: { status: 400, body: "data.approval_id is required" } };
      const review = toReview(d, `${name}:${verified.request.headers.get("webhook-id") as string}`, name);
      if (typeof review === "string") return { reply: { status: 400, body: review } };
      return { approvalId: d.approval_id, review };
    },
    async verifyStatus(req, approvalId, at) {
      const k = await keyOrReject();
      if (!k.key) return { ok: false, status: 401, code: "hitl.signature_invalid", reason: k.error as string };
      const check = await verifyEd25519Webhook(k.key, req.headers, statusRequestPayload(approvalId), at, tolerance);
      if (!check.ok) return { ok: false, status: 401, code: check.code, reason: check.reason };
      return { ok: true, request: req };
    },
    async statusReply(doc) {
      const body = JSON.stringify({ type: "approval.status", timestamp: new Date(now()).toISOString(), data: doc });
      const headers = await standardWebhookHeaders(url.secret, newId("msg"), Math.floor(now() / 1000), body);
      return { status: 200, headers: { "content-type": "application/json", ...headers }, body };
    },
  };

  return {
    name,
    async deliver(request: ApprovalRequest, ctx) {
      // Signed approve/deny links grant access to whoever holds them: Console never needs them, so they are never sent.
      const { links: _links, ...data } = request;
      return { ref: await post("approval.requested", data, ctx.signal) };
    },
    async update(approval) {
      await post("approval.decided", {
        approval_id: approval.id,
        status: approval.status,
        decided_by: approval.decided_by,
        decided_at: approval.decided_at,
        message: approval.message,
      });
    },
    receiver: () => receiver,
    async status(query: StatusQuery, ctx): Promise<readonly ReviewInput[]> {
      const id = newId("msg");
      const headers = await standardWebhookHeaders(
        url.secret,
        id,
        Math.floor(now() / 1000),
        statusRequestPayload(query.approval_id),
      );
      const res = await fetch()(`${hooks}/approvals/${encodeURIComponent(query.approval_id)}`, {
        method: "GET",
        headers,
        ...(ctx.signal ? { signal: ctx.signal } : {}),
      });
      if (res.status === 404) return [];
      if (!res.ok) throw new HitlError("hitl.channel_failed", `Console answered ${res.status} to a status pull`);
      const body = await res.text();
      const k = await publicKey;
      const check = await verifyEd25519Webhook(k, res.headers, body, now(), tolerance);
      if (!check.ok)
        throw new HitlError(check.code, `Console's status answer is not signed by Console: ${check.reason}`);
      let doc: unknown;
      try {
        doc = JSON.parse(body);
      } catch {
        throw new HitlError("hitl.channel_failed", "Console's status answer is not JSON");
      }
      if (!isPlainObject(doc) || doc.type !== "approval.status" || !isPlainObject(doc.data))
        throw new HitlError("hitl.channel_failed", 'expected type "approval.status"');
      if (doc.data.approval_id !== query.approval_id)
        throw new HitlError("hitl.channel_failed", "Console's status answer is for another approval");
      const reviews = Array.isArray(doc.data.reviews) ? doc.data.reviews : [];
      const out: ReviewInput[] = [];
      for (const r of reviews) {
        if (!isPlainObject(r) || typeof r.id !== "string" || r.id.length === 0) continue;
        const review = toReview(r, `${name}:${r.id}`, name);
        if (typeof review !== "string") out.push(review);
      }
      return out;
    },
  };
}

/** Alias of `console()`, for modules where `console` would shadow the global. */
export const consoleChannel: typeof console = console;
