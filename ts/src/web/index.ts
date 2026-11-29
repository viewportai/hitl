/**
 * `@viewportai/hitl/web`: signed, single-use approval links that other channels (email, chat) include. Sends nothing
 * by itself. A link token is HMAC-SHA256 over `{ approval, approver, digest, subject, exp, jti }`; its `jti` is the
 * review id, so each link answers at most once. The approval page ships in v0.2: in v0.1 your page (or a form)
 * POSTs `token` (and `answer` when the link is not answer-bound) to `gate.webhooks()` under `/web`.
 */

import { newId } from "@viewportai/core";
import { BAD_REVIEWER_BODY, reviewerNamed } from "../channel/identity.js";
import type { ApprovalRequest, Channel, Inbound, Receiver } from "../channel/types.js";
import { env, required } from "../channel/util.js";
import { type LinkClaims, signLinkToken, verifyLinkToken } from "../crypto/index.js";
import { isPlainObject } from "../util.js";

export interface WebOptions {
  /** Base URL of your approval page; links are `<baseUrl>?token=...`. */
  baseUrl: string;
  /** HMAC secret. Default `VIEWPORT_HITL_WEB_SECRET`. */
  secret?: string;
  /** Link lifetime in ms. Default 24h, capped at the approval's expiry. */
  ttlMs?: number;
  /** Who a link is for, by approver (e.g. an email). Default: the request's `to`, else the approver name. */
  subject?: (request: ApprovalRequest) => string;
  name?: string;
  now?: () => number;
}

export interface WebChannel extends Channel {
  /** A signed link for one approver of a request, optionally bound to one answer. */
  link(request: ApprovalRequest, options?: { answer?: "approve" | "deny"; subject?: string }): Promise<string>;
}

export function web(options: WebOptions): WebChannel {
  const name = options.name ?? "web";
  const secret = () =>
    required(options.secret ?? env("VIEWPORT_HITL_WEB_SECRET"), "Web link secret", "VIEWPORT_HITL_WEB_SECRET");
  const now = options.now ?? (() => Date.now());

  async function link(
    request: ApprovalRequest,
    o: { answer?: "approve" | "deny"; subject?: string } = {},
  ): Promise<string> {
    const exp = Math.floor(Math.min(now() + (options.ttlMs ?? 86_400_000), Date.parse(request.expires_at)) / 1000);
    const token = await signLinkToken(secret(), {
      apr: request.approval_id,
      approver: request.approver,
      digest: request.digest,
      sub: o.subject ?? options.subject?.(request) ?? request.to ?? request.approver,
      exp,
      jti: newId("lnk"),
      ...(o.answer ? { ans: o.answer } : {}),
    });
    const url = new URL(options.baseUrl);
    url.searchParams.set("token", token);
    return url.toString();
  }

  const receiver: Receiver = {
    async verify(req, at) {
      if (req.method !== "POST")
        return { ok: false, status: 405, code: "hitl.method_not_allowed", reason: "POST only" };
      let fields: Record<string, unknown>;
      const ct = req.headers.get("content-type") ?? "";
      try {
        fields = ct.includes("json")
          ? (JSON.parse(req.body) as Record<string, unknown>)
          : Object.fromEntries(new URLSearchParams(req.body));
      } catch {
        return { ok: false, status: 400, code: "hitl.request_invalid", reason: "unreadable body" };
      }
      if (!isPlainObject(fields) || typeof fields.token !== "string")
        return { ok: false, status: 400, code: "hitl.request_invalid", reason: "missing token" };
      const check = await verifyLinkToken(secret(), fields.token, at);
      if (!check.ok) return { ok: false, status: 401, code: check.code, reason: check.reason };
      return { ok: true, request: req, data: { claims: check.claims, fields } };
    },
    async parse(verified): Promise<Inbound> {
      const { claims, fields } = verified.data as { claims: LinkClaims; fields: Record<string, unknown> };
      const answer = claims.ans ?? fields.answer;
      if (answer !== "approve" && answer !== "deny")
        return { reply: { status: 400, body: "answer must be approve or deny" } };
      if (typeof claims.sub !== "string" || !reviewerNamed(`${name}:${claims.sub}`))
        return { reply: { status: 400, body: BAD_REVIEWER_BODY } };
      return {
        approvalId: claims.apr,
        approver: claims.approver,
        review: {
          id: `${name}:${claims.jti}`,
          answer,
          by: `${name}:${claims.sub}`,
          digest: claims.digest,
          ...(typeof fields.reason === "string" && fields.reason ? { reason: fields.reason } : {}),
          ...(answer === "deny" && typeof fields.message === "string" && fields.message
            ? { message: fields.message }
            : {}),
        },
      };
    },
  };

  return {
    name,
    link,
    async links(request) {
      return { approve: await link(request, { answer: "approve" }), deny: await link(request, { answer: "deny" }) };
    },
    receiver: () => receiver,
  };
}
