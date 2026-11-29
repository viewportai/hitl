/**
 * `@viewportai/hitl/webhook`: POSTs approval requests as JSON signed per Standard Webhooks, and accepts reviews
 * POSTed back to `gate.webhooks()` signed the same way. `webhook-id` is the review id, so a replayed request is a
 * duplicate and never a second transition; the timestamp must be inside a 5 minute window.
 *
 * Inbound body: `{ "approval_id": "apr_...", "answer": "approve" | "deny", "by": "...", "digest": "sha256:...",
 * "reason"?, "message"?, "edited_args"? }`. The reviewer is recorded as `webhook:<channel name>:<by>`: the signature
 * authenticates the channel, never a person on another channel.
 */

import { newId } from "@viewportai/core";
import type { Channel, Inbound, Receiver } from "../channel/types.js";

export type { FetchLike } from "../channel/util.js";

import { BAD_REVIEWER_BODY, reviewerNamed } from "../channel/identity.js";
import { defaultFetch, env, type FetchLike, required } from "../channel/util.js";
import {
  DEFAULT_TOLERANCE_S,
  standardWebhookHeaders,
  statusRequestPayload,
  verifyStandardWebhook,
} from "../crypto/index.js";
import { HitlError } from "../errors.js";
import { isPlainObject } from "../util.js";

export interface WebhookOptions {
  /** Where requests are POSTed. Omit for a receive-only channel. */
  url?: string;
  /** Standard Webhooks secret for outbound requests (`whsec_...` or raw text). Default `VIEWPORT_HITL_WEBHOOK_SECRET`. */
  secret?: string;
  /**
   * Secret that inbound reviews must be signed with. Default: `secret` (or `VIEWPORT_HITL_WEBHOOK_INBOUND_SECRET`).
   * Separate it so a receiver of your outbound requests cannot sign answers.
   */
  inboundSecret?: string;
  /** Channel name used by YAML `channel:`. Default `webhook`. */
  name?: string;
  fetch?: FetchLike;
  /** Clock for outbound timestamps (seconds). Default `Date.now`. */
  now?: () => number;
  toleranceS?: number;
}

/** The webhook channel. */
export function webhook(options: WebhookOptions = {}): Channel {
  const name = options.name ?? "webhook";
  const secret = () =>
    required(options.secret ?? env("VIEWPORT_HITL_WEBHOOK_SECRET"), "Webhook secret", "VIEWPORT_HITL_WEBHOOK_SECRET");
  const now = options.now ?? (() => Date.now());
  const inboundSecret = () => options.inboundSecret ?? env("VIEWPORT_HITL_WEBHOOK_INBOUND_SECRET") ?? secret();

  async function post(type: string, data: unknown, signal?: AbortSignal): Promise<string> {
    if (!options.url) throw new HitlError("hitl.channel_failed", `webhook channel "${name}" has no url to deliver to`);
    const id = newId("msg");
    const body = JSON.stringify({ type, timestamp: new Date(now()).toISOString(), data });
    const headers = await standardWebhookHeaders(secret(), id, Math.floor(now() / 1000), body);
    const res = await (options.fetch ?? defaultFetch())(options.url, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body,
      ...(signal ? { signal } : {}),
    });
    if (!res.ok) throw new HitlError("hitl.channel_failed", `webhook ${options.url} answered ${res.status}`);
    return id;
  }

  const receiver: Receiver = {
    async verify(req, at) {
      if (req.method !== "POST")
        return { ok: false, status: 405, code: "hitl.method_not_allowed", reason: "POST only" };
      const check = await verifyStandardWebhook(
        inboundSecret(),
        req.headers,
        req.body,
        at,
        options.toleranceS ?? DEFAULT_TOLERANCE_S,
      );
      if (!check.ok) return { ok: false, status: 401, code: check.code, reason: check.reason };
      return { ok: true, request: req };
    },
    // Status reads: signed like reviews (inbound secret) over `GET approvals/<id>`; the answer is
    // signed with the outbound secret, so the reader knows it came from this gate.
    async verifyStatus(req, approvalId, at) {
      const check = await verifyStandardWebhook(
        inboundSecret(),
        req.headers,
        statusRequestPayload(approvalId),
        at,
        options.toleranceS ?? DEFAULT_TOLERANCE_S,
      );
      if (!check.ok) return { ok: false, status: 401, code: check.code, reason: check.reason };
      return { ok: true, request: req };
    },
    async statusReply(doc) {
      const body = JSON.stringify({ type: "approval.status", timestamp: new Date(now()).toISOString(), data: doc });
      const headers = await standardWebhookHeaders(secret(), newId("msg"), Math.floor(now() / 1000), body);
      return { status: 200, headers: { "content-type": "application/json", ...headers }, body };
    },
    async parse(verified): Promise<Inbound> {
      let body: unknown;
      try {
        body = JSON.parse(verified.request.body);
      } catch {
        return { reply: { status: 400, body: "body is not JSON" } };
      }
      const b = isPlainObject(body) && isPlainObject(body.data) ? body.data : body;
      if (!isPlainObject(b) || typeof b.approval_id !== "string" || (b.answer !== "approve" && b.answer !== "deny")) {
        return { reply: { status: 400, body: "expected { approval_id, answer, by, digest }" } };
      }
      if (typeof b.by !== "string" || typeof b.digest !== "string")
        return { reply: { status: 400, body: "by and digest are required" } };
      // An empty or blank by would be the channel itself, not a person: refused.
      if (!reviewerNamed(`webhook:${name}:${b.by}`)) return { reply: { status: 400, body: BAD_REVIEWER_BODY } };
      return {
        approvalId: b.approval_id,
        review: {
          id: `${name}:${verified.request.headers.get("webhook-id") as string}`,
          answer: b.answer,
          // The secret authenticates this channel, not a person: the sender's `by` is namespaced under it, so a holder
          // of the webhook secret can never answer as a `slack:` (or any other channel's) member.
          by: `webhook:${name}:${b.by}`,
          digest: b.digest,
          ...(typeof b.reason === "string" ? { reason: b.reason } : {}),
          ...(typeof b.message === "string" ? { message: b.message } : {}),
          ...(b.edited_args !== undefined && b.answer === "approve" ? { edited_args: b.edited_args } : {}),
        },
      };
    },
  };

  return {
    name,
    kind: "webhook",
    ...(options.url
      ? {
          deliver: async (request, ctx) => ({ ref: await post("approval.requested", request, ctx.signal) }),
          update: async (approval) => {
            await post("approval.decided", {
              approval_id: approval.id,
              status: approval.status,
              decided_by: approval.decided_by,
              decided_at: approval.decided_at,
              message: approval.message,
            });
          },
        }
      : {}),
    receiver: () => receiver,
  };
}
