/**
 * `@viewportai/hitl/slack`: approvals as Block Kit cards with Approve / Deny buttons. Answers arrive as
 * `block_actions` at `gate.webhooks()`, verified with Slack's v0 signature over the raw body (5 minute window,
 * constant-time compare). The reviewer identity is `<channel name>:<user_id>` (default `slack:<user_id>`) from the
 * verified payload. The card is updated
 * in place when the approval is decided.
 */

import { escapeInvisible, hiddenLine } from "../channel/hidden.js";
import type {
  ApprovalRequest,
  Channel,
  Inbound,
  InboundResponse,
  Receiver,
  RespondResult,
  Verified,
} from "../channel/types.js";

export type { FetchLike } from "../channel/util.js";

import { BAD_REVIEWER_BODY, reviewerNamed } from "../channel/identity.js";
import { defaultFetch, env, type FetchLike, renderArgs, required } from "../channel/util.js";
import { verifySlack } from "../crypto/index.js";
import { shortDigest } from "../digest.js";
import { HitlError } from "../errors.js";
import type { Approval, Delivery } from "../types.js";

export interface SlackOptions {
  /** Bot token (starts with `xoxb`). Default `VIEWPORT_HITL_SLACK_TOKEN`. */
  token?: string;
  /** Signing secret. Default `VIEWPORT_HITL_SLACK_SIGNING_SECRET`. */
  signingSecret?: string;
  /** Where to post when the approver has no `to:`. */
  channel?: string;
  /** Channel name used by YAML `channel:`. Default `slack`. */
  name?: string;
  fetch?: FetchLike;
  /** Default `https://slack.com/api`. */
  apiUrl?: string;
  /** Characters of args shown on the card. Default 2500. */
  maxArgsChars?: number;
}

/** Escape Slack mrkdwn control characters so model-written text cannot inject links, mentions or formatting. */
export function escapeMrkdwn(text: string): string {
  return escapeInvisible(text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;"));
}

/** Inside a code block: also neutralize backticks so text cannot close the block. */
const escapeCode = (text: string): string => escapeMrkdwn(text).replace(/`/g, "ˋ");

/** Slack's limit for a section's or context element's text. */
const TEXT_MAX = 3000;

/**
 * Cut already escaped mrkdwn to `max` characters without splitting an entity (`&lt;`), marking the cut with an
 * ellipsis. Escaping first and cutting after keeps the result within Slack's limit whatever the input expands to.
 */
export function capMrkdwn(escaped: string, max: number): string {
  if (escaped.length <= max) return escaped;
  let cut = max - 1;
  const amp = escaped.lastIndexOf("&", cut);
  if (amp !== -1 && amp > cut - 6 && escaped.indexOf(";", amp) >= cut) cut = amp;
  return `${escaped.slice(0, cut)}…`;
}

const ACTION_APPROVE = "viewport_hitl_approve";
/** Shown instead of Approve when the card cannot show every key of the args. */
export const TOO_LONG = "Too long to review here; answer from another channel";
const ACTION_DENY = "viewport_hitl_deny";

/** The Block Kit card for a request. Exported for previews and tests. */
export function requestBlocks(r: ApprovalRequest, maxArgsChars = 2500): unknown[] {
  // Every key is always shown, long values cut per field; the escaped text must fit one section.
  const args = renderArgs(r.args, maxArgsChars, (t) => escapeCode(t).length <= TEXT_MAX - 6);
  // The button binds the approver: a click counts only for the approver this card was sent for.
  const value = (x: "approve" | "deny") => JSON.stringify({ a: r.approval_id, d: r.digest, x, p: r.approver });
  return [
    { type: "header", text: { type: "plain_text", text: `Approval needed: ${r.tool}`.slice(0, 150), emoji: false } },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: capMrkdwn(`*Why:* ${escapeMrkdwn(r.reason || "Policy requires approval")}`, TEXT_MAX),
      },
    },
    ...(hiddenLine(r.hidden)
      ? [
          {
            type: "section",
            text: {
              type: "mrkdwn",
              text: capMrkdwn(`:warning: *${escapeMrkdwn(hiddenLine(r.hidden) as string)}*`, TEXT_MAX),
            },
          },
        ]
      : []),
    {
      type: "context",
      elements: [
        {
          type: "mrkdwn",
          text: capMrkdwn(
            escapeMrkdwn(
              `Rules: ${r.rules.join(", ") || "-"} | Risk: ${r.risk} | Expires: ${r.expires_at}${r.requester ? ` | For: ${r.requester}` : ""} | Digest: ${shortDigest(r.digest)}`,
            ),
            TEXT_MAX,
          ),
        },
      ],
    },
    {
      type: "section",
      text: { type: "mrkdwn", text: `\`\`\`${capMrkdwn(escapeCode(args.text), TEXT_MAX - 6)}\`\`\`` },
    },
    // A card that cannot show every key offers no Approve: the request stays pending for other channels.
    ...(args.fits ? [] : [{ type: "context", elements: [{ type: "mrkdwn", text: TOO_LONG }] }]),
    {
      type: "actions",
      block_id: `viewport_hitl:${r.approval_id}`,
      elements: [
        ...(args.fits
          ? [
              {
                type: "button",
                action_id: ACTION_APPROVE,
                style: "primary",
                text: { type: "plain_text", text: "Approve" },
                value: value("approve"),
              },
            ]
          : []),
        {
          type: "button",
          action_id: ACTION_DENY,
          style: "danger",
          text: { type: "plain_text", text: "Deny" },
          value: value("deny"),
        },
      ],
    },
  ];
}

function decidedBlocks(a: Approval, name: string): unknown[] {
  const own = `${name}:`;
  const who = a.decided_by
    ? ` by ${a.decided_by.startsWith(own) ? `<@${a.decided_by.slice(own.length).replace(/[^A-Z0-9]/gi, "")}>` : escapeMrkdwn(a.decided_by)}`
    : "";
  return [
    {
      type: "header",
      text: {
        type: "plain_text",
        text: `${a.status[0]?.toUpperCase()}${a.status.slice(1)}: ${a.action.tool}`.slice(0, 150),
      },
    },
    {
      type: "section",
      text: {
        type: "mrkdwn",
        text: `*${escapeMrkdwn(a.status)}*${who}${a.message ? `: ${escapeMrkdwn(a.message)}` : ""}`,
      },
    },
    {
      type: "context",
      elements: [
        { type: "mrkdwn", text: escapeMrkdwn(`${a.id} | Digest: ${shortDigest(a.granted_digest ?? a.action_digest)}`) },
      ],
    },
  ];
}

interface SlackPayload {
  type?: string;
  user?: { id?: string };
  actions?: { action_id?: string; value?: string; action_ts?: string }[];
  response_url?: string;
  container?: { message_ts?: string };
}

/** The Slack channel. */
export function slack(options: SlackOptions = {}): Channel {
  const name = options.name ?? "slack";
  const api = options.apiUrl ?? "https://slack.com/api";
  const maxArgs = options.maxArgsChars ?? 2500;
  const token = () =>
    required(options.token ?? env("VIEWPORT_HITL_SLACK_TOKEN"), "Slack token", "VIEWPORT_HITL_SLACK_TOKEN");
  const secret = () =>
    required(
      options.signingSecret ?? env("VIEWPORT_HITL_SLACK_SIGNING_SECRET"),
      "Slack signing secret",
      "VIEWPORT_HITL_SLACK_SIGNING_SECRET",
    );
  const fetcher = () => options.fetch ?? defaultFetch();

  async function call(
    method: string,
    body: Record<string, unknown>,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    const res = await fetcher()(`${api}/${method}`, {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8", authorization: `Bearer ${token()}` },
      body: JSON.stringify(body),
      ...(signal ? { signal } : {}),
    });
    const out = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok || out.ok !== true)
      throw new HitlError("hitl.channel_failed", `Slack ${method} failed: ${String(out.error ?? res.status)}`);
    return out;
  }

  const receiver: Receiver = {
    async verify(req, now) {
      if (req.method !== "POST")
        return { ok: false, status: 405, code: "hitl.method_not_allowed", reason: "POST only" };
      const check = await verifySlack(secret(), req.headers, req.body, now);
      if (!check.ok) return { ok: false, status: 401, code: check.code, reason: check.reason };
      return { ok: true, request: req };
    },
    async parse(verified): Promise<Inbound> {
      const body = verified.request.body;
      if (body.trimStart().startsWith("{")) {
        const j = JSON.parse(body) as { type?: string; challenge?: string };
        if (j.type === "url_verification" && typeof j.challenge === "string") {
          return { reply: { status: 200, headers: { "content-type": "text/plain" }, body: j.challenge } };
        }
      }
      const raw = new URLSearchParams(body).get("payload");
      if (!raw) return { reply: { status: 400, body: "missing payload" } };
      const p = JSON.parse(raw) as SlackPayload;
      const action = p.actions?.find((a) => a.action_id === ACTION_APPROVE || a.action_id === ACTION_DENY);
      const user = p.user?.id;
      if (p.type !== "block_actions" || !action?.value || !user) return { reply: { status: 200, body: "" } };
      if (!reviewerNamed(`${name}:${user}`)) return { reply: { status: 400, body: BAD_REVIEWER_BODY } };
      const v = JSON.parse(action.value) as { a?: unknown; d?: unknown; x?: unknown; p?: unknown };
      if (typeof v.a !== "string" || typeof v.d !== "string" || (v.x !== "approve" && v.x !== "deny")) {
        return { reply: { status: 400, body: "bad action value" } };
      }
      // Cards from before approver binding carry no approver: refused, so a click never counts for the wrong one.
      if (typeof v.p !== "string" || v.p.length === 0)
        return { reply: { status: 400, body: "hitl.bad_request: this card is outdated; answer the new request" } };
      const answer = action.action_id === ACTION_APPROVE ? "approve" : "deny";
      if (answer !== v.x) return { reply: { status: 400, body: "action mismatch" } };
      return {
        approvalId: v.a,
        approver: v.p,
        review: {
          id: `${name}:${user}:${action.action_ts ?? p.container?.message_ts ?? v.d}`,
          answer,
          // Identities are namespaced by the receiving channel's name, so a click on slack_fin never counts as slack.
          by: `${name}:${user}`,
          digest: v.d,
          ...(answer === "deny" ? { message: "Denied in Slack" } : {}),
        },
      };
    },
    async reply(result: RespondResult, verified: Verified): Promise<InboundResponse> {
      if (result.status === "accepted" || result.status === "duplicate") return { status: 200, body: "" };
      const raw = new URLSearchParams(verified.request.body).get("payload");
      const url = raw ? (JSON.parse(raw) as SlackPayload).response_url : undefined;
      const text =
        result.status === "not_found"
          ? "This approval no longer exists."
          : result.status === "conflict"
            ? `Already ${result.approval.status}${result.approval.decided_by ? ` by ${result.approval.decided_by}` : ""}.`
            : `Your answer was not accepted: ${result.message}`;
      if (url?.startsWith("https://hooks.slack.com/")) {
        await fetcher()(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ response_type: "ephemeral", replace_original: false, text: escapeMrkdwn(text) }),
        }).catch(() => undefined);
      }
      return { status: 200, body: "" };
    },
  };

  return {
    name,
    async deliver(request, ctx) {
      const channel = request.to ?? options.channel;
      if (!channel)
        throw new HitlError(
          "hitl.channel_failed",
          `No Slack destination for approver "${request.approver}": set to: or slack({ channel })`,
        );
      const links = request.links
        ? Object.entries(request.links)
            .map(([k, v]) => `<${v}|${k}>`)
            .join(" | ")
        : "";
      const blocks = requestBlocks(request, maxArgs);
      if (links) blocks.push({ type: "context", elements: [{ type: "mrkdwn", text: links }] });
      const out = await call(
        "chat.postMessage",
        { channel, text: `Approval needed: ${request.tool}`, blocks },
        ctx.signal,
      );
      return { ref: `${String(out.channel ?? channel)}:${String(out.ts ?? "")}` };
    },
    async update(approval: Approval, deliveries: readonly Delivery[]) {
      for (const d of deliveries) {
        if (!d.ref) continue;
        const i = d.ref.lastIndexOf(":");
        await call("chat.update", {
          channel: d.ref.slice(0, i),
          ts: d.ref.slice(i + 1),
          text: `${approval.status}: ${approval.action.tool}`,
          blocks: decidedBlocks(approval, name),
        });
      }
    },
    receiver: () => receiver,
  };
}
