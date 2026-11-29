/** `gate.webhooks()`: one Fetch handler routing to every channel receiver. Verifies over the raw body first. */

import { EDIT_TOUCHES_REDACTED } from "../channel/hidden.js";
import type {
  ApprovalStatusDoc,
  Channel,
  Inbound,
  InboundRequest,
  InboundResponse,
  RespondResult,
} from "../channel/types.js";
import { HitlError } from "../errors.js";
import type { Approval, ReviewInput } from "../types.js";
import type { RespondOptions } from "./options.js";

export interface WebhookOptions {
  /** Path prefix to strip before routing. Default: route by the first path segment naming a channel. */
  basePath?: string;
  /** Largest accepted body. Default 1 MB. */
  maxBodyBytes?: number;
}

export interface WebhookDeps {
  channels: ReadonlyMap<string, Channel>;
  now(): number;
  respond(approvalId: string, review: ReviewInput, options: RespondOptions): Promise<RespondResult>;
  get(approvalId: string): Promise<Approval | null>;
  log(level: "warn", message: string, fields?: Record<string, unknown>): void;
  reportError(error: HitlError): void;
}

/** A Fetch `(Request) => Promise<Response>` for every channel with a receiver. */
export function webhookHandler(
  deps: WebhookDeps,
  options: WebhookOptions = {},
): (request: Request) => Promise<Response> {
  const maxBody = options.maxBodyBytes ?? 1_000_000;
  return async (request) => {
    const url = new URL(request.url);
    let path = url.pathname;
    if (options.basePath && path.startsWith(options.basePath)) path = path.slice(options.basePath.length);
    const segments = path.split("/").filter(Boolean);
    const idx = segments.findIndex((s) => deps.channels.get(s)?.receiver !== undefined);
    if (idx < 0) return json(404, { error: "not_found" });
    const channel = deps.channels.get(segments[idx] as string) as Channel;
    const receiver = channel.receiver?.();
    if (!receiver) return json(404, { error: "not_found" });
    const declared = Number(request.headers.get("content-length") ?? "0");
    if (declared > maxBody) return json(413, { error: "too_large" });
    const body = await readBounded(request, maxBody);
    if (body === null) return json(413, { error: "too_large" });
    const inbound: InboundRequest = {
      method: request.method,
      path: `/${segments.slice(idx + 1).join("/")}`.replace(/\/$/, ""),
      headers: request.headers,
      body,
      query: url.searchParams,
    };
    try {
      const statusPath = /^\/approvals\/([^/]+)$/.exec(inbound.path);
      if (request.method === "GET" && statusPath) {
        if (!receiver.verifyStatus) return json(404, { error: "not_found" });
        let approvalId: string;
        try {
          approvalId = decodeURIComponent(statusPath[1] as string);
        } catch {
          // A malformed escape is not an approval id: not found, and not an error worth reporting.
          return json(404, { error: "not_found" });
        }
        const verified = await receiver.verifyStatus(inbound, approvalId, deps.now());
        if (!verified.ok) {
          deps.log("warn", `rejected a ${channel.name} status read`, { code: verified.code, reason: verified.reason });
          return json(verified.status, { error: verified.code });
        }
        const a = await deps.get(approvalId);
        // Only approvals this channel was asked about: a channel's credentials never read other approvals.
        if (!a?.deliveries.some((d) => d.channel === channel.name)) return json(404, { error: "not_found" });
        const doc = statusDoc(a as Approval);
        if (receiver.statusReply) return toResponse(await receiver.statusReply(doc, verified));
        return json(200, { type: "approval.status", data: doc });
      }
      const verified = await receiver.verify(inbound, deps.now());
      if (!verified.ok) {
        deps.log("warn", `rejected a ${channel.name} callback`, { code: verified.code, reason: verified.reason });
        return json(verified.status, { error: verified.code });
      }
      const parsed: Inbound = await receiver.parse(verified);
      if ("reply" in parsed) return toResponse(parsed.reply);
      const result = await deps.respond(parsed.approvalId, parsed.review, {
        via: "channel",
        ...(parsed.approver !== undefined ? { forApprover: parsed.approver } : {}),
      });
      if (receiver.reply) return toResponse(await receiver.reply(result, verified));
      // An edit that still carries a redaction marker is the sender's to fix: 422 with the code, still pending.
      const code = "code" in result ? result.code : undefined;
      return json(result.status === "not_found" ? 404 : code === EDIT_TOUCHES_REDACTED.code ? 422 : 200, {
        status: result.status,
        ...("approval" in result ? { approval_status: result.approval.status } : {}),
        ...("code" in result ? { code: result.code } : {}),
        ...(code === EDIT_TOUCHES_REDACTED.code ? { message: EDIT_TOUCHES_REDACTED.message } : {}),
      });
    } catch (e) {
      if (e instanceof HitlError && e.code === "hitl.review_invalid") return json(400, { error: e.code });
      deps.reportError(
        e instanceof HitlError ? e : new HitlError("hitl.webhook_failed", "A channel callback failed", { cause: e }),
      );
      return json(500, { error: "internal" });
    }
  };
}

/** The status document for one approval: lifecycle fields only, never args. */
export function statusDoc(a: Approval): ApprovalStatusDoc {
  return {
    approval_id: a.id,
    status: a.status,
    version: a.version,
    tenant: a.tenant,
    tool: a.action.tool,
    digest: a.granted_digest ?? a.action_digest,
    requested_at: a.requested_at,
    expires_at: a.expires_at,
    decided_at: a.decided_at,
    decided_by: a.decided_by,
    message: a.message,
    requirements: a.requirements.map((r) => ({
      approver: r.approver,
      quorum: r.quorum,
      satisfied: r.satisfied === true,
    })),
  };
}

/** The body as text, read as a stream and bounded in bytes (not UTF-16 units); null when it is larger. */
async function readBounded(request: Request, maxBytes: number): Promise<string | null> {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  return new TextDecoder().decode(all);
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function toResponse(r: InboundResponse): Response {
  return new Response(r.body ?? null, { status: r.status, ...(r.headers ? { headers: r.headers } : {}) });
}
