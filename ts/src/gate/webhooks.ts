/** `gate.webhooks()`: one Fetch handler routing to every channel receiver. Verifies over the raw body first. */

import type { Channel, Inbound, InboundRequest, InboundResponse, RespondResult } from "../channel/types.js";
import { HitlError } from "../errors.js";
import type { ReviewInput } from "../types.js";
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
    const body = await request.text();
    if (body.length > maxBody) return json(413, { error: "too_large" });
    const inbound: InboundRequest = {
      method: request.method,
      path: `/${segments.slice(idx + 1).join("/")}`.replace(/\/$/, ""),
      headers: request.headers,
      body,
      query: url.searchParams,
    };
    try {
      const verified = await receiver.verify(inbound, deps.now());
      if (!verified.ok) {
        deps.log("warn", `rejected a ${channel.name} callback`, { code: verified.code, reason: verified.reason });
        return json(verified.status, { error: verified.code });
      }
      const parsed: Inbound = await receiver.parse(verified);
      if ("reply" in parsed) return toResponse(parsed.reply);
      const result = await deps.respond(parsed.approvalId, parsed.review, { via: "channel" });
      if (receiver.reply) return toResponse(await receiver.reply(result, verified));
      return json(result.status === "not_found" ? 404 : 200, {
        status: result.status,
        ...("approval" in result ? { approval_status: result.approval.status } : {}),
        ...("code" in result ? { code: result.code } : {}),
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

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function toResponse(r: InboundResponse): Response {
  return new Response(r.body ?? null, { status: r.status, ...(r.headers ? { headers: r.headers } : {}) });
}
