import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { afterEach, describe, expect, it, vi } from "vitest";
import { approve } from "../src/approvers/index.js";
import {
  type ConsoleFetch,
  consoleBy,
  consoleChannel,
  console as consoleFn,
  parseConsoleUrl,
} from "../src/console/index.js";
import {
  ed25519PublicKey,
  ed25519PublicKeyText,
  ed25519WebhookHeaders,
  standardWebhookHeaders,
  statusRequestPayload,
  verifyEd25519Webhook,
  verifyStandardWebhook,
} from "../src/crypto/index.js";
import type { HitlError } from "../src/errors.js";
import { Gate } from "../src/gate.js";
import { inbox } from "./helpers.js";

const T0 = Date.UTC(2026, 10, 25, 10, 0, 0);
const SECRET = "whsec_c2VjcmV0LWRlbGl2ZXJ5LWtleS0xMjM0NTY3OA==";

async function keys() {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  return { pair, text: await ed25519PublicKeyText(pair.publicKey) };
}
const consoleUrl = (k: string) =>
  `https://hsrc_1:${encodeURIComponent(SECRET)}@console.test/base?k=${encodeURIComponent(k)}`;

interface Sent {
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: string;
}

function fakeFetch(serve?: (s: Sent) => Promise<{ status: number; headers?: Record<string, string>; body: string }>) {
  const sent: Sent[] = [];
  const fetch: ConsoleFetch = async (url, init) => {
    const s = {
      url,
      method: init.method,
      headers: init.headers,
      ...(init.body !== undefined ? { body: init.body } : {}),
    };
    sent.push(s);
    const r = serve ? await serve(s) : { status: 200, body: "" };
    const h = new Headers(r.headers ?? {});
    return { ok: r.status < 300, status: r.status, headers: h, text: async () => r.body };
  };
  return { sent, fetch };
}

async function setup(opts: { serve?: Parameters<typeof fakeFetch>[0] } = {}) {
  const k = await keys();
  const clock = new FakeClock(T0);
  const f = fakeFetch(opts.serve);
  const ch = consoleChannel({ url: consoleUrl(k.text), fetch: f.fetch, now: () => clock.now() });
  const errors: HitlError[] = [];
  const gate = new Gate(
    { rules: { big: { ask: "issue_refund", edits: true } } },
    { clock, ids: new SequentialIds(), channels: [ch], defaultChannel: "console", onError: (e) => void errors.push(e) },
  );
  const handler = gate.webhooks({ basePath: "/hitl" });
  const p = await gate.authorize({ tool: "issue_refund", args: { amount: 900 }, call_id: "c1" }, { wait: false });
  return { k, clock, gate, handler, approval: p.approval as NonNullable<typeof p.approval>, errors, ...f };
}

async function review(priv: CryptoKey, body: unknown, at: number, id = `msg_${Math.random().toString(36).slice(2)}`) {
  const text = JSON.stringify(body);
  const headers = await ed25519WebhookHeaders(priv, id, Math.floor(at / 1000), text);
  return new Request("https://app.test/hitl/console", { method: "POST", headers, body: text });
}
const reviewBody = (approvalId: string, digest: string, by = "dana") => ({
  type: "approval.review",
  data: { approval_id: approvalId, answer: "approve", by, digest },
});

afterEach(() => vi.unstubAllEnvs());

describe("console channel configuration (H4)", () => {
  it("parses VIEWPORT_HITL_CONSOLE_URL and rejects what it cannot use, never echoing the secret", () => {
    expect(parseConsoleUrl("https://hsrc_1:s%2Bx@c.test:7071/a/?k=whpk_a b")).toEqual({
      endpoint: "https://c.test:7071/a",
      sourceId: "hsrc_1",
      secret: "s+x",
      publicKey: "whpk_a+b",
    });
    for (const bad of ["nope", "ftp://a:b@c", "https://c.test", "https://hsrc_1@c.test", "https://bad%20id:x@c.test"]) {
      expect(() => parseConsoleUrl(bad)).toThrow(/console channel/);
    }
    try {
      parseConsoleUrl("https://bad id:supersecret@c");
    } catch (e) {
      expect((e as Error).message).not.toContain("supersecret");
    }
  });

  it("explicit options win over the environment; env key and URL k must agree; a key is required", async () => {
    const a = await keys();
    const b = await keys();
    vi.stubEnv("VIEWPORT_HITL_CONSOLE_URL", consoleUrl(a.text));
    expect(consoleChannel().name).toBe("console");
    vi.stubEnv("VIEWPORT_HITL_CONSOLE_PUBLIC_KEY", b.text);
    expect(() => consoleChannel()).toThrow(/disagree/);
    expect(consoleFn({ publicKey: b.pair.publicKey, name: "c2" }).name).toBe("c2");
    expect(consoleChannel({ url: consoleUrl(a.text) }).name).toBe("console");
    vi.stubEnv("VIEWPORT_HITL_CONSOLE_PUBLIC_KEY", a.text.replace(/\+/g, "-").replace(/\//g, "_"));
    expect(consoleChannel().name).toBe("console");
    vi.stubEnv("VIEWPORT_HITL_CONSOLE_URL", `https://hsrc_1:${encodeURIComponent(SECRET)}@console.test`);
    vi.stubEnv("VIEWPORT_HITL_CONSOLE_PUBLIC_KEY", "");
    expect(() => consoleChannel()).toThrow(/review key is required/);
    vi.stubEnv("VIEWPORT_HITL_CONSOLE_URL", "");
    expect(() => consoleChannel()).toThrow(/VIEWPORT_HITL_CONSOLE_URL/);
    await expect(ed25519PublicKey("whpk_AAAA")).rejects.toThrow(/32 bytes/);
  });

  it("the default approver uses Console from the env only when no channels are configured", async () => {
    const k = await keys();
    const f = fakeFetch();
    vi.stubGlobal("fetch", f.fetch);
    vi.stubEnv("VIEWPORT_HITL_CONSOLE_URL", consoleUrl(k.text));
    try {
      const gate = new Gate({ x: "ask" }, { ids: new SequentialIds() });
      const p = await gate.authorize({ tool: "x", call_id: "c1" }, { wait: false });
      expect(p.status).toBe("pending");
      expect(f.sent[0]?.url).toBe("https://console.test/base/hooks/hitl/hsrc_1");
      // Inbound reviews route to the implicit channel too.
      const res = await gate.webhooks()(
        await review(
          k.pair.privateKey,
          reviewBody(p.approval?.id as string, p.approval?.action_digest as string),
          Date.now(),
        ),
      );
      expect(res.status).toBe(200);
      expect((await gate.get(p.approval?.id as string))?.decided_by).toBe("console:dana");
      // Channels in code: the env var never overrides them.
      const ch = inbox();
      const coded = new Gate({ x: "ask" }, { channels: [ch] });
      await coded.authorize({ tool: "x", call_id: "c2" }, { wait: false });
      expect(ch.requests).toHaveLength(1);
      // The request and the decision update went to Console; nothing from the coded gate.
      expect(f.sent.map((x) => JSON.parse(x.body as string).type)).toEqual(["approval.requested", "approval.decided"]);
      // A broken setting fails closed and is reported.
      vi.stubEnv("VIEWPORT_HITL_CONSOLE_URL", "https://c.test");
      const errors: HitlError[] = [];
      const broken = new Gate({ x: "ask" }, { onError: (e) => void errors.push(e) });
      const d = await broken.authorize({ tool: "x", call_id: "c3" }, { wait: false });
      expect(d.code).toBe("hitl.no_approver");
      expect(errors.map((e) => e.code)).toContain("hitl.channel_config");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("consoleBy forces the console namespace and refuses unusable ids", () => {
    expect(consoleBy("dana")).toBe("console:dana");
    expect(consoleBy("console:dana")).toBe("console:dana");
    expect(consoleBy("slack:U1")).toBe("console:slack:U1");
    for (const bad of ["", "console:", "a\u0000b", 3, "x".repeat(300)]) expect(consoleBy(bad)).toBeNull();
  });
});

describe("console deliveries and reviews (H5)", () => {
  it("delivers HMAC-signed, typed requests without bearer links; decisions follow", async () => {
    const { sent, approval, gate, k } = await setup();
    const req = sent[0] as Sent;
    expect(req.url).toBe("https://console.test/base/hooks/hitl/hsrc_1");
    const headers = new Headers(req.headers);
    expect((await verifyStandardWebhook(SECRET, headers, req.body as string, T0)).ok).toBe(true);
    const body = JSON.parse(req.body as string);
    expect(body).toMatchObject({ type: "approval.requested", data: { approval_id: approval.id, redacted: false } });
    expect("links" in body.data).toBe(false);
    void k;
    await gate.cancel(approval.id, "stop");
    expect(JSON.parse(sent[1]?.body as string)).toMatchObject({
      type: "approval.decided",
      data: { status: "cancelled" },
    });
  });

  it("accepts a review signed by Console's key; by is console:<user>; a replay is a duplicate", async () => {
    const { handler, approval, k, clock, gate } = await setup();
    const req = await review(k.pair.privateKey, reviewBody(approval.id, approval.action_digest), clock.now(), "msg_1");
    const again = req.clone();
    const res = await handler(req);
    expect(res.status).toBe(200);
    const a = await gate.get(approval.id);
    expect(a).toMatchObject({ status: "approved", decided_by: "console:dana" });
    expect(a?.reviews[0]).toMatchObject({ id: "console:msg_1", decided_via: "channel" });
    expect(await (await handler(again)).json()).toMatchObject({ status: "duplicate" });
  });

  it("refuses forged reviews: another key, the delivery secret, no signature, stale, wrong type, bad by", async () => {
    const { handler, approval, k, clock, gate } = await setup();
    const other = await keys();
    const body = reviewBody(approval.id, approval.action_digest);
    expect((await handler(await review(other.pair.privateKey, body, clock.now()))).status).toBe(401);
    // Anyone with the app's env holds the delivery secret: an HMAC-signed review must not count.
    const text = JSON.stringify(body);
    const hmac = await standardWebhookHeaders(SECRET, "msg_h", Math.floor(clock.now() / 1000), text);
    expect(
      (await handler(new Request("https://app.test/hitl/console", { method: "POST", headers: hmac, body: text })))
        .status,
    ).toBe(401);
    expect((await handler(new Request("https://app.test/hitl/console", { method: "POST", body: text }))).status).toBe(
      401,
    );
    expect((await handler(await review(k.pair.privateKey, body, clock.now() - 600_000))).status).toBe(401);
    expect((await handler(new Request("https://app.test/hitl/console"))).status).toBe(405);
    const typed = await handler(await review(k.pair.privateKey, { ...body, type: "approval.status" }, clock.now()));
    expect(typed.status).toBe(400);
    const untyped = await handler(await review(k.pair.privateKey, { data: body.data }, clock.now()));
    expect(untyped.status).toBe(400);
    const badBy = await handler(
      await review(k.pair.privateKey, reviewBody(approval.id, approval.action_digest, "a\u0007"), clock.now()),
    );
    expect(badBy.status).toBe(400);
    const noDigest = await handler(
      await review(
        k.pair.privateKey,
        { type: "approval.review", data: { approval_id: approval.id, answer: "approve", by: "d" } },
        clock.now(),
      ),
    );
    expect(noDigest.status).toBe(400);
    const notJson = await (async () => {
      const h = await ed25519WebhookHeaders(k.pair.privateKey, "m", Math.floor(clock.now() / 1000), "{");
      return handler(new Request("https://app.test/hitl/console", { method: "POST", headers: h, body: "{" }));
    })();
    expect(notJson.status).toBe(400);
    expect((await gate.get(approval.id))?.status).toBe("pending");
    // A "slack:" identity sent through Console stays in the console namespace.
    await handler(
      await review(k.pair.privateKey, reviewBody(approval.id, approval.action_digest, "slack:U1"), clock.now()),
    );
    expect((await gate.get(approval.id))?.decided_by).toBe("console:slack:U1");
  });
});

describe("console status pull (H7)", () => {
  it("Console reads status with an Ed25519-signed GET; the reply is HMAC-signed; others get 401", async () => {
    const { handler, approval, k, clock } = await setup();
    const sign = async (priv: CryptoKey, id: string) =>
      ed25519WebhookHeaders(priv, "msg_s", Math.floor(clock.now() / 1000), statusRequestPayload(id));
    const url = `https://app.test/hitl/console/approvals/${approval.id}`;
    const ok = await handler(new Request(url, { headers: await sign(k.pair.privateKey, approval.id) }));
    expect(ok.status).toBe(200);
    const text = await ok.text();
    expect((await verifyStandardWebhook(SECRET, ok.headers, text, clock.now())).ok).toBe(true);
    expect(JSON.parse(text)).toMatchObject({
      type: "approval.status",
      data: { approval_id: approval.id, status: "pending" },
    });
    expect((await handler(new Request(url))).status).toBe(401);
    const other = await keys();
    expect((await handler(new Request(url, { headers: await sign(other.pair.privateKey, approval.id) }))).status).toBe(
      401,
    );
    const hmac = await standardWebhookHeaders(
      SECRET,
      "m",
      Math.floor(clock.now() / 1000),
      statusRequestPayload(approval.id),
    );
    const r = await handler(new Request(url, { headers: hmac }));
    expect(r.status).toBe(401);
    expect(await r.text()).not.toContain("pending");
  });

  it("the gate pulls missed answers from Console; replies must be signed by Console and about this approval", async () => {
    let signer: CryptoKey | undefined;
    let forId: string | undefined;
    let status = 200;
    const reviews: unknown[] = [];
    const { gate, approval, k, sent, errors, clock } = await setup({
      serve: async (s) => {
        if (s.method !== "GET") return { status: 200, body: "" };
        if (status !== 200) return { status, body: "" };
        const id = s.url.split("/").pop() as string;
        const body = JSON.stringify({ type: "approval.status", data: { approval_id: forId ?? id, reviews } });
        const headers = await ed25519WebhookHeaders(signer as CryptoKey, "msg_r", Math.floor(T0 / 1000), body);
        return { status: 200, headers, body };
      },
    });
    void clock;
    signer = k.pair.privateKey;
    // The pull request itself is HMAC-signed over GET approvals/<id>.
    expect(await gate.sweep()).toBe(0);
    const get = sent.find((s) => s.method === "GET") as Sent;
    expect(get.url).toBe(`https://console.test/base/hooks/hitl/hsrc_1/approvals/${approval.id}`);
    expect(
      (await verifyStandardWebhook(SECRET, new Headers(get.headers), statusRequestPayload(approval.id), T0)).ok,
    ).toBe(true);
    reviews.push(
      { id: "msg_7", answer: "approve", by: "dana", digest: approval.action_digest },
      { answer: "deny", by: "x" },
    );
    // Signed by someone else: nothing applies.
    signer = (await keys()).pair.privateKey;
    expect(await gate.sweep()).toBe(0);
    // About another approval: nothing applies.
    signer = k.pair.privateKey;
    forId = "apr_other";
    expect(await gate.sweep()).toBe(0);
    status = 500;
    forId = undefined;
    expect(await gate.sweep()).toBe(0);
    status = 404;
    expect(await gate.sweep()).toBe(0);
    status = 200;
    expect((await gate.get(approval.id))?.status).toBe("pending");
    expect(await gate.sweep()).toBe(1);
    const a = await gate.get(approval.id);
    expect(a).toMatchObject({ status: "approved", decided_by: "console:dana" });
    expect(a?.reviews.map((r) => r.id)).toEqual(["console:msg_7"]);
    expect(errors).toEqual([]);
  });
});

describe("Ed25519 Standard Webhooks helpers", () => {
  it("ignore v1 entries and malformed v1a entries", async () => {
    const k = await keys();
    const h = await ed25519WebhookHeaders(k.pair.privateKey, "id", 1000, "p");
    const sig = h["webhook-signature"] as string;
    const mk = (s: string) => new Headers({ ...h, "webhook-signature": s });
    const pub = await ed25519PublicKey(k.text);
    expect((await verifyEd25519Webhook(pub, mk(`v1,abc ${sig}`), "p", 1_000_000)).ok).toBe(true);
    expect((await verifyEd25519Webhook(pub, mk("v1a,!!! v1a,AAAA"), "p", 1_000_000)).ok).toBe(false);
    expect((await verifyEd25519Webhook(pub, mk(sig), "q", 1_000_000)).ok).toBe(false);
    expect((await verifyEd25519Webhook(pub, new Headers({ ...h, "webhook-timestamp": "x" }), "p", 1_000_000)).ok).toBe(
      false,
    );
    await expect(ed25519PublicKey(k.pair.privateKey)).rejects.toThrow(/public/);
    expect(await ed25519PublicKey(pub)).toBe(pub);
    void approve;
  });
});
