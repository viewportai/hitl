import { FakeClock } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { signLinkToken, signSlack, verifyLinkToken } from "../src/crypto/index.js";
import { Gate } from "../src/gate.js";
import { escapeMrkdwn, requestBlocks, slack } from "../src/slack/index.js";
import { MemoryStore } from "../src/store/memory.js";
import { slackRequest, webhookRequest } from "../src/testing/index.js";
import { web } from "../src/web/index.js";
import { webhook } from "../src/webhook/index.js";

const NOW = Date.UTC(2026, 10, 25, 10, 0, 0);
const policy = {
  approvers: {
    finance: { channel: "slack", to: "#finance", members: ["slack:UDANA", "slack:UBOB"] },
    ops: { channel: "webhook" },
    links: { channel: "web", to: "dana@example.com" },
  },
  rules: {
    pay: { ask: "pay", approver: "finance" },
    deploy: { ask: "deploy", approver: "ops" },
    email: { ask: "email", approver: "links" },
  },
};

function fakeFetch() {
  const calls: { url: string; body: unknown; headers: Record<string, string> }[] = [];
  const f = async (url: string, init: { body: string; headers: Record<string, string> }) => {
    calls.push({ url, body: JSON.parse(init.body), headers: init.headers });
    return { ok: true, status: 200, json: async () => ({ ok: true, channel: "C1", ts: "1.1" }), text: async () => "" };
  };
  return { calls, fetch: f };
}

function setup() {
  const clock = new FakeClock(NOW);
  const slackApi = fakeFetch();
  const hook = fakeFetch();
  const gate = new Gate(policy, {
    store: new MemoryStore(),
    clock,
    channels: [
      slack({ token: "test-bot-token", signingSecret: "slack-secret", fetch: slackApi.fetch }),
      webhook({
        url: "https://ops.example/hook",
        secret: "whsec_c2VjcmV0LXNlY3JldA==",
        fetch: hook.fetch,
        now: () => clock.now(),
      }),
      web({ baseUrl: "https://approve.example/a", secret: "link-secret", now: () => clock.now() }),
    ],
  });
  return { gate, clock, slackApi, hook, handler: gate.webhooks({ basePath: "/hitl" }) };
}

const pending = async (gate: Gate, tool: string, call = "c1") => {
  const a = await gate.authorize(
    { tool, args: { amount: 900 }, call_id: call, actor: { id: "user:42" } },
    { wait: false },
  );
  return a.approval as NonNullable<typeof a.approval>;
};

describe("slack", () => {
  it("posts an escaped Block Kit card and approves through a signed callback, then updates the card", async () => {
    const { gate, slackApi, handler } = setup();
    const a = await pending(gate, "pay");
    expect(slackApi.calls[0]?.url).toBe("https://slack.com/api/chat.postMessage");
    expect((slackApi.calls[0]?.body as { channel?: string } | undefined)?.channel).toBe("#finance");
    const req = await slackRequest({
      signingSecret: "slack-secret",
      approver: "finance",
      approvalId: a.id,
      digest: a.action_digest,
      userId: "UDANA",
      now: NOW,
    });
    const res = await handler(req);
    expect(res.status).toBe(200);
    expect((await gate.get(a.id))?.status).toBe("approved");
    expect(slackApi.calls.at(-1)?.url).toBe("https://slack.com/api/chat.update");
  });

  it("rejects spoofed, stale and replayed requests", async () => {
    const { gate, handler } = setup();
    const a = await pending(gate, "pay");
    const forged = await slackRequest({
      signingSecret: "wrong",
      approvalId: a.id,
      digest: a.action_digest,
      userId: "UDANA",
      now: NOW,
    });
    expect((await handler(forged)).status).toBe(401);
    const stale = await slackRequest({
      signingSecret: "slack-secret",
      approver: "finance",
      approvalId: a.id,
      digest: a.action_digest,
      userId: "UDANA",
      now: NOW - 301_000,
    });
    expect((await handler(stale)).status).toBe(401);
    const tampered = await slackRequest({
      signingSecret: "slack-secret",
      approver: "finance",
      approvalId: a.id,
      digest: a.action_digest,
      userId: "UDANA",
      now: NOW,
    });
    const body = (await tampered.text()).replace("UDANA", "UBOB0");
    const t2 = new Request(tampered.url, { method: "POST", headers: tampered.headers, body });
    expect((await handler(t2)).status).toBe(401);
    const missing = new Request("https://x.test/hitl/slack", { method: "POST", body: "payload={}" });
    expect((await handler(missing)).status).toBe(401);
    expect((await gate.get(a.id))?.status).toBe("pending");
    // A replay of a valid request is a duplicate, never a second transition.
    const ok = await slackRequest({
      signingSecret: "slack-secret",
      approver: "finance",
      approvalId: a.id,
      digest: a.action_digest,
      userId: "UDANA",
      now: NOW,
      actionTs: "1",
    });
    const replay = ok.clone();
    expect((await handler(ok)).status).toBe(200);
    expect((await handler(replay)).status).toBe(200);
    const after = await gate.get(a.id);
    expect(after?.reviews).toHaveLength(1);
  });

  it("refuses non-members and digests that do not match", async () => {
    const { gate } = setup();
    const a = await pending(gate, "pay");
    expect((await gate.respond(a.id, approve({ by: "slack:UMALLORY" }))).status).toBe("rejected");
    const wrong = await gate.respond(a.id, approve({ by: "slack:UDANA", digest: `sha256:${"0".repeat(64)}` }));
    expect(wrong.status).toBe("rejected");
    expect((await gate.get(a.id))?.status).toBe("pending");
  });

  it("escapes mrkdwn and code fences in cards", () => {
    expect(escapeMrkdwn("<!channel> & <https://evil|click>")).toBe("&lt;!channel&gt; &amp; &lt;https://evil|click&gt;");
    const blocks = requestBlocks({
      approval_id: "apr_1",
      tool: "t",
      args: { note: "```<@U1>```" },
      args_digest: "sha256:x",
      digest: "sha256:y",
      risk: 0,
      rules: [],
      reason: "r",
      requester: null,
      tenant: null,
      expires_at: "",
      approver: "a",
      to: null,
      edits: false,
      answers: ["approve", "deny"],
    });
    const text = JSON.stringify(blocks);
    expect(text).not.toContain("<@U1>");
    expect(text.match(/```/g)).toHaveLength(2);
  });

  it("verifies url_verification challenges", async () => {
    const { handler } = setup();
    const body = JSON.stringify({ type: "url_verification", challenge: "abc" });
    const ts = Math.floor(NOW / 1000);
    const res = await handler(
      new Request("https://x.test/hitl/slack", {
        method: "POST",
        headers: {
          "x-slack-request-timestamp": String(ts),
          "x-slack-signature": await signSlack("slack-secret", ts, body),
        },
        body,
      }),
    );
    expect(await res.text()).toBe("abc");
  });
});

describe("webhook", () => {
  it("signs deliveries and accepts signed replies once", async () => {
    const { gate, hook, handler } = setup();
    const a = await pending(gate, "deploy");
    expect(hook.calls[0]?.headers["webhook-signature"]).toMatch(/^v1,/);
    const body = { approval_id: a.id, answer: "approve", by: "webhook:ci", digest: a.action_digest };
    const req = await webhookRequest({ secret: "whsec_c2VjcmV0LXNlY3JldA==", body, id: "msg_1", now: NOW });
    const replay = req.clone();
    const res = await handler(req);
    expect(await res.json()).toMatchObject({ status: "accepted", approval_status: "approved" });
    expect(await (await handler(replay)).json()).toMatchObject({ status: "duplicate" });
    const forged = await webhookRequest({ secret: "whsec_d3Jvbmc=", body, id: "msg_2", now: NOW });
    expect((await handler(forged)).status).toBe(401);
    const stale = await webhookRequest({
      secret: "whsec_c2VjcmV0LXNlY3JldA==",
      body,
      id: "msg_3",
      now: NOW - 3_600_000,
    });
    expect((await handler(stale)).status).toBe(401);
    expect(hook.calls.at(-1)?.body).toMatchObject({ type: "approval.decided" });
  });

  it("returns 404 for unknown channels and approvals", async () => {
    const { handler } = setup();
    expect((await handler(new Request("https://x.test/hitl/nope", { method: "POST", body: "" }))).status).toBe(404);
    const req = await webhookRequest({
      secret: "whsec_c2VjcmV0LXNlY3JldA==",
      body: { approval_id: "apr_x", answer: "approve", by: "a:b", digest: "d" },
      now: NOW,
    });
    expect((await handler(req)).status).toBe(404);
  });
});

describe("web links", () => {
  it("never puts signed links in another channel's delivery; a link answers once and only as bound", async () => {
    const { gate, handler, slackApi } = setup();
    const a = await pending(gate, "pay");
    const card = JSON.stringify(slackApi.calls[0]?.body);
    expect(card).not.toContain("token=");
    const email = await pending(gate, "email", "c2");
    const request = gate.request(email, "links");
    const ch = gate.channels.get("web") as ReturnType<typeof web>;
    const url = await ch.link(request, { answer: "approve" });
    const token = new URL(url).searchParams.get("token") as string;
    const post = (t: string, extra = "") =>
      handler(
        new Request("https://x.test/hitl/web", {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: `token=${encodeURIComponent(t)}${extra}`,
        }),
      );
    expect(await (await post(token, "&answer=deny")).json()).toMatchObject({
      status: "accepted",
      approval_status: "approved",
    });
    expect(await (await post(token)).json()).toMatchObject({ status: "duplicate" });
    expect((await post(`${token.slice(0, -2)}xx`)).status).toBe(401);
    void a;
  });

  it("link tokens expire and reject tampering", async () => {
    const claims = { apr: "apr_1", approver: "a", digest: "d", sub: "s", exp: NOW / 1000 + 60, jti: "j" };
    const t = await signLinkToken("k", claims);
    expect((await verifyLinkToken("k", t, NOW)).ok).toBe(true);
    expect(await verifyLinkToken("k", t, NOW + 61_000)).toMatchObject({ ok: false, code: "hitl.link_expired" });
    expect((await verifyLinkToken("other", t, NOW)).ok).toBe(false);
    expect((await verifyLinkToken("k", "garbage", NOW)).ok).toBe(false);
  });
});

describe("webhook identity and secrets (security)", () => {
  it("a webhook answer cannot impersonate another channel's member; inbound secret is separate", async () => {
    const clock = new FakeClock(NOW);
    const gate = new Gate(
      {
        approvers: { finance: { channel: "slack", members: ["slack:UDANA"] }, ops: { channel: "webhook" } },
        rules: { pay: { ask: "pay", approver: "finance" }, deploy: { ask: "deploy", approver: "ops" } },
      },
      {
        store: new MemoryStore(),
        clock,
        channels: [
          webhook({ secret: "out-secret", inboundSecret: "in-secret" }),
          { name: "slack", deliver: async () => undefined },
        ],
      },
    );
    const h = gate.webhooks();
    const pay = await gate.authorize({ tool: "pay", call_id: "p1" }, { wait: false });
    const spoof = await webhookRequest({
      secret: "in-secret",
      body: {
        approval_id: pay.approval?.id,
        answer: "approve",
        by: "slack:UDANA",
        digest: pay.approval?.action_digest,
      },
      now: NOW,
    });
    expect(await (await h(spoof)).json()).toMatchObject({ status: "rejected", code: "hitl.not_a_member" });
    const deploy = await gate.authorize({ tool: "deploy", call_id: "d1" }, { wait: false });
    const body = {
      approval_id: deploy.approval?.id,
      answer: "approve",
      by: "ci",
      digest: deploy.approval?.action_digest,
    };
    expect((await h(await webhookRequest({ secret: "out-secret", body, now: NOW }))).status).toBe(401);
    expect(await (await h(await webhookRequest({ secret: "in-secret", body, now: NOW }))).json()).toMatchObject({
      status: "accepted",
    });
    expect((await gate.get(deploy.approval?.id as string))?.decided_by).toBe("webhook:webhook:ci");
  });
});

describe("identities are namespaced by the receiving channel's name", () => {
  const twoSlacks = {
    approvers: {
      marketing: { channel: "slack", to: "#marketing" },
      finance: { channel: "slack_fin", to: "#finance", members: ["slack_fin:UFIN1"] },
    },
    rules: { spend: { ask: "spend", approver: ["marketing", "finance"] } },
  };
  function gateWith() {
    const clock = new FakeClock(NOW);
    const api = fakeFetch();
    const gate = new Gate(twoSlacks, {
      store: new MemoryStore(),
      clock,
      channels: [
        slack({ token: "t", signingSecret: "s-mkt", fetch: api.fetch }),
        slack({ name: "slack_fin", token: "t", signingSecret: "s-fin", fetch: api.fetch }),
      ],
    });
    return { gate, handler: gate.webhooks({ basePath: "/hitl" }) };
  }
  const click = (
    secret: string,
    id: string,
    digest: string,
    user: string,
    path: string,
    ts: string,
    approver: string,
  ) =>
    slackRequest({
      approver,
      signingSecret: secret,
      approvalId: id,
      digest,
      userId: user,
      now: NOW,
      url: `https://x${path}`,
      actionTs: ts,
    });

  it("clicks on slack_fin never count for the approver on slack; a slack_fin approver is satisfiable", async () => {
    const { gate, handler } = gateWith();
    const a = (await gate.authorize({ tool: "spend", call_id: "c1" }, { wait: false })).approval as NonNullable<
      Awaited<ReturnType<Gate["authorize"]>>["approval"]
    >;
    await handler(await click("s-fin", a.id, a.action_digest, "UFIN1", "/hitl/slack_fin", "1.1", "finance"));
    await handler(await click("s-fin", a.id, a.action_digest, "UOTHER", "/hitl/slack_fin", "1.2", "marketing"));
    const after = await gate.get(a.id);
    expect(after?.status).toBe("pending");
    expect(after?.reviews.map((r) => r.by)).toContain("slack_fin:UFIN1");
    expect(after?.requirements.find((r) => r.approver === "finance")?.satisfied).toBe(true);
    expect(after?.requirements.find((r) => r.approver === "marketing")?.satisfied).toBe(false);
    await handler(await click("s-mkt", a.id, a.action_digest, "UMKT", "/hitl/slack", "1.3", "marketing"));
    expect((await gate.get(a.id))?.status).toBe("approved");
  });

  it("check errors on a member from another channel and warns on an approver with no members", async () => {
    const { lintPolicy } = await import("../src/policy/lint.js");
    const { Policy } = await import("../src/policy/policy.js");
    const findings = lintPolicy(
      Policy.fromObject({
        approvers: { finance: { channel: "slack_fin", members: ["slack:UFIN1"] }, marketing: { channel: "slack" } },
        rules: { r: { ask: "x", approver: ["finance", "marketing"] } },
      }),
    );
    expect(findings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ level: "error", code: "member_channel", path: "approvers.finance.members[0]" }),
        expect.objectContaining({ level: "warning", code: "open_approver", path: "approvers.marketing" }),
      ]),
    );
  });
});

describe("slack card text limits", () => {
  it("escapes first, then caps every section at 3000 characters without splitting an entity", async () => {
    const { requestBlocks } = await import("../src/slack/index.js");
    const blocks = requestBlocks({
      approval_id: "apr_1",
      tool: "t",
      reason: "<".repeat(3000),
      rules: ["r"],
      risk: 0,
      expires_at: "2026-11-25T10:00:00Z",
      digest: "sha256:abc",
      args: { x: "<".repeat(3000) },
    } as never) as { type: string; text?: { text: string }; elements?: { text: string }[] }[];
    for (const b of blocks) {
      const texts = [b.text?.text, ...(b.elements ?? []).map((e) => e.text)].filter(
        (x): x is string => typeof x === "string",
      );
      for (const t of texts) {
        expect(t.length).toBeLessThanOrEqual(3000);
        expect(t).not.toMatch(/&(l|lt|g|gt|a|am|amp)?…/);
        expect(t).not.toContain("<");
      }
    }
  });
});

describe("slack buttons bind the approver", () => {
  it("a click on #support's card never satisfies exec; an old card without an approver is refused", async () => {
    const clock = new FakeClock(NOW);
    const api = fakeFetch();
    const gate = new Gate(
      {
        approvers: { support: { channel: "slack", to: "#support" }, exec: { channel: "slack", to: "#exec" } },
        rules: { big: { ask: "refund", approver: ["support", "exec"] } },
      },
      { store: new MemoryStore(), clock, channels: [slack({ token: "t", signingSecret: "s", fetch: api.fetch })] },
    );
    const handler = gate.webhooks({ basePath: "/hitl" });
    const a = (await gate.authorize({ tool: "refund", call_id: "c1" }, { wait: false })).approval as NonNullable<
      Awaited<ReturnType<Gate["authorize"]>>["approval"]
    >;
    const click = (user: string, approver: string | null, ts: string) =>
      slackRequest({
        signingSecret: "s",
        approvalId: a.id,
        digest: a.action_digest,
        userId: user,
        approver,
        now: NOW,
        actionTs: ts,
      });
    expect((await handler(await click("U1", "support", "1.1"))).status).toBe(200);
    expect((await handler(await click("U2", "support", "1.2"))).status).toBe(200);
    const after = await gate.get(a.id);
    expect(after?.status).toBe("pending");
    expect(after?.requirements.find((r) => r.approver === "exec")?.satisfied).toBe(false);
    const old = await handler(await click("U3", null, "1.3"));
    expect(old.status).toBe(400);
    expect(await old.text()).toContain("hitl.bad_request");
    expect((await handler(await click("U4", "exec", "1.4"))).status).toBe(200);
    expect((await gate.get(a.id))?.status).toBe("approved");
  });
});

describe("cards neutralize invisible and bidi characters", () => {
  it("terminal and Slack show them as \\uXXXX", async () => {
    const { renderRequest } = await import("../src/terminal/index.js");
    const { escapeMrkdwn } = await import("../src/slack/index.js");
    const tricky = "pay‮evil⁦​؜﻿";
    const req = {
      approval_id: "apr_1",
      tool: tricky,
      reason: tricky,
      rules: [],
      risk: 0,
      expires_at: "2026-11-25T10:00:00Z",
      digest: "sha256:abc",
      args: { to: tricky },
    } as never;
    const text = renderRequest(req);
    expect(text).toContain("\\u202E");
    expect(text).not.toMatch(/[‪-‮⁦-⁩​-‏؜﻿]/);
    expect(escapeMrkdwn(tricky)).toBe("pay\\u202Eevil\\u2066\\u200B\\u061C\\uFEFF");
  });
});

describe("webhook status reads with a malformed id", () => {
  it("answer 404 without reporting an error", async () => {
    const errors: unknown[] = [];
    const clock = new FakeClock(NOW);
    const gate = new Gate(policy, {
      store: new MemoryStore(),
      clock,
      onError: (e) => void errors.push(e),
      channels: [
        webhook({
          url: "https://ops.example/hook",
          secret: "whsec_c2VjcmV0LXNlY3JldA==",
          fetch: fakeFetch().fetch,
          now: () => clock.now(),
        }),
      ],
    });
    const res = await gate.webhooks({ basePath: "/hitl" })(new Request("https://x/hitl/webhook/approvals/%E0%A4%A"));
    expect(res.status).toBe(404);
    expect(errors).toEqual([]);
  });
});
