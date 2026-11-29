/** A review must name a reviewer: an empty or blank `by` never crosses channels or counts as a person. */

import { PassThrough } from "node:stream";
import { FakeClock } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { identityChannel } from "../src/approval/lifecycle.js";
import { approve } from "../src/approvers/index.js";
import { reviewerNamed } from "../src/channel/identity.js";
import { consoleBy } from "../src/console/index.js";
import { signLinkToken } from "../src/crypto/index.js";
import { Gate } from "../src/gate.js";
import { slack } from "../src/slack/index.js";
import { MemoryStore } from "../src/store/memory.js";
import { terminal } from "../src/terminal/index.js";
import { slackRequest, webhookRequest } from "../src/testing/index.js";
import { web } from "../src/web/index.js";
import { webhook } from "../src/webhook/index.js";
import { inbox, testGate } from "./helpers.js";

const NOW = Date.parse("2026-11-25T10:00:00Z");
const BODY = "hitl.bad_request: by must name the reviewer";

describe("reviewer identities", () => {
  it("identityChannel keeps the webhook channel name even with an empty last segment", () => {
    expect(identityChannel("webhook:partner:")).toBe("partner");
    expect(identityChannel("webhook:partner:bot")).toBe("partner");
    expect(identityChannel("webhook:partner")).toBe("webhook");
    expect(identityChannel("slack:U1")).toBe("slack");
  });

  it("reviewerNamed: the user part must be non-empty, not blank, and free of control characters", () => {
    for (const by of [
      "",
      "   ",
      "slack:",
      "slack:  ",
      "webhook:partner:",
      "webhook:partner: \t",
      "slack:U\u0007",
      "x\u0085",
    ])
      expect(reviewerNamed(by), JSON.stringify(by)).toBe(false);
    for (const by of [
      "dana",
      "slack:U1",
      "webhook:partner:bot",
      "webhook:partner:a:b",
      "terminal:dana@host",
      "auto:kyc",
    ])
      expect(reviewerNamed(by), by).toBe(true);
  });

  it("the lifecycle refuses an unnamed reviewer; the approval stays pending", async () => {
    const ch = inbox();
    const { gate } = testGate(
      { approvers: { ops: { channel: "inbox" } }, rules: { r: { ask: "send", approver: "ops" } } },
      { channels: [ch] },
    );
    const a = await gate.authorize({ tool: "send", call_id: "c1" }, { wait: false });
    const id = a.approval?.id as string;
    for (const by of ["inbox:", "inbox:   ", "inbox:a\u0000"])
      expect(await gate.respond(id, approve({ by }))).toMatchObject({
        status: "rejected",
        code: "hitl.bad_request",
        message: "by must name the reviewer",
      });
    expect((await gate.get(id))?.status).toBe("pending");
  });

  it("repro: an empty by signed with partner's secret never satisfies an approver on channel webhook", async () => {
    const clock = new FakeClock(NOW);
    const gate = new Gate(
      {
        approvers: { compliance: { channel: "webhook" } },
        rules: { pay: { ask: "pay", approver: "compliance" } },
      },
      {
        store: new MemoryStore(),
        clock,
        channels: [
          webhook({ secret: "out-default", inboundSecret: "in-default" }),
          webhook({ name: "partner", secret: "out-partner", inboundSecret: "in-partner" }),
        ],
      },
    );
    const h = gate.webhooks();
    const a = await gate.authorize({ tool: "pay", call_id: "p1" }, { wait: false });
    for (const by of ["", "   ", "a\u0001"]) {
      const body = { approval_id: a.approval?.id, answer: "approve", by, digest: a.approval?.action_digest };
      const res = await h(
        await webhookRequest({ secret: "in-partner", body, now: NOW, url: "https://x.test/hitl/partner" }),
      );
      expect(res.status).toBe(400);
      expect(await res.text()).toBe(BODY);
    }
    // A named partner reviewer is channel partner: never compliance's channel.
    const named = { approval_id: a.approval?.id, answer: "approve", by: "bot", digest: a.approval?.action_digest };
    const res = await h(
      await webhookRequest({ secret: "in-partner", body: named, now: NOW, url: "https://x.test/hitl/partner" }),
    );
    expect(await res.json()).toMatchObject({ status: "rejected", code: "hitl.not_a_member" });
    expect((await gate.get(a.approval?.id as string))?.status).toBe("pending");
  });

  it("Slack, web links and Console refuse an unnamed reviewer; the terminal refuses an unnamed identity", async () => {
    const clock = new FakeClock(NOW);
    const gate = new Gate(
      { approvers: { ops: { channel: "slack", to: "#ops" } }, rules: { pay: { ask: "pay", approver: "ops" } } },
      {
        store: new MemoryStore(),
        clock,
        channels: [
          slack({
            token: "t",
            signingSecret: "slack-secret",
            fetch: (async () => ({
              ok: true,
              status: 200,
              json: async () => ({ ok: true, channel: "C1", ts: "1.1" }),
              text: async () => "",
            })) as never,
          }),
          web({ baseUrl: "https://approve.example/a", secret: "link-secret", now: () => clock.now() }),
        ],
      },
    );
    const h = gate.webhooks({ basePath: "/hitl" });
    const a = await gate.authorize({ tool: "pay", call_id: "p1" }, { wait: false });
    const id = a.approval?.id as string;
    const digest = a.approval?.action_digest as string;
    const click = await slackRequest({
      signingSecret: "slack-secret",
      approver: "ops",
      approvalId: id,
      digest,
      userId: "   ",
      now: NOW,
      url: "https://x.test/hitl/slack",
    });
    const sres = await h(click);
    expect(sres.status).toBe(400);
    expect(await sres.text()).toBe(BODY);

    const token = await signLinkToken("link-secret", {
      apr: id,
      approver: "ops",
      digest,
      sub: " ",
      exp: NOW / 1000 + 60,
      jti: "j1",
      ans: "approve",
    } as never);
    const wres = await h(
      new Request("https://x.test/hitl/web", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: `token=${encodeURIComponent(token)}`,
      }),
    );
    expect(wres.status).toBe(400);
    expect(await wres.text()).toBe(BODY);
    expect((await gate.get(id))?.status).toBe("pending");

    expect(consoleBy("")).toBeNull();
    expect(consoleBy("   ")).toBeNull();
    expect(consoleBy("console:")).toBeNull();
    expect(consoleBy("dana")).toBe("console:dana");

    const input = Object.assign(new PassThrough(), { isTTY: true });
    expect(() => terminal({ input, output: new PassThrough(), identity: "terminal:" })).toThrow(
      /by must name the reviewer/,
    );
  });
});
