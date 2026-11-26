import { describe, expect, it } from "vitest";
import { identityChannel } from "../src/approval/lifecycle.js";
import { webhookRequest } from "../src/testing/index.js";
import { webhook } from "../src/webhook/index.js";
import { inbox, testGate } from "./helpers.js";

const hook = () =>
  webhook({
    name: "ops-hook",
    secret: "out",
    inboundSecret: "in",
    url: "https://ops.test",
    fetch: async () => ({ ok: true, status: 200, json: async () => ({}), text: async () => "" }),
  });

describe("reviewer identities and channels", () => {
  it("parses the authenticating channel", () => {
    expect(identityChannel("webhook:ops:dana")).toBe("ops");
    expect(identityChannel("webhook:ops:slack:U1")).toBe("ops");
    expect(identityChannel("webhook:dana")).toBe("webhook");
    expect(identityChannel("webhook::x")).toBe("webhook");
    expect(identityChannel("console:token:ci")).toBe("console");
    expect(identityChannel("dana")).toBe("");
    expect(identityChannel(":x")).toBe("");
  });

  it("zero-config webhook gate: the implicit default approver accepts the webhook's reviews", async () => {
    const { gate, clock } = testGate({ x: "ask" }, { channels: [hook()] });
    const p = await gate.authorize({ tool: "x", call_id: "c1" }, { wait: false });
    const res = await gate.webhooks()(
      await webhookRequest({
        secret: "in",
        url: "https://example.test/hitl/ops-hook",
        now: clock.now(),
        body: { approval_id: p.approval?.id, answer: "approve", by: "dana", digest: p.approval?.action_digest },
      }),
    );
    expect(await res.json()).toMatchObject({ status: "accepted", approval_status: "approved" });
    expect((await gate.get(p.approval?.id as string))?.decided_by).toBe("webhook:ops-hook:dana");
  });

  it("a slack identity sent through a webhook is still not a slack approver's member", async () => {
    const ch = inbox("slack");
    const policy = { approvers: { finance: { channel: "slack" } }, rules: { r: { ask: "x", approver: "finance" } } };
    const { gate, clock } = testGate(policy, { channels: [ch, hook()] });
    const p = await gate.authorize({ tool: "x", call_id: "c1" }, { wait: false });
    const res = await gate.webhooks()(
      await webhookRequest({
        secret: "in",
        url: "https://example.test/hitl/ops-hook",
        now: clock.now(),
        body: { approval_id: p.approval?.id, answer: "approve", by: "slack:U1", digest: p.approval?.action_digest },
      }),
    );
    expect(await res.json()).toMatchObject({ status: "rejected", code: "hitl.not_a_member" });
    // Unnamespaced ids from code never count by channel either.
    expect((await gate.respond(p.approval?.id as string, { answer: "approve", by: "dana" })).status).toBe("rejected");
    expect((await gate.respond(p.approval?.id as string, { answer: "approve", by: "slack:U1" })).status).toBe(
      "accepted",
    );
  });
});
