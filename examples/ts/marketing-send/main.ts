// A campaign send to customers needs two people: marketing approves on a Slack card, compliance approves from its
// own service through a signed webhook. Both answers arrive as signed requests at gate.webhooks(); a forged one is
// rejected. Slack and the compliance service are fakes that record what they receive: no network, no keys.
import assert from "node:assert/strict";
import { ApprovalPending, Gate } from "@viewportai/hitl";
import { standardWebhookHeaders, verifyStandardWebhook } from "@viewportai/hitl/crypto";
import { slack } from "@viewportai/hitl/slack";
import { FakeClock, slackRequest } from "@viewportai/hitl/testing";
import { webhook } from "@viewportai/hitl/webhook";

const POLICY = `${import.meta.dirname}/policies/campaigns.yaml`;
const SLACK_SIGNING_SECRET = "slack-signing-secret"; // from your Slack app settings
const OUTBOUND_SECRET = "whsec_Y29tcGxpYW5jZS1zaGFyZWQtc2VjcmV0"; // signs what the gate sends to compliance
const INBOUND_SECRET = "whsec_Y29tcGxpYW5jZS1hbnN3ZXJzLW9ubHk="; // signs compliance's answers, nothing else

/** Records every outbound HTTP call. Slack's API answers `{ ok: true }`. */
function recorder() {
  const calls: { url: string; headers: Record<string, string>; body: string }[] = [];
  const fetch = async (url: string, init: { headers: Record<string, string>; body: string }) => {
    calls.push({ url, headers: init.headers, body: init.body });
    const out = { ok: true, channel: "C0CAMPAIGNS", ts: "1764064800.000100" };
    return { ok: true, status: 200, json: async () => out, text: async () => JSON.stringify(out) };
  };
  return { calls, fetch };
}
const slackApi = recorder();
const compliance = recorder();

// #region gate
const clock = new FakeClock("2026-11-25T10:00:00Z");
const gate = new Gate(POLICY, {
  mode: "suspend", // a web app: never block a request waiting for a human
  clock,
  channels: [
    slack({ token: "your-slack-bot-token", signingSecret: SLACK_SIGNING_SECRET, fetch: slackApi.fetch }),
    webhook({
      name: "compliance",
      url: "https://compliance.example/hitl",
      secret: OUTBOUND_SECRET,
      inboundSecret: INBOUND_SECRET, // a receiver of the requests cannot sign answers
      fetch: compliance.fetch,
      now: () => clock.now(),
    }),
  ],
});

const sendCampaign = gate.tool({
  name: "send_campaign",
  input_schema: {
    type: "object",
    properties: { campaign: { type: "string" }, audience: { type: "string" } },
    required: ["campaign", "audience"],
  },
  execute: async ({ campaign, audience }) => `Sent ${campaign} to ${audience}`,
});

// Mount this at /hitl in your server: Slack buttons and webhook replies land here.
const handler = gate.webhooks({ basePath: "/hitl" });
// #endregion

// #region ask
const call = { callId: "call_1" }; // the model's tool call id: the same call resumes later
const first = await sendCampaign({ campaign: "spring-sale", audience: "all-customers" }, call).catch((e) => e);
assert.ok(first instanceof ApprovalPending);
const approval = first.approval; // pending: a Slack card and a webhook are out
// #endregion

// What Slack received: a Block Kit card with Approve and Deny buttons, posted to the approver's channel.
const card = JSON.parse(slackApi.calls[0]?.body ?? "{}");
assert.equal(slackApi.calls[0]?.url, "https://slack.com/api/chat.postMessage");
assert.equal(card.channel, "#campaign-approvals");
assert.deepEqual(
  card.blocks.at(-1).elements.map((b: { action_id: string }) => b.action_id),
  ["viewport_hitl_approve", "viewport_hitl_deny"],
);

// #region compliance-receives
// The compliance service verifies the request before trusting it (Standard Webhooks, over the raw body).
const delivery = compliance.calls[0];
assert.ok(delivery);
const check = await verifyStandardWebhook(OUTBOUND_SECRET, new Headers(delivery.headers), delivery.body, clock.now());
const event = JSON.parse(delivery.body); // { type: "approval.requested", data: { approval_id, digest, args, ... } }
// #endregion
assert.equal(check.ok, true);
assert.equal(event.type, "approval.requested");
assert.equal(event.data.approval_id, approval.id);
assert.deepEqual(event.data.args, { campaign: "spring-sale", audience: "all-customers" });

// #region slack-answers
// Maya presses Approve. Slack signs the callback with your signing secret (simulated here by slackRequest).
const click = await slackRequest({
  signingSecret: SLACK_SIGNING_SECRET,
  approvalId: approval.id,
  digest: approval.action_digest,
  approver: "marketing", // the card was sent for this approver; the click counts only for it
  userId: "UMAYA",
  now: clock.now(),
  url: "https://app.example/hitl/slack",
});
const slackReply = await handler(click); // 200; marketing is satisfied, compliance is not yet
// #endregion
assert.equal(slackReply.status, 200);
assert.equal((await gate.get(approval.id))?.status, "pending");

// #region forged
// Someone who does not hold the secret tries to approve. Rejected before the body is read as a review.
const forgedBody = JSON.stringify({
  approval_id: approval.id,
  answer: "approve",
  by: "bot",
  digest: approval.action_digest,
});
const forged = await handler(
  new Request("https://app.example/hitl/compliance", {
    method: "POST",
    headers: await standardWebhookHeaders(
      "whsec_bm90LXRoZS1zZWNyZXQ=",
      "msg_forged",
      Math.floor(clock.now() / 1000),
      forgedBody,
    ),
    body: forgedBody,
  }),
);
// #endregion
assert.equal(forged.status, 401);
assert.equal((await gate.get(approval.id))?.status, "pending");

// #region outbound-cannot-answer
// Anyone who sees the gate's requests (a log, a proxy) holds the outbound secret. It cannot sign an answer.
const replayedSecret = await handler(
  new Request("https://app.example/hitl/compliance", {
    method: "POST",
    headers: await standardWebhookHeaders(OUTBOUND_SECRET, "msg_outbound", Math.floor(clock.now() / 1000), forgedBody),
    body: forgedBody,
  }),
);
console.log(`answer signed with the outbound secret: HTTP ${replayedSecret.status}`); // ...: HTTP 401
// #endregion
assert.equal(replayedSecret.status, 401);
assert.equal((await gate.get(approval.id))?.status, "pending");

// #region compliance-answers
// The compliance service approves: the same body, signed with the inbound secret. webhook-id makes it idempotent.
const body = JSON.stringify({
  approval_id: event.data.approval_id,
  answer: "approve",
  by: "bot",
  digest: event.data.digest,
});
const signed = new Request("https://app.example/hitl/compliance", {
  method: "POST",
  headers: await standardWebhookHeaders(INBOUND_SECRET, "msg_compliance_1", Math.floor(clock.now() / 1000), body),
  body,
});
const reply = await handler(signed.clone());
console.log(`compliance answer: HTTP ${reply.status}, ${(await reply.json()).approval_status}`); // compliance answer: HTTP 200, approved
// #endregion
const replay = await (await handler(signed)).json();
assert.equal(replay.status, "duplicate", "a replayed webhook never counts twice");

// #region send
const sent = await sendCampaign({ campaign: "spring-sale", audience: "all-customers" }, call);
// #endregion
assert.equal(sent, "Sent spring-sale to all-customers");
const done = await gate.get(approval.id);
assert.equal(done?.status, "approved");
assert.ok(done?.consumed_at);
assert.deepEqual(
  done?.reviews.map((r) => r.by),
  ["slack:UMAYA", "webhook:compliance:bot"],
);
// The Slack card was updated in place, and the compliance service heard the outcome.
assert.equal(slackApi.calls.at(-1)?.url, "https://slack.com/api/chat.update");
assert.equal(JSON.parse(compliance.calls.at(-1)?.body ?? "{}").type, "approval.decided");

// The same call again is refused: the approval was single use.
const again = await sendCampaign({ campaign: "spring-sale", audience: "all-customers" }, call).catch((e) => e);
assert.equal(again?.code, "hitl.denied");

// Internal test sends never ask anyone.
const test = await sendCampaign({ campaign: "spring-sale", audience: "internal" }, { callId: "call_2" });
assert.equal(test, "Sent spring-sale to internal");

console.log("marketing-send: ok");
