// Approvals answered in Viewport Console. The gate posts HMAC-signed requests (card numbers redacted); Console
// answers with Ed25519-signed reviews that only Console can produce; a review forged with the delivery secret is
// refused. Status is pulled both ways: Console reads an approval's status from the gate, and the gate pulls an answer
// whose webhook never arrived. A fake Console (a key pair and a recorder) stands in for the real one: no network.
import assert from "node:assert/strict";
import { type Approval, Gate } from "@viewportai/hitl";
import { console as consoleChannel } from "@viewportai/hitl/console";
import {
  ed25519PublicKeyText,
  ed25519WebhookHeaders,
  standardWebhookHeaders,
  statusRequestPayload,
  verifyStandardWebhook,
} from "@viewportai/hitl/crypto";
import { FakeClock } from "@viewportai/hitl/testing";

const POLICY = `${import.meta.dirname}/policies/payments.yaml`;
const DELIVERY_SECRET = "whsec_ZGVsaXZlcnktc2VjcmV0LWZvci1oc3JjLTE=";
const clock = new FakeClock("2026-11-25T10:00:00Z");
const nowS = () => Math.floor(clock.now() / 1000);

/** Holds Console's Ed25519 private key, records what the gate sends, and answers status reads. */
class FakeConsole {
  readonly received: { method: string; url: string; headers: Record<string, string>; body: string }[] = [];
  readonly answers = new Map<string, Record<string, unknown>[]>(); // reviews Console holds, by approval id
  private readonly key: CryptoKeyPair;
  readonly publicKey: string;
  constructor(key: CryptoKeyPair, publicKey: string) {
    this.key = key;
    this.publicKey = publicKey;
  }

  static async create(): Promise<FakeConsole> {
    const key = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    return new FakeConsole(key, await ed25519PublicKeyText(key.publicKey));
  }

  sign(payload: string, msgId: string): Promise<Record<string, string>> {
    return ed25519WebhookHeaders(this.key.privateKey, msgId, nowS(), payload);
  }

  readonly fetch = async (
    url: string,
    init: { method: string; headers: Record<string, string>; body?: string },
  ): Promise<{ ok: boolean; status: number; headers: Headers; text(): Promise<string> }> => {
    this.received.push({ method: init.method, url, headers: init.headers, body: init.body ?? "" });
    if (init.method === "GET") {
      // The gate pulls status: answer with what Console holds, signed by Console.
      const approvalId = url.split("/").pop() as string;
      const data = { approval_id: approvalId, reviews: this.answers.get(approvalId) ?? [] };
      const text = JSON.stringify({ type: "approval.status", data });
      const headers = new Headers(await this.sign(text, `msg_status_${approvalId}`));
      return { ok: true, status: 200, headers, text: async () => text };
    }
    return { ok: true, status: 200, headers: new Headers(), text: async () => "" };
  };

  /** An `approval.review` POST to the gate, signed with Console's private key. */
  async review(approvalId: string, digest: string, msgId: string, extra: Record<string, unknown> = {}) {
    const data = { approval_id: approvalId, answer: "approve", by: "dana", digest, ...extra };
    const text = JSON.stringify({ type: "approval.review", data });
    return new Request("https://app.example/hitl/console", {
      method: "POST",
      headers: await this.sign(text, msgId),
      body: text,
    });
  }
}

const fake = await FakeConsole.create();
// In production this one setting comes from the environment: VIEWPORT_HITL_CONSOLE_URL.
const CONSOLE_URL = `https://hsrc_1:${encodeURIComponent(DELIVERY_SECRET)}@console.example/base?k=${encodeURIComponent(fake.publicKey)}`;

// #region gate
const gate = new Gate(POLICY, {
  channels: [consoleChannel({ url: CONSOLE_URL, fetch: fake.fetch, now: () => clock.now() })],
  redact: (args) => ({ ...(args as Record<string, unknown>), card: "****" }), // before anyone sees args
  clock,
});
const webhooks = gate.webhooks({ basePath: "/hitl" }); // Console's reviews and status reads land here
// #endregion

async function ask(tool: string, args: Record<string, unknown>, callId: string): Promise<Approval> {
  const auth = await gate.authorize({ tool, args, call_id: callId }, { wait: false });
  assert.ok(auth.approval);
  return auth.approval;
}

// #region deliver
const refund = await ask("issue_refund", { order_id: "A-7", amount: 900, card: "4111111111111111" }, "call_1");

const delivery = fake.received[0]; // what Console received
assert.ok(delivery);
const signed = await verifyStandardWebhook(DELIVERY_SECRET, new Headers(delivery.headers), delivery.body, clock.now());
assert.ok(signed.ok); // HMAC, the delivery secret
const request = JSON.parse(delivery.body).data;
console.log(`redacted: ${request.redacted}, card shown as ${request.args.card}`); // redacted: true, card shown as ****
// #endregion
assert.equal(delivery.url, "https://console.example/base/hooks/hitl/hsrc_1");

// #region review
const answer = await fake.review(refund.id, refund.action_digest, "msg_review_1"); // signed with Console's key
const reply = await webhooks(answer);
const approved = await gate.get(refund.id);
console.log(`review: HTTP ${reply.status}, ${approved?.status} by ${approved?.decided_by}`); // review: HTTP 200, approved by console:dana
// #endregion
assert.deepEqual([approved?.status, approved?.decided_by], ["approved", "console:dana"]);

// #region forged
// The delivery secret is in the app's environment, so it must not be able to answer: a review signed with it
// (HMAC instead of Console's Ed25519 key) is refused before it is read.
const second = await ask("issue_refund", { order_id: "A-8", amount: 300, card: "4111111111111111" }, "call_2");
const text = JSON.stringify({
  type: "approval.review",
  data: { approval_id: second.id, answer: "approve", by: "dana", digest: second.action_digest },
});
const forged = await webhooks(
  new Request("https://app.example/hitl/console", {
    method: "POST",
    headers: await standardWebhookHeaders(DELIVERY_SECRET, "msg_forged", nowS(), text),
    body: text,
  }),
);
console.log(`forged review: HTTP ${forged.status}`); // forged review: HTTP 401
// #endregion
assert.equal(forged.status, 401);
assert.equal((await gate.get(second.id))?.status, "pending");

// #region redacted-edits
// Dana cannot see the card, so she may not rewrite a refund's args...
const edit = await fake.review(second.id, second.action_digest, "msg_edit", {
  edited_args: { order_id: "A-8", amount: 30 },
});
const refusedEdit = await (await webhooks(edit)).json();
console.log(`refund edit: ${refusedEdit.status} (${refusedEdit.code})`); // refund edit: rejected (hitl.edits_redacted)
// ...unless the rule opts in with `edits: redacted`, as card updates do.
const card = await ask("update_card", { customer_id: "C-1", card: "4111111111111111", limit: 500 }, "call_3");
const lowerLimit = { customer_id: "C-1", card: "4111111111111111", limit: 300 };
const ok = await fake.review(card.id, card.action_digest, "msg_edit_card", { edited_args: lowerLimit });
const accepted = await (await webhooks(ok)).json();
console.log(`card edit: ${accepted.status}, approval ${accepted.approval_status}`); // card edit: accepted, approval approved
// #endregion
assert.deepEqual([refusedEdit.status, refusedEdit.code], ["rejected", "hitl.edits_redacted"]);
const cardAfter = await gate.get(card.id);
assert.equal(cardAfter?.status, "approved");
assert.deepEqual(cardAfter?.granted_args, lowerLimit);

// #region console-reads-status
// Console asks the gate for an approval's status: an Ed25519-signed GET; the reply is signed with the delivery
// secret and carries the lifecycle, never the args.
const statusUrl = `https://app.example/hitl/console/approvals/${second.id}`;
const read = await webhooks(
  new Request(statusUrl, { headers: await fake.sign(statusRequestPayload(second.id), "m1") }),
);
const readBody = await read.text();
assert.ok((await verifyStandardWebhook(DELIVERY_SECRET, read.headers, readBody, clock.now())).ok);
console.log(`status read by Console: ${JSON.parse(readBody).data.status}`); // status read by Console: pending
// #endregion
assert.ok(!readBody.includes("4111"));

// #region gate-pulls-status
// Dana answered in Console, but the webhook never arrived. sweep() (and a waiting call) pulls it: the reply must be
// signed by Console and about this approval.
fake.answers.set(second.id, [{ id: "msg_lost", answer: "approve", by: "dana", digest: second.action_digest }]);
const pulled = await gate.sweep();
const recovered = await gate.get(second.id);
console.log(`pulled from Console: ${pulled}, approval ${recovered?.status}`); // pulled from Console: 1, approval approved
// #endregion
assert.deepEqual([pulled, recovered?.status], [1, "approved"]);

console.log("console-review: ok");
