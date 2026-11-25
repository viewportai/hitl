// Invariants are rules over the whole conversation, not one call: "one charge per booking" and "no text message
// without consent". The gate enforces them before each side effect, from the history of what actually ran.
import assert from "node:assert/strict";
import { ActionDenied, type Authorization, Gate } from "@viewportai/hitl";
import { FakeClock } from "@viewportai/hitl/testing";

const POLICY = `${import.meta.dirname}/policies/booking.yaml`;

// #region tools
const gate = new Gate(POLICY, { clock: new FakeClock("2026-11-25T10:00:00Z") });

const chargeCard = gate.tool({
  name: "charge_card",
  input_schema: {
    type: "object",
    properties: { booking_id: { type: "string" }, amount: { type: "number" } },
    required: ["booking_id", "amount"],
  },
  execute: async ({ booking_id, amount }) => `Charged $${amount} for ${booking_id}`,
});
const recordConsent = gate.tool({
  name: "record_consent",
  input_schema: { type: "object", properties: { customer_id: { type: "string" } }, required: ["customer_id"] },
  execute: async ({ customer_id }) => `Consent recorded for ${customer_id}`,
});
const sendSms = gate.tool({
  name: "send_sms",
  input_schema: {
    type: "object",
    properties: { customer_id: { type: "string" }, text: { type: "string" } },
    required: ["customer_id", "text"],
  },
  execute: async ({ customer_id }) => `Texted ${customer_id}`,
});

// Adapters pass the framework's call id and thread; invariants are scoped to the thread by default.
let n = 0;
const turn = () => ({ callId: `call_${++n}`, attributes: { hitl: { context: { thread_id: "booking-chat-42" } } } });
// #endregion

const refusal = (p: Promise<unknown>) =>
  p.then(
    () => assert.fail("expected the gate to refuse"),
    (e: unknown) => {
      assert.ok(e instanceof ActionDenied);
      return e;
    },
  );

// #region consent
const early = await refusal(sendSms({ customer_id: "C-1", text: "Your table is booked" }, turn()));
console.log(early.message); // Invariant "no sms without consent" would be violated: no matching earlier event

await recordConsent({ customer_id: "C-1" }, turn());
await sendSms({ customer_id: "C-1", text: "Your table is booked" }, turn()); // now it runs

const other = await refusal(sendSms({ customer_id: "C-2", text: "Hi" }, turn())); // consent was for C-1 only
// #endregion
assert.equal((early.authorization as Authorization).decision.rules[0], "invariant:no sms without consent");
assert.equal((other.authorization as Authorization).decision.rules[0], "invariant:no sms without consent");

// #region charge
await chargeCard({ booking_id: "B-9", amount: 120 }, turn());
const twice = await refusal(chargeCard({ booking_id: "B-9", amount: 120 }, turn())); // a retry, a new call id
await chargeCard({ booking_id: "B-10", amount: 80 }, turn()); // another booking is fine
// #endregion
assert.deepEqual((twice.authorization as Authorization).decision.rules, ["invariant:one charge per booking"]);

// A policy explains itself: the same trace `viewport-hitl explain` prints.
const decision = await gate.evaluate({
  tool: "charge_card",
  args: { booking_id: "B-9", amount: 1 },
  call_id: "call_x",
  context: { thread_id: "booking-chat-42" },
});
assert.equal(decision.effect, "deny");
assert.match(decision.explain(), /invariant:one charge per booking/);

// Another conversation has its own history.
const fresh = await recordConsent(
  { customer_id: "C-1" },
  { callId: "call_y", attributes: { hitl: { context: { thread_id: "other-chat" } } } },
);
assert.equal(fresh, "Consent recorded for C-1");

console.log("invariants: ok");
