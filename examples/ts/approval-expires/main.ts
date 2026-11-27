// A wire transfer waits up to 4 hours for treasury. Nobody answers, the approval expires and the transfer is refused.
// The clock is a FakeClock: four hours pass in a few milliseconds, in wait mode and in suspend mode.
import assert from "node:assert/strict";
import { ActionDenied, type ApprovalRequest, approve, type Channel, Gate } from "@viewportai/hitl";
import { FakeClock } from "@viewportai/hitl/testing";

const pages: ApprovalRequest[] = [];
const pager: Channel = {
  name: "pager",
  async deliver(request) {
    pages.push(request);
    return {};
  },
};

const FOUR_HOURS = 4 * 60 * 60 * 1000;

// #region gate
const clock = new FakeClock("2026-11-25T10:00:00Z");
const gate = new Gate(
  {
    approvers: { treasury: { channel: "pager", timeout: "4h" } }, // on_timeout defaults to deny
    rules: { wires: { ask: "send_wire", approver: "treasury", reason: "Wires need treasury" } },
  },
  { channels: [pager], clock },
);

const sendWire = gate.tool({
  name: "send_wire",
  input_schema: {
    type: "object",
    properties: { to: { type: "string" }, amount: { type: "number" } },
    required: ["to", "amount"],
  },
  execute: async ({ to, amount }) => `Sent $${amount} to ${to}`,
});
// #endregion

// #region wait
const call = sendWire({ to: "ACME-001", amount: 25_000 }); // waits on the clock, not on a timer
await until(() => clock.pending > 0); // the gate is asleep until the deadline
clock.advance(FOUR_HOURS);

const refused = await call.catch((e: unknown) => e);
assert.ok(refused instanceof ActionDenied);
console.log(`wire ${refused.status}: ${refused.message}`); // wire expired: The approval request expired
// #endregion
assert.equal(refused.status, "expired");
const expired = await gate.get(pages[0]?.approval_id as string);
assert.equal(expired?.status, "expired");

// #region suspend
const action = { tool: "send_wire", args: { to: "ACME-002", amount: 9_000 }, call_id: "call_2" };
const auth = await gate.authorize(action, { wait: false }); // returns "pending" at once
const id = auth.approval?.id as string;

clock.advance(FOUR_HOURS); // nobody answered
const swept = await gate.sweep(); // optional: expiry is also applied lazily on every read

const late = await gate.respond(id, approve({ by: "pager:kim" })); // too late: "conflict", already expired
const retry = await gate.authorize(action, { wait: false }); // status "expired", never runs
// #endregion
assert.equal(auth.status, "pending");
assert.equal(swept, 1);
assert.equal((await gate.get(id))?.status, "expired");
assert.equal(late.status, "conflict");
assert.equal("approval" in late && late.approval.status, "expired");
assert.equal(retry.status, "expired");
assert.equal(retry.granted, false);

console.log("approval-expires: ok");

async function until(cond: () => boolean): Promise<void> {
  for (let i = 0; i < 1000 && !cond(); i++) await new Promise((r) => setImmediate(r));
  assert.ok(cond(), "condition never became true");
}
