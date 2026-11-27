// A sales lead edits a discount the agent proposed and says "always allow discounts in this thread". The edit is
// re-checked by policy, the grant turns the next ask into an allow, and no grant can open a deny rule.
import assert from "node:assert/strict";
import { type ApprovalRequest, approve, type Channel, Gate } from "@viewportai/hitl";
import { FakeClock } from "@viewportai/hitl/testing";

const inbox: ApprovalRequest[] = [];
const salesInbox: Channel = {
  name: "sales-inbox",
  async deliver(request) {
    inbox.push(request);
    return {};
  },
};

// #region policy
const gate = new Gate(
  {
    approvers: { sales: { channel: "sales-inbox", members: ["sales:ana"] } },
    rules: {
      discounts: { allow: "apply_discount" },
      "big-discounts": {
        ask: "apply_discount",
        when: { args: { percent: { gt: 10 } } },
        approver: "sales",
        edits: true, // approvers may change the args; policy re-checks them
        reason: "Discounts over 10% need sales",
      },
      "no-deep-discounts": {
        deny: "apply_discount",
        when: { args: { percent: { gt: 50 } } },
        reason: "Never more than 50% off",
      },
    },
  },
  { channels: [salesInbox], clock: new FakeClock("2026-11-25T10:00:00Z") },
);
// #endregion

const applied: unknown[] = [];
const applyDiscount = async (args: unknown) => applied.push(args);
const discount = (percent: number, callId: string, threadId = "t-42") => ({
  tool: "apply_discount",
  args: { order_id: "A-7", percent },
  call_id: callId,
  context: { thread_id: threadId },
});

// #region edit
const first = await gate.authorize(discount(40, "call_1"), { wait: false }); // "pending"
const ticket = inbox.at(-1) as ApprovalRequest;

await gate.respond(
  ticket.approval_id,
  approve({ by: "sales:ana", digest: ticket.digest, edited_args: { order_id: "A-7", percent: 25 } }),
);

const run = await gate.authorize(discount(40, "call_1"), { wait: false }); // "approved"
await applyDiscount(run.args); // { order_id: "A-7", percent: 25 }: the edited args, never the proposed ones
await run.succeeded();
// #endregion
assert.equal(first.status, "pending");
assert.equal(run.status, "approved");
assert.deepEqual(applied, [{ order_id: "A-7", percent: 25 }]);

// #region remember
const second = await gate.authorize(discount(15, "call_2"), { wait: false }); // "pending" again
await gate.respond(
  second.approval?.id as string,
  approve({ by: "sales:ana", remember: { scope: "thread", match: "tool" } }), // always allow in this thread
);
const ran = await gate.authorize(discount(15, "call_2"), { wait: false }); // granted: runs
// #endregion
assert.equal(second.status, "pending");
assert.equal(ran.granted, true);
assert.equal(inbox.length, 2);

// #region grant
const next = await gate.authorize(discount(30, "call_3"), { wait: false });
console.log(`30% in thread t-42: ${next.status} by ${next.decision.rules[0]?.slice(0, 6)}...`); // 30% in thread t-42: allowed by grant:...

const deep = await gate.authorize(discount(60, "call_4"), { wait: false });
console.log(`60%: ${deep.status}, ${deep.message}`); // 60%: denied, Never more than 50% off

const elsewhere = await gate.authorize(discount(30, "call_5", "t-99"), { wait: false });
console.log(`30% in thread t-99: ${elsewhere.status}`); // 30% in thread t-99: pending
// #endregion
assert.equal(next.status, "allowed");
assert.match(next.decision.rules[0] ?? "", /^grant:/);
assert.deepEqual([deep.status, deep.message], ["denied", "Never more than 50% off"]);
assert.equal(elsewhere.status, "pending");
assert.equal(inbox.length, 3, "only the other thread reached sales again");

// #region edit-escapes
const third = await gate.authorize(discount(20, "call_6", "t-7"), { wait: false });
const result = await gate.respond(
  third.approval?.id as string,
  approve({ by: "sales:ana", edited_args: { order_id: "A-7", percent: 80 } }), // an edit the policy denies
);
console.log(`edit to 80%: review ${result.status}, approval ${"approval" in result && result.approval.status}`);
// edit to 80%: review accepted, approval denied
// #endregion
assert.equal(result.status, "accepted");
assert.equal("approval" in result && result.approval.status, "denied");
const blocked = await gate.authorize(discount(20, "call_6", "t-7"), { wait: false });
assert.equal(blocked.granted, false);

// #region redeem
// An execution wrapper (what adapters install) redeems right before the side effect. It never creates an approval.
const fourth = await gate.authorize(discount(30, "call_7", "t-8"), { wait: false }); // "pending"
await gate.respond(
  fourth.approval?.id as string,
  approve({ by: "sales:ana", edited_args: { order_id: "A-7", percent: 20 } }),
);

const tampered = await gate.redeem(discount(45, "call_7", "t-8")); // args changed after approval
console.log(`tampered args: ${tampered.status} (${tampered.code})`); // tampered args: denied (hitl.not_approved)

const redeemed = await gate.redeem(discount(30, "call_7", "t-8")); // the call that was approved
console.log(`approved call: ${redeemed.status}, runs with ${JSON.stringify(redeemed.args)}`);
// approved call: approved, runs with {"order_id":"A-7","percent":20}
// #endregion
assert.deepEqual([tampered.status, tampered.code], ["denied", "hitl.not_approved"]);
assert.equal(redeemed.status, "approved");
assert.deepEqual(redeemed.args, { order_id: "A-7", percent: 20 });
const asked = inbox.length;
assert.equal((await gate.redeem(discount(45, "call_8", "t-8"))).code, "hitl.not_approved");
assert.equal(inbox.length, asked, "redeem never creates or delivers an approval");

console.log("grants-and-edits: ok");
