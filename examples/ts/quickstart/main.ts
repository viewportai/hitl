// The 30-second quickstart: a policy file, a gated tool, two calls. Small refunds run; a large one asks you in the
// terminal first. With no terminal to ask (CI, `make examples`), the ask fails closed: denied, `hitl.no_approver`.
import assert from "node:assert/strict";
import type { Authorization } from "@viewportai/hitl";
import { fakeApprovals } from "@viewportai/hitl/testing";

process.chdir(import.meta.dirname); // policies/ sits next to this file

// #region quickstart
import { ActionDenied, Gate } from "@viewportai/hitl";

const gate = new Gate("policies/refunds.yaml");

const issueRefund = gate.tool({
  name: "issue_refund",
  input_schema: {
    type: "object",
    properties: { order_id: { type: "string" }, amount: { type: "number" } },
    required: ["order_id", "amount"],
  },
  execute: async ({ order_id, amount }) => `Refunded $${amount} on ${order_id}`,
});

console.log(await issueRefund({ order_id: "A-1001", amount: 20 })); // policy allows it: runs now
// #endregion

// #region ask
try {
  console.log(await issueRefund({ order_id: "A-1002", amount: 900 })); // asks you in the terminal first
} catch (e) {
  if (!(e instanceof ActionDenied)) throw e;
  console.log(e.status, e.message); // your "no", or no terminal to ask: denied
}
// #endregion

if (!process.stdin.isTTY) {
  // No terminal and no channel: the same call is denied with hitl.no_approver, every time.
  await assert.rejects(issueRefund({ order_id: "A-1002", amount: 900 }), (e: unknown) => {
    assert.ok(e instanceof ActionDenied);
    assert.equal(e.status, "denied");
    assert.equal((e.authorization as Authorization).code, "hitl.no_approver");
    return true;
  });
}

assert.equal(await issueRefund({ order_id: "A-1001", amount: 20 }), "Refunded $20 on A-1001");

// #region test
await fakeApprovals.run({ answer: "approve" }, async (approvals) => {
  assert.equal(await issueRefund({ order_id: "A-1002", amount: 900 }), "Refunded $900 on A-1002");
  assert.ok(approvals.asked("issue_refund", { args: { amount: { gt: 50 } } }).passed);
});
// #endregion

console.log("quickstart: ok");
