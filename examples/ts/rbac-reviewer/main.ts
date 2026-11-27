// Who may answer is your app's decision. The policy names a permission (`members: { permission }`), and the gate asks
// your reviewer for each answer. HITL keeps its own checks first: nobody approves an action taken on their own behalf.
// A reviewer that fails rejects the answer. The approval shows up in the agent's trace as a `pending` event and then
// a terminal one, linked by approval_id.
import assert from "node:assert/strict";
import { type Event, trace } from "@viewportai/core";
import { type ApprovalRequest, approve, type Channel, Gate, PolicyError, type Reviewer } from "@viewportai/hitl";
import { FakeClock } from "@viewportai/hitl/testing";

const POLICY = `${import.meta.dirname}/policies/refunds.yaml`;
const requests: ApprovalRequest[] = [];
const desk: Channel = {
  name: "desk",
  async deliver(request) {
    requests.push(request);
    return {};
  },
};

// #region reviewer
// Your directory: who holds which permission. Reviewers answer through the desk channel as `desk:<user>`.
const PERMISSIONS: Record<string, string[]> = {
  "desk:dana": ["refunds.approve"],
  "desk:omar": [],
  "desk:sam": ["refunds.approve"],
};

const reviewer: Reviewer = async (approver, identity) => {
  if (identity === "desk:ghost") throw new Error("directory unavailable"); // fails closed: the answer is rejected
  return (PERMISSIONS[identity] ?? []).includes(approver.permission ?? "");
};

const gate = new Gate(POLICY, {
  channels: [desk],
  reviewer,
  identities: { "desk:sam": "person:sam", "user:sam": "person:sam" }, // one person, two ids
  clock: new FakeClock("2026-11-25T10:00:00Z"),
});
// #endregion

// #region answers
const action = {
  tool: "issue_refund",
  args: { order_id: "A-1002", amount: 900 },
  call_id: "call_1",
  actor: { id: "user:sam" }, // the agent acts for Sam
};
const { events } = await trace(async () => {
  const pending = await gate.authorize(action, { wait: false });
  const id = pending.approval?.id as string;

  const results = [
    await gate.respond(id, approve({ by: "desk:omar" })), // no permission
    await gate.respond(id, approve({ by: "desk:ghost" })), // the reviewer throws
    await gate.respond(id, approve({ by: "desk:sam" })), // has the permission, but it is Sam's own refund
    await gate.respond(id, approve({ by: "desk:dana" })), // has the permission
  ];
  assert.deepEqual(
    results.map((r) => ("code" in r ? `${r.status} ${r.code}` : r.status)),
    ["rejected hitl.not_a_member", "rejected hitl.not_a_member", "rejected hitl.self_approval", "accepted"],
  );

  const run = await gate.authorize(action, { wait: false }); // "approved"
  await run.succeeded();
});
// #endregion

// #region events
const approvals = events.filter((e: Event) => e.type === "approval") as unknown as {
  status: string;
  approval_id?: string;
  decision: string;
}[];
console.log(
  `approval events: ${approvals.map((e) => e.status).join(", ")}, one approval_id: ${new Set(approvals.map((e) => e.approval_id)).size === 1}`,
); // approval events: pending, approved, one approval_id: true
// #endregion
assert.deepEqual(
  approvals.map((e) => e.status),
  ["pending", "approved"],
);
assert.equal(approvals[0]?.approval_id, approvals[1]?.approval_id);
assert.ok(approvals.every((e) => e.decision === "ask"));
assert.equal(requests.length, 1);

// #region no-reviewer
// A permission with no reviewer configured is refused when the gate is built, never allowed at runtime.
try {
  new Gate(POLICY, { channels: [desk] });
  assert.fail("a permission without a reviewer must not load");
} catch (e) {
  assert.ok(e instanceof PolicyError);
  console.log(`permission without a reviewer: ${e.code}`); // permission without a reviewer: hitl.policy_invalid
}
// #endregion

console.log("rbac-reviewer: ok");
