import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { inbox, testGate } from "./helpers.js";

const policy = {
  approvers: { support: { channel: "inbox" }, finance: { channel: "inbox", quorum: 2 } },
  rules: {
    refunds: { ask: "issue_refund", approver: "support" },
    "big-refunds": { ask: "issue_refund", approver: "finance", when: { args: { amount: { gt: 10000 } } } },
    wires: { ask: "wire", approver: "support", grants: false },
  },
};
const refund = (amount: number, call: string) => ({
  tool: "issue_refund",
  args: { amount },
  call_id: call,
  context: { session_id: "s1" },
});
const remember = { scope: "session", match: "tool" } as const;

describe("H1: a grant never escalates across rules or approvers", () => {
  it("support's tool grant does not allow the $100,000 finance quorum-2 refund", async () => {
    const ch = inbox();
    const { gate } = testGate(policy, { channels: [ch] });
    const p = await gate.authorize(refund(50, "c1"), { wait: false });
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:sam", remember }));
    expect((await gate.authorize(refund(60, "c2"), { wait: false })).status).toBe("allowed");
    const big = await gate.authorize(refund(100_000, "c3"), { wait: false });
    expect(big.status).toBe("pending");
    expect(big.approval?.requirements.map((r) => r.approver)).toEqual(["support", "finance"]);
  });

  it("a rule with grants: false is never remembered", async () => {
    const { gate } = testGate(policy, { channels: [inbox()] });
    const action = { tool: "wire", args: {}, call_id: "w1", context: { session_id: "s1" } };
    const p = await gate.authorize(action, { wait: false });
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:sam", remember }));
    expect(await gate.grants.list(action)).toEqual([]);
    expect((await gate.authorize({ ...action, call_id: "w2" }, { wait: false })).status).toBe("pending");
  });
});
