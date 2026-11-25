import { describe, expect, it } from "vitest";
import { approve, auto, deny } from "../src/approvers/index.js";
import { ActionDenied, ApprovalPending, HitlError } from "../src/errors.js";
import { inbox, testGate } from "./helpers.js";

const refunds = {
  approvers: { finance: { channel: "inbox", timeout: "4h" } },
  rules: {
    refunds: { allow: "issue_refund" },
    "large-refunds": {
      ask: "issue_refund",
      when: { args: { amount: { gt: 50 } } },
      approver: "finance",
      reason: "Refunds over $50 need finance",
      edits: true,
    },
    "no-deletes": { deny: "delete_*", reason: "Never delete" },
  },
};

describe("Gate.authorize", () => {
  it("allows, denies and defaults to deny", async () => {
    const { gate } = testGate(refunds);
    const a = await gate.authorize({ tool: "issue_refund", args: { amount: 20 } });
    expect(a.status).toBe("allowed");
    expect(a.granted).toBe(true);
    const d = await gate.authorize({ tool: "delete_user", args: {} });
    expect(d.status).toBe("denied");
    expect(d.message).toBe("Never delete");
    expect(() => d.raiseForStatus()).toThrow(ActionDenied);
    const u = await gate.authorize({ tool: "unknown" });
    expect(u.status).toBe("denied");
  });

  it("suspends, then a channel answer approves and consume runs once", async () => {
    const ch = inbox();
    const { gate } = testGate(refunds, { channels: [ch] });
    const action = { tool: "issue_refund", args: { amount: 900 }, call_id: "c1" };
    const p = await gate.authorize(action, { wait: false });
    expect(p.status).toBe("pending");
    expect(() => p.raiseForStatus()).toThrow(ApprovalPending);
    expect(ch.requests).toHaveLength(1);
    const again = await gate.authorize(action, { wait: false });
    expect(again.approval?.id).toBe(p.approval?.id);
    expect(ch.requests).toHaveLength(1);
    const id = p.approval?.id as string;
    const r = await gate.respond(id, approve({ by: "inbox:dana" }));
    expect(r.status).toBe("accepted");
    expect(ch.updates).toEqual([`${id}:approved`]);
    const ok = await gate.authorize(action, { wait: false });
    expect(ok.status).toBe("approved");
    expect(ok.consumed).toBe(true);
    const replay = await gate.authorize(action, { wait: false });
    expect(replay.status).toBe("denied");
    expect(replay.code).toBe("hitl.already_used");
  });

  it("waits in process for a code approver", async () => {
    const { gate } = testGate(refunds, { approvers: { finance: auto(async () => approve()) } });
    const a = await gate.authorize({ tool: "issue_refund", args: { amount: 900 } });
    expect(a.status).toBe("approved");
    expect(a.approval?.decided_by).toBe("auto:finance");
    const { gate: g2 } = testGate(refunds, { approvers: { finance: auto(() => deny({ message: "nope" })) } });
    const d = await g2.authorize({ tool: "issue_refund", args: { amount: 900 } });
    expect(d.status).toBe("denied");
    expect(d.message).toBe("nope");
  });

  it("fails closed without an approver", async () => {
    const { gate } = testGate(refunds);
    const a = await gate.authorize({ tool: "issue_refund", args: { amount: 900 } });
    expect(a.status).toBe("denied");
    expect(a.code).toBe("hitl.no_approver");
  });

  it("requires a key in suspend mode without a call id", async () => {
    const { gate } = testGate(refunds);
    await expect(gate.authorize({ tool: "issue_refund", args: { amount: 900 } }, { wait: false })).rejects.toThrow(
      HitlError,
    );
  });
});
