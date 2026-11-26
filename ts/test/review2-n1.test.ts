import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { Gate } from "../src/gate.js";
import { MemoryStore } from "../src/store/memory.js";
import { inbox, testGate } from "./helpers.js";

const actor = { id: "user:42" };
const remember = { scope: "actor", match: "tool" } as const;

describe("N1: a remember covers only the rememberer's own quorum-1 requirement", () => {
  it("support remembers, finance approves: the next finance-requiring call still asks", async () => {
    const { gate } = testGate(
      {
        approvers: {
          support: { channel: "inbox", members: ["inbox:sam"] },
          finance: { channel: "inbox", members: ["inbox:fay"] },
        },
        rules: { big: { ask: "issue_refund", approver: ["support", "finance"] } },
      },
      { channels: [inbox()] },
    );
    const p = await gate.authorize(
      { tool: "issue_refund", args: { amount: 6000 }, call_id: "c1", actor },
      { wait: false },
    );
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:sam", remember }));
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:fay" }));
    const [grant] = await gate.grants.list({ tool: "issue_refund", actor });
    expect(grant?.requirements).toEqual([{ rule: "big", approver: "support", quorum: 1 }]);
    const next = await gate.authorize(
      { tool: "issue_refund", args: { amount: 900000 }, call_id: "c2", actor },
      { wait: false },
    );
    expect(next.status).toBe("pending");
  });

  it("a quorum-2 remember creates no grant", async () => {
    const { gate } = testGate(
      {
        approvers: { board: { channel: "inbox", members: ["inbox:b1", "inbox:b2"], quorum: 2 } },
        rules: { w: { ask: "wire", approver: "board" } },
      },
      { channels: [inbox()] },
    );
    const p = await gate.authorize({ tool: "wire", args: { usd: 10 }, call_id: "c1", actor }, { wait: false });
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:b1", remember }));
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:b2" }));
    expect(await gate.grants.list({ tool: "wire", actor })).toEqual([]);
    expect((await gate.authorize({ tool: "wire", call_id: "c2", actor }, { wait: false })).status).toBe("pending");
  });

  it("a quorum raised after the grant makes it stop applying", async () => {
    const mk = (q: number) => ({
      approvers: { board: { channel: "inbox", members: ["inbox:b1", "inbox:b2"], quorum: q } },
      rules: { w: { ask: "wire", approver: "board" } },
    });
    const store = new MemoryStore();
    const g1 = new Gate(mk(1), { store, channels: [inbox()] });
    const p = await g1.authorize({ tool: "wire", args: { usd: 1 }, call_id: "c1", actor }, { wait: false });
    await g1.respond(p.approval?.id as string, approve({ by: "inbox:b1", remember }));
    expect((await g1.authorize({ tool: "wire", call_id: "c2", actor }, { wait: false })).status).toBe("allowed");
    const g2 = new Gate(mk(2), { store, channels: [inbox()] });
    expect((await g2.authorize({ tool: "wire", call_id: "c3", actor }, { wait: false })).status).toBe("pending");
  });
});
