import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { Policy } from "../src/policy/policy.js";
import type { ReceiptStore } from "../src/store/types.js";
import { inbox, testGate } from "./helpers.js";

const policy = (edits: boolean | "redacted") => ({
  rules: { large: { ask: "issue_refund", when: { args: { amount: { gt: 50 } } }, edits } },
});
const action = { tool: "issue_refund", args: { amount: 900, card: "4111111111111111" }, call_id: "c1" };
const mask = (args: unknown) => ({ ...(args as object), card: "****" });

describe("redacted requests and edits (Console H6)", () => {
  it("edits over redacted args are refused (hitl.edits_redacted), recorded, and the approval stays open", async () => {
    const ch = inbox();
    const { gate, store } = testGate(policy(true), { channels: [ch], redact: mask, receipts: true });
    const p = await gate.authorize(action, { wait: false });
    expect(p.approval).toMatchObject({ redacted: true, edits: false });
    expect(ch.requests[0]).toMatchObject({ redacted: true, edits: false, args: { card: "****" } });
    const r = await gate.respond(
      p.approval?.id as string,
      approve({ by: "inbox:dana", edited_args: { amount: 40, card: "****" } }),
    );
    expect(r).toMatchObject({ status: "rejected", code: "hitl.edits_redacted" });
    expect((await gate.get(p.approval?.id as string))?.status).toBe("pending");
    const codes: unknown[] = [];
    for await (const x of (store.receipts as ReceiptStore).read()) codes.push(x.code);
    expect(codes).toContain("hitl.edits_redacted");
    // A plain approve still works.
    expect((await gate.respond(p.approval?.id as string, approve({ by: "inbox:dana" }))).status).toBe("accepted");
  });

  it("edits: redacted opts in; a redact hook that changes nothing is not redacted", async () => {
    const ch = inbox();
    const { gate } = testGate(policy("redacted"), { channels: [ch], redact: mask });
    const p = await gate.authorize(action, { wait: false });
    expect(p.approval).toMatchObject({ redacted: true, edits: true });
    const r = await gate.respond(
      p.approval?.id as string,
      approve({ by: "inbox:dana", edited_args: { amount: 40, card: "4111111111111111" } }),
    );
    expect(r.status).toBe("accepted");
    expect((await gate.evaluate(action)).toJSON()).toMatchObject({ edits: true, edits_redacted: true });

    const same = testGate(policy(true), { channels: [inbox()], redact: (a) => a });
    const q = await same.gate.authorize(action, { wait: false });
    expect(q.approval).toMatchObject({ redacted: false, edits: true });
    expect("edits_redacted" in (await same.gate.evaluate(action)).toJSON()).toBe(false);
  });

  it("a throwing redact hook withholds the args and counts as redacted", async () => {
    const ch = inbox();
    const { gate } = testGate(policy(true), {
      channels: [ch],
      redact: () => {
        throw new Error("boom");
      },
    });
    const p = await gate.authorize(action, { wait: false });
    expect(p.approval).toMatchObject({ redacted: true, edits: false, action: { args: "[redacted]" } });
  });

  it("edits must be true, false or redacted", () => {
    expect(() => Policy.fromObject(policy("sometimes" as never))).toThrow(/true, false or redacted/);
    expect(Policy.fromObject(policy("redacted")).rules[0]).toMatchObject({ edits: true, editsRedacted: true });
  });
});
