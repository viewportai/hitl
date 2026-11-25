import { describe, expect, it } from "vitest";
import { operatorActionEntry, ReceiptLog, verifyReceipts } from "../src/receipts/chain.js";
import { MemoryStore } from "../src/store/memory.js";
import type { ReceiptStore } from "../src/store/types.js";

describe("operator_action receipts (Console H1)", () => {
  it("share the chain with gate entries, go on the tenant's chain, and verify", async () => {
    const receipts = new MemoryStore().receipts as ReceiptStore;
    const log = new ReceiptLog(receipts);
    const a = await log.operatorAction({ action: "source.add", target: "hsrc_1", by: "console:dana" });
    expect(a).toMatchObject({ kind: "operator_action", action: "source.add", target: "hsrc_1", seq: 1 });
    await log.append({ kind: "checkpoint" });
    const t = await log.operatorAction({
      action: "answer_undelivered",
      by: "console:dana",
      tenant: "acme",
      approval_id: "apr_9",
      code: "console.source_unreachable",
    });
    expect(t.seq).toBe(1);
    const all = async (chain: string | null) => {
      const out = [];
      for await (const r of receipts.read({ chain })) out.push(r);
      return out;
    };
    expect(await verifyReceipts(await all(null))).toMatchObject({ ok: true, count: 2 });
    expect(await verifyReceipts(await all("acme"))).toMatchObject({ ok: true, count: 1 });
  });

  it("refuses entries without action or by, a non-string target, an empty tenant or a reserved key", () => {
    const bad = [
      { action: "", by: "x" },
      { action: "x", by: "" },
      { action: "x", by: "y", target: 3 },
      { action: "x", by: "y", tenant: "" },
      { action: "x", by: "y", seq: 9 },
      { action: "x", by: "y", kind: "decision" },
      null,
    ];
    for (const b of bad) expect(() => operatorActionEntry(b as never)).toThrow(/operator_action/);
  });
});
