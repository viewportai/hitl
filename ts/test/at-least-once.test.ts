import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import type { HitlError } from "../src/errors.js";
import { Gate } from "../src/gate.js";
import { type Receipt, ReceiptLog, verifyReceipts } from "../src/receipts/chain.js";
import { MemoryStore } from "../src/store/memory.js";
import type { Conflict, ReceiptStore } from "../src/store/types.js";
import { inbox, waitFor } from "./helpers.js";

const policy = { rules: { large: { ask: "issue_refund", when: { args: { amount: { gt: 50 } } } } }, default: "allow" };
const refund = (amount: number, call = "c1") => ({ tool: "issue_refund", args: { amount }, call_id: call });

describe("on_decided hooks are at-least-once", () => {
  it("a failing hook is retried with backoff on the injected clock, once per failure, until it succeeds", async () => {
    const clock = new FakeClock();
    const calls: string[] = [];
    let failures = 2;
    const gate = new Gate(policy, {
      clock,
      ids: new SequentialIds(),
      channels: [inbox()],
      onDecided: (a) => {
        calls.push(a.id);
        if (failures-- > 0) throw new Error("webhook down");
      },
    });
    const p = await gate.authorize(refund(900), { wait: false });
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:dana" }));
    expect(calls).toHaveLength(1);
    await waitFor(() => clock.pending > 0, "the first retry timer");
    clock.advance(999);
    expect(calls).toHaveLength(1);
    clock.advance(1);
    await waitFor(() => calls.length === 2, "the first retry");
    await waitFor(() => clock.pending > 0, "the second retry timer");
    clock.advance(2000);
    await waitFor(() => calls.length === 3, "the second retry");
    await gate.idle();
    expect(calls).toEqual(["apr_1", "apr_1", "apr_1"]);
  });

  it("gives up after the bounded attempts and reports hitl.hook_failed to onError; other hooks run once", async () => {
    const clock = new FakeClock();
    const errors: HitlError[] = [];
    let bad = 0;
    let good = 0;
    const gate = new Gate(policy, {
      clock,
      ids: new SequentialIds(),
      channels: [inbox()],
      hookRetry: { attempts: 3, backoff: "10s" },
      onError: (e) => errors.push(e),
    });
    gate.onDecided(() => {
      bad++;
      throw new Error("always");
    });
    gate.onDecided(() => {
      good++;
    });
    const p = await gate.authorize(refund(900), { wait: false });
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:dana" }));
    // Each failed attempt schedules the next on the clock; after the last one nothing is pending.
    while (bad < 3) {
      await waitFor(() => clock.pending > 0 || bad >= 3, "the next hook retry timer");
      clock.advance(60_000);
      await waitFor(() => clock.pending > 0 || bad >= 3 || errors.length > 0, "the retry to run");
    }
    await gate.idle();
    expect(bad).toBe(3);
    expect(good).toBe(1);
    expect(errors.map((e) => e.code)).toEqual(["hitl.hook_failed"]);
    expect(errors[0]?.details).toMatchObject({ approval_id: "apr_1", attempts: 3 });
  });
});

/** A receipt store whose append writes, then loses the acknowledgement (throws) `lose` times. */
function lostAcks(inner: ReceiptStore, lose: number, failBeforeWrite = 0): ReceiptStore & { appends: number } {
  const s = {
    appends: 0,
    async append(r: Receipt, head: string | null): Promise<Receipt | Conflict> {
      s.appends++;
      if (failBeforeWrite > 0) {
        failBeforeWrite--;
        throw new Error("connection refused");
      }
      const out = await inner.append(r, head);
      if (lose > 0) {
        lose--;
        throw new Error("connection reset after write");
      }
      return out;
    },
    head: () => inner.head(),
    read: (from?: number) => inner.read(from),
  };
  return s;
}

async function all(store: ReceiptStore): Promise<Receipt[]> {
  const out: Receipt[] = [];
  for await (const r of store.read()) out.push(r);
  return out;
}

describe("receipt append is idempotent by receipt id", () => {
  it("a retry after a lost acknowledgement finds the landed entry instead of appending a duplicate", async () => {
    const inner = new MemoryStore().receipts as ReceiptStore;
    const flaky = lostAcks(inner, 1);
    let n = 0;
    const log = new ReceiptLog(
      flaky,
      () => `rcp_${++n}`,
      () => "2026-11-25T10:00:00.000Z",
      { sleep: async () => {} },
    );
    const r = await log.append({ kind: "checkpoint" }, { attempts: 3 });
    expect(r.id).toBe("rcp_1");
    expect(flaky.appends).toBe(1);
    const entries = await all(inner);
    expect(entries.map((e) => e.id)).toEqual(["rcp_1"]);
    expect((await verifyReceipts(entries)).ok).toBe(true);
  });

  it("a single attempt whose ack was lost still succeeds (the entry is in the chain)", async () => {
    const inner = new MemoryStore().receipts as ReceiptStore;
    const log = new ReceiptLog(lostAcks(inner, 1));
    const r = await log.append({ kind: "checkpoint" });
    expect((await all(inner)).map((e) => e.id)).toEqual([r.id]);
  });

  it("a write that never landed is retried with the same id; exhausting attempts throws", async () => {
    const inner = new MemoryStore().receipts as ReceiptStore;
    const flaky = lostAcks(inner, 0, 1);
    const log = new ReceiptLog(flaky, undefined, undefined, { sleep: async () => {} });
    const r = await log.append({ kind: "checkpoint" }, { attempts: 2 });
    expect((await all(inner)).map((e) => e.id)).toEqual([r.id]);
    const down = new ReceiptLog(lostAcks(inner, 0, 5), undefined, undefined, { sleep: async () => {} });
    await expect(down.append({ kind: "checkpoint" }, { attempts: 2 })).rejects.toThrow("connection refused");
  });

  it("the gate writes exactly one executed receipt when the store loses acknowledgements", async () => {
    const clock = new FakeClock();
    const store = new MemoryStore();
    const inner = store.receipts as ReceiptStore;
    let armed = false;
    let lose = 0;
    const flaky: ReceiptStore = {
      async append(r, head) {
        const out = await inner.append(r, head);
        if (armed && r.kind === "executed" && lose++ < 2) throw new Error("ack lost");
        return out;
      },
      head: () => inner.head(),
      read: (from?: number) => inner.read(from),
    };
    const errors: HitlError[] = [];
    const gate = new Gate(policy, { clock, store, receipts: flaky, onError: (e) => errors.push(e) });
    const auth = await gate.authorize(refund(5));
    armed = true;
    await auth.succeeded();
    const entries = await all(inner);
    expect(entries.filter((e) => e.kind === "executed")).toHaveLength(1);
    expect((await verifyReceipts(entries)).ok).toBe(true);
    expect(errors).toEqual([]);
  });
});
