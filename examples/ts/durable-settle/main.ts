// Durable runtimes (DBOS, Temporal, LangGraph) run a step at least once and may recover it in another process. Here
// three "processes" (three gates on one SQLite file) send one invoice: the first consumes and crashes before the
// effect, the second recovers with the same execution key and crashes before settling, the third settles. The daily
// limit counts the invoice once and exactly one `executed` receipt is written. A consume nobody settles is released
// by sweep() after the reservation TTL.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Gate, verifyReceipts } from "@viewportai/hitl";
import { sqlite } from "@viewportai/hitl/sqlite";
import { FakeClock } from "@viewportai/hitl/testing";

const POLICY = join(import.meta.dirname, "policies/invoices.yaml");
const DB = join(mkdtempSync(join(tmpdir(), "hitl-durable-")), "hitl.sqlite");
const clock = new FakeClock("2026-11-25T10:00:00Z"); // time goes on across "processes"
const sent: string[] = [];

// #region process
/** One process: a fresh gate on the shared SQLite file, with receipts in the same file. */
const processStart = () => new Gate(POLICY, { store: sqlite(DB), receipts: true, clock });

const invoice = { tool: "send_invoice", args: { invoice_id: "INV-7" }, call_id: "call_1" };
const key = "workflow-42:step-3"; // your runtime's stable step identity
// #endregion

// #region crash-before-effect
const first = await processStart().authorize(invoice, { executionKey: key });
console.log(first.status, first.executionKey); // allowed workflow-42:step-3
// ...the process dies here, before the invoice goes out.
// #endregion
assert.equal(first.status, "allowed");

// #region recover
const second = await processStart().authorize(invoice, { executionKey: key }); // the step runs again
console.log(second.status, second.consumed); // allowed true: the same grant, nothing reserved twice
sent.push("INV-7"); // the effect happens
// ...and this process dies before it can settle.
// #endregion
assert.equal(second.granted, true);
assert.equal(second.executionKey, key);

// #region settle
const third = processStart();
const settled = await third.settle(key, { ok: true }); // from any process that shares the store
const again = await third.settle(key, { ok: true }); // a retried settle is a no-op
console.log(settled.changed, again.changed); // true false
// #endregion
assert.deepEqual([settled.changed, again.changed], [true, false]);
assert.deepEqual(sent, ["INV-7"]);

// #region mismatch
// The same key with different args is refused: a key names exactly one action.
const other = await processStart().authorize({ ...invoice, args: { invoice_id: "INV-8" } }, { executionKey: key });
console.log(other.status, other.code); // denied hitl.execution_key_mismatch
// #endregion
assert.equal(other.code, "hitl.execution_key_mismatch");

// #region sweep
// A second invoice is consumed and its process vanishes for good: nobody ever settles it.
const orphan = await processStart().authorize(
  { tool: "send_invoice", args: { invoice_id: "INV-9" }, call_id: "call_2" },
  { executionKey: "workflow-43:step-1" },
);
clock.advance(16 * 60_000); // past the 15 minute reservation TTL
const released = await processStart().sweep(); // releases it and records executed with hitl.unsettled
// #endregion
assert.equal(orphan.granted, true);
assert.ok(released >= 1);

// Exactly-once accounting: INV-7 counted once and the orphan was released, so one more invoice fits today.
const gate = processStart();
const fits = await gate.authorize({ tool: "send_invoice", args: { invoice_id: "INV-10" }, call_id: "call_3" });
await fits.succeeded();
const over = await gate.authorize({ tool: "send_invoice", args: { invoice_id: "INV-11" }, call_id: "call_4" });
assert.equal(fits.status, "allowed");
assert.deepEqual([over.status, over.message], ["denied", "At most two invoices a day"]);

// One executed receipt per execution, the orphan marked unsettled, and the chain verifies.
const store = sqlite(DB);
const receipts = [];
for await (const r of store.receipts?.read() ?? []) receipts.push(r);
const executed = receipts.filter((r) => r.kind === "executed");
assert.deepEqual(
  executed.map((r) => [r.execution_key, r.ok, r.error_type ?? null]),
  [
    ["workflow-42:step-3", true, null],
    ["workflow-43:step-1", false, "hitl.unsettled"],
    [fits.executionKey, true, null],
  ],
);
assert.equal((await verifyReceipts(receipts)).ok, true);

console.log("durable-settle: ok");
