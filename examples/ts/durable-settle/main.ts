// Durable runtimes (DBOS, Temporal, LangGraph) run a step at least once and may recover it in another process. Here
// three "processes" (three gates on one SQLite file) send one invoice: the first consumes and crashes before the
// effect, the second recovers with the same execution key and crashes before settling, the third settles. The daily
// limit counts the invoice once and exactly one `executed` receipt is written. A consume nobody settles keeps counting
// (it may have run): sweep() records it unsettled after the reservation TTL.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Gate, verifyReceipts } from "@viewportai/hitl";
import { sqlite } from "@viewportai/hitl/sqlite";
import { FakeClock } from "@viewportai/hitl/testing";

const POLICY = join(import.meta.dirname, "policies/invoices.yaml");
const SCRATCH = mkdtempSync(join(tmpdir(), "hitl-durable-"));
process.on("exit", () => rmSync(SCRATCH, { recursive: true, force: true }));
const DB = join(SCRATCH, "hitl.sqlite");
const clock = new FakeClock("2026-11-25T10:00:00Z"); // time goes on across "processes"
const sent: string[] = [];

// #region process
/** One process: a fresh gate on the shared SQLite file, with receipts in the same file. */
// redactKey "store" keeps a development redaction key in the store; production sets VIEWPORT_REDACT_KEY.
const processStart = () => new Gate(POLICY, { store: sqlite(DB), receipts: true, clock, redactKey: "store" });

const invoice = { tool: "send_invoice", args: { invoice_id: "INV-7" }, call_id: "call_1" };
const key = "workflow-42:step-3"; // your runtime's stable step identity
// #endregion

// #region crash-before-effect
const first = await processStart().authorize(invoice, { executionKey: key });
console.log(`first process: ${first.status} under ${first.executionKey}`); // first process: allowed under workflow-42:step-3
// ...the process dies here, before the invoice goes out.
// #endregion
assert.equal(first.status, "allowed");

// #region recover
const second = await processStart().authorize(invoice, { executionKey: key }); // the step runs again
console.log(`second process: ${second.status}, re-entered: ${second.consumed}`); // second process: allowed, re-entered: true
sent.push("INV-7"); // the effect happens
// ...and this process dies before it can settle.
// #endregion
assert.equal(second.granted, true);
assert.equal(second.executionKey, key);

// #region settle
const third = processStart();
const settled = await third.settle(key, { ok: true }); // from any process that shares the store
const again = await third.settle(key, { ok: true }); // a retried settle is a no-op
console.log(`settled: ${settled.changed}, settled again: ${again.changed}`); // settled: true, settled again: false
// #endregion
assert.deepEqual([settled.changed, again.changed], [true, false]);
assert.deepEqual(sent, ["INV-7"]);

// #region mismatch
// The same key with different args is refused: a key names exactly one action.
const other = await processStart().authorize({ ...invoice, args: { invoice_id: "INV-8" } }, { executionKey: key });
console.log(`same key, other args: ${other.status} (${other.code})`); // same key, other args: denied (hitl.execution_key_mismatch)
// #endregion
assert.equal(other.code, "hitl.execution_key_mismatch");

// #region sweep
// A second invoice is consumed and its process vanishes for good: nobody ever settles it.
const orphan = await processStart().authorize(
  { tool: "send_invoice", args: { invoice_id: "INV-9" }, call_id: "call_2" },
  { executionKey: "workflow-43:step-1" },
);
clock.advance(16 * 60_000); // past the 15 minute reservation TTL
const swept = await processStart().sweep(); // counts it (it may have run) and records executed with hitl.unsettled
// #endregion
assert.equal(orphan.granted, true);
assert.ok(swept >= 1);

// Fail closed: INV-7 counted once and the orphan, which may have been sent, counts too, so the day is full.
const gate = processStart();
const over = await gate.authorize({ tool: "send_invoice", args: { invoice_id: "INV-10" }, call_id: "call_3" });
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
  ],
);
assert.equal((await verifyReceipts(receipts)).ok, true);

console.log("durable-settle: ok");
