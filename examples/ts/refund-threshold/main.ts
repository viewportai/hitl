// Refunds over $50 need a human. The agent's call waits while a person on the support desk approves it through
// gate.respond, then every step is checked in the hash-chained receipts file, in code and with the CLI.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type ApprovalRequest,
  approve,
  type Channel,
  FileReceipts,
  Gate,
  ReceiptLog,
  verifyReceipts,
} from "@viewportai/hitl";
import { FakeClock } from "@viewportai/hitl/testing";

const POLICY = join(import.meta.dirname, "policies/refunds.yaml");
const SCRATCH = mkdtempSync(join(tmpdir(), "hitl-refunds-"));
const RECEIPTS = join(SCRATCH, "receipts.jsonl");
// KEEP_RECEIPTS=1 keeps the file to try the CLI on it.
if (!process.env.KEEP_RECEIPTS) process.on("exit", () => rmSync(SCRATCH, { recursive: true, force: true }));

// #region desk
// Your own channel: every approval request becomes a ticket on the support desk.
const tickets: ApprovalRequest[] = [];
const supportDesk: Channel = {
  name: "support-desk",
  async deliver(request) {
    tickets.push(request);
    return { ref: `ticket-${tickets.length}` };
  },
};
// #endregion

// #region gate
const gate = new Gate(POLICY, {
  channels: [supportDesk],
  receipts: RECEIPTS, // hash-chained JSONL audit log
  clock: new FakeClock("2026-11-25T10:00:00Z"),
});

const issueRefund = gate.tool({
  name: "issue_refund",
  description: "Refund an order",
  input_schema: {
    type: "object",
    properties: { order_id: { type: "string" }, amount: { type: "number" } },
    required: ["order_id", "amount"],
  },
  execute: async ({ order_id, amount }) => `Refunded $${amount} on ${order_id}`,
});
// #endregion

// #region small
const small = await issueRefund({ order_id: "A-1001", amount: 20 }); // policy allows it: runs now
// #endregion
assert.equal(small, "Refunded $20 on A-1001");
assert.equal(tickets.length, 0, "a $20 refund never reaches a human");

// #region large
const pending = issueRefund({ order_id: "A-1002", amount: 900 }); // waits for the desk

const ticket = await nextTicket(); // { approval_id, tool, args, reason, digest, ... }
await gate.respond(ticket.approval_id, approve({ by: "desk:dana", digest: ticket.digest }));

const large = await pending;
// #endregion
assert.equal(ticket.reason, "Refunds over $50 need a human");
assert.deepEqual(ticket.args, { order_id: "A-1002", amount: 900 });
assert.equal(large, "Refunded $900 on A-1002");
const approval = await gate.get(ticket.approval_id);
assert.equal(approval?.status, "approved");
assert.equal(approval?.decided_by, "desk:dana");
assert.ok(approval?.consumed_at, "the approval was used exactly once");

// #region operator
// Things people do outside the gate go on the same chain: here a lead flags the refunded order for a follow-up.
const audit = new ReceiptLog(new FileReceipts(RECEIPTS));
await audit.operatorAction({ action: "order.flagged", target: "A-1002", by: "desk:omar" });
// #endregion

// #region verify
const result = await verifyReceipts(new FileReceipts(RECEIPTS).read());
console.log(`receipts verified: ${result.ok}, ${result.count} entries`); // receipts verified: true, 9 entries
// #endregion
assert.deepEqual([result.ok, result.count], [true, 9]);
const kinds = readFileSync(RECEIPTS, "utf8")
  .trim()
  .split("\n")
  .map((line) => JSON.parse(line).kind as string);
assert.deepEqual(kinds, [
  ...["decision", "executed"], // $20: allowed by policy, then run
  ...["decision", "approval_requested", "approval_response", "approval_decided"], // $900: asked, answered
  ...["decision", "executed"], // re-checked at consume, then run
  "operator_action", // the lead's flag
]);

// The CLI checks the same file: exit 0 when the chain is intact.
const bin = createRequire(import.meta.url)
  .resolve("@viewportai/hitl/package.json")
  .replace(/package\.json$/, "dist/bin.js");
const cli = (file: string) => {
  try {
    return {
      code: 0,
      out: execFileSync(process.execPath, [bin, "receipts", "verify", file], { encoding: "utf8", stdio: "pipe" }),
    };
  } catch (e) {
    const err = e as { status: number; stderr: string };
    return { code: err.status, out: err.stderr };
  }
};
assert.equal(cli(RECEIPTS).code, 0);

console.log(`receipts written to ${RECEIPTS}`);

// Rewrite history in a copy (someone else approved the $900 refund) and both checks fail on it.
const forged = join(SCRATCH, "tampered.jsonl");
writeFileSync(forged, readFileSync(RECEIPTS, "utf8").replace('"by":"desk:dana"', '"by":"desk:omar"'));
assert.equal((await verifyReceipts(new FileReceipts(forged).read())).ok, false);
const tampered = cli(forged);
assert.equal(tampered.code, 1);
assert.match(tampered.out, /BROKEN at seq/);

console.log("refund-threshold: ok");

async function nextTicket(): Promise<ApprovalRequest> {
  for (let i = 0; i < 1000; i++) {
    const t = tickets.shift();
    if (t) return t;
    await new Promise((r) => setImmediate(r));
  }
  throw new Error("no approval request reached the support desk");
}
