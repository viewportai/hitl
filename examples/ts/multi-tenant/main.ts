// One worker serves two tenants. Each tenant has its own policy (resolved per call), its own approvers, and its own
// receipt chain in the shared store, so tenants never serialize on one chain head and each chain verifies alone.
// A read-only view of the store (what a dashboard opens) filters by tenant in the query.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type ApprovalRequest, approve, type Channel, Gate, type Receipt, verifyReceipts } from "@viewportai/hitl";
import { sqlite } from "@viewportai/hitl/sqlite";
import { FakeClock } from "@viewportai/hitl/testing";

const SCRATCH = mkdtempSync(join(tmpdir(), "hitl-tenants-"));
process.on("exit", () => rmSync(SCRATCH, { recursive: true, force: true }));
const DB = join(SCRATCH, "hitl.sqlite");
const requests: ApprovalRequest[] = [];
const desk: Channel = {
  name: "desk",
  async deliver(request) {
    requests.push(request);
    return {};
  },
};

// #region gate
// The tenant names a file, so accept only a safe name: never "../other" or an absolute path. A resolver that throws
// denies that tenant (hitl.policy_unavailable).
const tenantPolicy = (tenant: string | null): string => {
  if (tenant === null || !/^[a-z0-9_-]+$/.test(tenant)) throw new Error(`unknown tenant ${JSON.stringify(tenant)}`);
  return join(import.meta.dirname, "policies", `${tenant}.yaml`);
};

const gate = new Gate({
  // One policy per tenant, resolved per call and cached by content. A tenant whose policy cannot be resolved is
  // denied (hitl.policy_unavailable); the others are unaffected.
  policyResolver: tenantPolicy,
  store: sqlite(DB),
  redactKey: "store", // development only: production sets VIEWPORT_REDACT_KEY from a secret manager
  receipts: true, // one hash chain per tenant, in the store
  channels: [desk],
  clock: new FakeClock("2026-11-25T10:00:00Z"),
});
// #endregion

const refund = (tenant: string, amount: number, callId: string) => ({
  tool: "issue_refund",
  args: { order_id: "A-1", amount },
  call_id: callId,
  tenant,
});

// #region tenants
const acmeSmall = await gate.authorize(refund("acme", 20, "a1")); // allowed by Acme's policy
const acmeLarge = await gate.authorize(refund("acme", 900, "a2"), { wait: false }); // pending: Acme finance
const globex = await gate.authorize(refund("globex", 20, "g1")); // denied by Globex's policy

console.log(`acme $20: ${acmeSmall.status}, acme $900: ${acmeLarge.status}, globex $20: ${globex.status}`);
// acme $20: allowed, acme $900: pending, globex $20: denied
console.log(`request for tenant: ${requests[0]?.tenant}`); // request for tenant: acme
// #endregion
assert.deepEqual([acmeSmall.status, acmeLarge.status, globex.status], ["allowed", "pending", "denied"]);
assert.equal(globex.message, "Globex refunds go through billing, not the agent");
await acmeSmall.succeeded();

// Membership comes from the approval's own tenant policy.
const id = acmeLarge.approval?.id as string;
assert.equal((await gate.respond(id, approve({ by: "desk:globex-eve" }))).status, "rejected");
assert.equal((await gate.respond(id, approve({ by: "desk:acme-dana" }))).status, "accepted");
const run = await gate.authorize(refund("acme", 900, "a2"), { wait: false });
assert.equal(run.status, "approved");
await run.succeeded();

// #region chains
// A dashboard opens the same file read-only: no migrations, no writes, tenant filters in the query.
const view = sqlite(DB, { readonly: true });
console.log(`chains: ${(await view.receipts?.chains?.())?.join(", ")}`); // chains: acme, globex

for (const tenant of ["acme", "globex"]) {
  const chain: Receipt[] = [];
  for await (const r of view.receipts?.read({ chain: tenant }) ?? []) chain.push(r);
  const result = await verifyReceipts(chain); // each chain verifies alone
  console.log(`${tenant} chain: ${chain.length} entries, verified: ${result.ok}`); // acme chain: 10 entries, verified: true
}
// #endregion
assert.deepEqual(await view.receipts?.chains?.(), ["acme", "globex"]);
const acmeChain: Receipt[] = [];
for await (const r of view.receipts?.read({ chain: "acme" }) ?? []) acmeChain.push(r);
assert.ok(acmeChain.every((r) => r.tenant === "acme"));
assert.equal((await view.list({ tenant: ["globex"] })).items.length, 0, "globex has no approvals");
assert.equal((await view.list({ tenant: ["acme"] })).items.length, 1);

// The CLI verifies one tenant's chain: `receipts verify <store> --chain <tenant>`.
const bin = createRequire(import.meta.url)
  .resolve("@viewportai/hitl/package.json")
  .replace(/package\.json$/, "dist/bin.js");
for (const tenant of ["acme", "globex"]) {
  execFileSync(process.execPath, [bin, "receipts", "verify", DB, "--chain", tenant], { stdio: "pipe" });
}

const unsafeTenant = await gate.authorize(refund("../acme", 20, "x1")); // an unsafe tenant name never reaches the filesystem
assert.deepEqual([unsafeTenant.status, unsafeTenant.code], ["denied", "hitl.policy_unavailable"]);

console.log("multi-tenant: ok");
