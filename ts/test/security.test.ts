import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Event } from "@viewportai/core";
import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { approve, auto, deny } from "../src/approvers/index.js";
import { PolicyError } from "../src/errors.js";
import { Gate } from "../src/gate.js";
import { MemoryStore } from "../src/store/memory.js";
import type { HitlStore, ReceiptStore } from "../src/store/types.js";
import { inbox, testGate } from "./helpers.js";

const D = (c: string) => `sha256:${c.repeat(64)}`;
const policy = {
  approvers: {
    finance: { channel: "inbox", members: ["inbox:dana", "inbox:bob"] },
    security: { channel: "inbox", members: ["inbox:sec"] },
  },
  rules: {
    refunds: { allow: "issue_refund" },
    large: {
      ask: "issue_refund",
      when: { args: { amount: { gt: 50 } } },
      approver: "finance",
      reason: "Big",
      edits: true,
    },
    huge: { ask: "issue_refund", when: { args: { amount: { gt: 1000 } } }, approver: "security" },
    insane: { deny: "issue_refund", when: { args: { amount: { gt: 100000 } } }, reason: "Never" },
  },
};
const refund = (amount: number, call = "c1") => ({
  tool: "issue_refund",
  args: { amount },
  call_id: call,
  actor: { id: "user:42" },
  context: { session_id: "s1" },
});

async function approved(gate: Gate, amount = 900, call = "c1") {
  const p = await gate.authorize(refund(amount, call), { wait: false });
  const id = p.approval?.id as string;
  expect((await gate.respond(id, approve({ by: "inbox:dana" }))).status).toBe("accepted");
  return id;
}

describe("binding to the exact action", () => {
  it("different args are a different approval; an approval never runs other args", async () => {
    const { gate } = testGate(policy, { channels: [inbox()] });
    await approved(gate, 900);
    const other = await gate.authorize(refund(901), { wait: false });
    expect(other.status).toBe("pending");
    const same = await gate.authorize(refund(900), { wait: false });
    expect(same.status).toBe("approved");
    expect(same.args).toEqual({ amount: 900 });
  });

  it("context the policy reads is bound into the digest", async () => {
    const p = {
      rules: { deploy: { ask: "deploy", when: { context: { env: "production" } } }, ok: { allow: "deploy" } },
    };
    const { gate } = testGate(p, { channels: [inbox()] });
    const a = await gate.authorize(
      { tool: "deploy", call_id: "d1", context: { env: "production", trace: 1 } },
      { wait: false },
    );
    await gate.respond(a.approval?.id as string, approve({ by: "inbox:x" }));
    const noise = await gate.authorize(
      { tool: "deploy", call_id: "d1", context: { env: "production", trace: 2 } },
      { wait: false, consume: false },
    );
    expect(noise.status).toBe("approved");
    expect(noise.approval?.action_digest).toBe(a.approval?.action_digest);
  });

  it("reviews for a digest the reviewer did not see are rejected", async () => {
    const { gate } = testGate(policy, { channels: [inbox()] });
    const p = await gate.authorize(refund(900), { wait: false });
    const r = await gate.respond(p.approval?.id as string, approve({ by: "inbox:dana", digest: D("0") }));
    expect(r).toMatchObject({ status: "rejected", code: "hitl.digest_mismatch" });
  });
});

describe("single use and races", () => {
  it("a consumed approval cannot be replayed, even concurrently", async () => {
    const { gate } = testGate(policy, { channels: [inbox()] });
    await approved(gate);
    const results = await Promise.all(Array.from({ length: 20 }, () => gate.authorize(refund(900), { wait: false })));
    expect(results.filter((r) => r.status === "approved")).toHaveLength(1);
    expect(results.filter((r) => r.code === "hitl.already_used")).toHaveLength(19);
  });

  it("approve vs deny with many writers: exactly one decision wins", async () => {
    const { gate } = testGate(policy, { channels: [inbox()] });
    const p = await gate.authorize(refund(900), { wait: false });
    const id = p.approval?.id as string;
    const results = await Promise.all(
      Array.from({ length: 40 }, (_, i) =>
        gate.respond(id, i % 2 ? approve({ by: "inbox:dana", id: `r${i}` }) : deny({ by: "inbox:bob", id: `r${i}` })),
      ),
    );
    const decided = results.filter((r) => r.status === "accepted" && r.decided);
    expect(decided).toHaveLength(1);
    const final = await gate.get(id);
    expect(final?.reviews).toHaveLength(1);
    expect(results.filter((r) => r.status === "conflict")).toHaveLength(39);
  });

  it("concurrent limit reservations cannot overspend", async () => {
    const p = { rules: { send: { allow: "send" }, rate: { ask: "send", limit: { max: 5, per: "1h" } } } };
    const { gate } = testGate(p);
    const results = await Promise.all(
      Array.from({ length: 12 }, (_, i) => gate.authorize({ tool: "send", args: { i } })),
    );
    expect(results.filter((r) => r.status === "allowed")).toHaveLength(5);
    expect(results.filter((r) => r.status === "denied")).toHaveLength(7);
    for (const r of results) await r.succeeded();
  });

  it("failed executions release their reservation", async () => {
    const p = { rules: { send: { allow: "send" }, rate: { ask: "send", limit: { max: 1, per: "1h" } } } };
    const { gate } = testGate(p);
    const a = await gate.authorize({ tool: "send" });
    await a.failed(new Error("boom"));
    const b = await gate.authorize({ tool: "send" });
    expect(b.status).toBe("allowed");
    await b.succeeded();
    expect((await gate.authorize({ tool: "send" })).status).toBe("denied");
  });
});

describe("fail closed", () => {
  it("store failures deny", async () => {
    const broken = new Proxy(new MemoryStore(), {
      get(target, prop) {
        if (prop === "name") return "broken";
        const v = Reflect.get(target, prop);
        return typeof v === "function" ? () => Promise.reject(new Error("db down")) : v;
      },
    }) as HitlStore;
    const errors: string[] = [];
    const gate = new Gate(policy, { store: broken, onError: (e) => errors.push(e.code) });
    const a = await gate.authorize(refund(20));
    expect(a).toMatchObject({ status: "denied", code: "hitl.store_unavailable" });
    expect(errors).toContain("hitl.store_unavailable");
    expect((await gate.evaluate(refund(20))).effect).toBe("deny");
  });

  it("scorer errors and timeouts score 100", async () => {
    const p = {
      risk: ["boom", "slow"],
      rules: { ok: { allow: "t" }, risky: { deny: "*", when: { risk: { gte: 80 } } } },
    };
    const g1 = new Gate(p, {
      scorers: {
        boom: () => {
          throw new Error("x");
        },
        slow: () => 0,
      },
    });
    expect((await g1.authorize({ tool: "t" })).status).toBe("denied");
    const g2 = new Gate(p, {
      scorerTimeoutMs: 10,
      scorers: { boom: () => 0, slow: () => new Promise((r) => setTimeout(() => r(0), 200)) },
    });
    expect((await g2.authorize({ tool: "t" })).decision.risk).toBe(100);
    const g3 = new Gate(p, { scorers: { boom: () => 10, slow: async () => 20 } });
    const ok = await g3.authorize({ tool: "t" });
    expect(ok.status).toBe("allowed");
    expect(ok.decision.risk).toBe(30);
    expect(() => new Gate(p, { scorers: { boom: () => 0 } })).toThrow(PolicyError);
  });

  it("timeouts deny in wait mode", async () => {
    const clock = new FakeClock();
    const gate = new Gate(
      { ...policy, approvers: { ...policy.approvers, finance: { channel: "inbox", timeout: "5m" } } },
      { clock, channels: [inbox()], pollMs: { min: 1, max: 2 } },
    );
    const pending = gate.authorize(refund(900));
    setTimeout(() => clock.advance(5 * 60_000), 20);
    const a = await pending;
    expect(a.status).toBe("expired");
    expect(a.approval?.decided_by).toBe("timeout");
  });

  it("an undeliverable ask denies (hitl.no_approver)", async () => {
    const broken = { name: "inbox", deliver: async () => Promise.reject(new Error("slack down")) };
    const errors: string[] = [];
    const { gate } = testGate(policy, { channels: [broken], onError: (e) => errors.push(e.code) });
    const a = await gate.authorize(refund(900), { wait: false });
    expect(a).toMatchObject({ status: "denied", code: "hitl.no_approver" });
    expect(errors).toContain("hitl.channel_failed");
  });

  it("pre-execution receipt failures deny; executed failures surface as hitl.receipt_lost", async () => {
    const failing: ReceiptStore = {
      append: async () => Promise.reject(new Error("disk full")),
      head: async () => null,
      read: async function* () {},
    };
    const { gate } = testGate(policy, { receipts: failing });
    expect(await gate.authorize(refund(20))).toMatchObject({ status: "denied", code: "hitl.receipt_failed" });
    // Executed-receipt retries (hitl.receipt_lost) are covered on a FakeClock in fake-time.test.ts.
  });

  it("self approval is refused through identity resolution", async () => {
    const { gate } = testGate(policy, {
      channels: [inbox()],
      identities: { "inbox:dana": "person:42", "user:42": "person:42" },
    });
    const p = await gate.authorize(refund(900), { wait: false });
    expect(await gate.respond(p.approval?.id as string, approve({ by: "inbox:dana" }))).toMatchObject({
      status: "rejected",
      code: "hitl.self_approval",
    });
  });
});

describe("edits and re-evaluation", () => {
  it("edits cannot escape policy", async () => {
    const { gate } = testGate(policy, { channels: [inbox()] });
    const p = await gate.authorize(refund(900), { wait: false });
    const id = p.approval?.id as string;
    const r = await gate.respond(id, approve({ by: "inbox:dana", edited_args: { amount: 200000 } }));
    expect(r).toMatchObject({ status: "accepted", approval: { status: "denied" } });
  });

  it("an edit that needs someone else stays pending until they approve", async () => {
    const { gate } = testGate(policy, { channels: [inbox()] });
    const p = await gate.authorize(refund(900), { wait: false });
    const id = p.approval?.id as string;
    const r = await gate.respond(id, approve({ by: "inbox:dana", edited_args: { amount: 5000 } }));
    expect(r).toMatchObject({ status: "accepted", approval: { status: "pending" } });
    const digest = (await gate.get(id))?.granted_digest as string;
    expect((await gate.respond(id, approve({ by: "inbox:sec", digest }))).status).toBe("accepted");
    const run = await gate.authorize(refund(900), { wait: false });
    expect(run.status).toBe("approved");
    expect(run.args).toEqual({ amount: 5000 });
  });

  it("consume re-evaluates the current policy: a reload that denies wins", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hitl-reload-"));
    const file = join(dir, "p.yaml");
    writeFileSync(
      file,
      "approvers: { finance: { channel: inbox } }\nrules:\n  ask-refunds: { ask: issue_refund, approver: finance }\n",
    );
    const gate = new Gate(file, { clock: new FakeClock(), ids: new SequentialIds(), channels: [inbox()] });
    const p = await gate.authorize(refund(10), { wait: false });
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:dana" }));
    writeFileSync(file, "rules:\n  frozen: { deny: issue_refund, reason: Refunds are frozen }\n");
    gate.reload();
    const run = await gate.authorize(refund(10), { wait: false });
    expect([run.status, run.message]).toEqual(["denied", "Refunds are frozen"]);
    writeFileSync(file, "rules: { broken: { allow: x, wehn: {} } }\n");
    expect(() => gate.reload()).toThrow(PolicyError);
    expect(gate.policy.rules.map((r) => r.id)).toEqual(["frozen"]);
  });

  it("consume re-evaluates what will run (edited args) against the current policy", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hitl-reload-"));
    const file = join(dir, "p.yaml");
    const base =
      "approvers: { finance: { channel: inbox } }\nrules:\n  ask-refunds: { ask: issue_refund, approver: finance, edits: true }\n";
    writeFileSync(file, base);
    const gate = new Gate(file, { clock: new FakeClock(), ids: new SequentialIds(), channels: [inbox()] });
    const p = await gate.authorize(refund(900), { wait: false });
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:dana", edited_args: { amount: 5000 } }));
    writeFileSync(
      file,
      `${base}  cap: { deny: issue_refund, when: { args: { amount: { gt: 1000 } } }, reason: Over the cap }\n`,
    );
    gate.reload();
    const run = await gate.authorize(refund(900), { wait: false });
    expect([run.status, run.code, run.message]).toEqual(["denied", "hitl.policy_changed", "Over the cap"]);
  });

  it("new requirements at consume reopen the approval until they are met", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hitl-reopen-"));
    const file = join(dir, "p.yaml");
    const base =
      'approvers: { finance: { channel: inbox }, security: { channel: inbox, members: ["inbox:sec"] } }\nrules:\n  ask-refunds: { ask: issue_refund, approver: finance }\n';
    writeFileSync(file, base);
    const gate = new Gate(file, { clock: new FakeClock(), ids: new SequentialIds(), channels: [inbox()] });
    const p = await gate.authorize(refund(900), { wait: false });
    const id = p.approval?.id as string;
    await gate.respond(id, approve({ by: "inbox:dana" }));
    writeFileSync(file, `${base}  sec-review: { ask: issue_refund, approver: security }\n`);
    gate.reload();
    const run = await gate.authorize(refund(900), { wait: false });
    expect(run.status).toBe("pending");
    expect(run.approval?.requirements.map((r) => r.approver)).toEqual(["finance", "security"]);
    await gate.respond(id, approve({ by: "inbox:sec" }));
    expect((await gate.authorize(refund(900), { wait: false })).status).toBe("approved");
  });

  it("unregistered scorers score 100 and aborting a wait leaves the approval pending", async () => {
    const logs: string[] = [];
    const g = new Gate(
      { risk: ["ghost"], rules: { ok: { allow: "t" }, risky: { deny: "*", when: { risk: { gte: 80 } } } } },
      { logger: { error: (m) => logs.push(m) } },
    );
    expect((await g.authorize({ tool: "t" })).decision.risk).toBe(100);
    expect(logs[0]).toContain("ghost");
    const { gate } = testGate(policy, { channels: [inbox()] });
    const ac = new AbortController();
    const waiting = gate.authorize(refund(900, "w1"), { signal: ac.signal });
    setTimeout(() => ac.abort(new Error("stop")), 10);
    await expect(waiting).rejects.toThrow("stop");
    const still = await gate.authorize(refund(900, "w1"), { wait: false, key: "k" });
    expect(still.status).toBe("pending");
  });

  it("stale approvals past use_by are asked again", async () => {
    const { gate, clock } = testGate(
      {
        ...policy,
        approvers: { ...policy.approvers, finance: { channel: "inbox", members: ["inbox:dana"], timeout: "1h" } },
      },
      { channels: [inbox()] },
    );
    const id = await approved(gate);
    clock.advance(2 * 3_600_000);
    const again = await gate.authorize(refund(900), { wait: false });
    expect(again.status).toBe("pending");
    expect(again.approval?.id).not.toBe(id);
    expect((await gate.get(id))?.superseded_by).toBe(again.approval?.id);
  });
});

describe("grants", () => {
  it("remember turns later asks into allows in scope; never overrides deny; revocable", async () => {
    const { gate } = testGate(policy, { channels: [inbox()] });
    const p = await gate.authorize(refund(900), { wait: false });
    await gate.respond(
      p.approval?.id as string,
      approve({ by: "inbox:dana", remember: { scope: "session", match: "tool" } }),
    );
    const later = await gate.authorize(refund(700, "c2"));
    expect(later.status).toBe("allowed");
    expect(later.decision.rules[0]).toMatch(/^grant:/);
    expect((await gate.authorize(refund(200000, "c3"))).status).toBe("denied");
    const other = await gate.authorize({ ...refund(700, "c4"), context: { session_id: "s2" } }, { wait: false });
    expect(other.status).toBe("pending");
    const [g] = await gate.grants.list(refund(1));
    expect(await gate.grants.revoke(g?.id as string)).toBe(true);
    expect((await gate.authorize(refund(700, "c5"), { wait: false })).status).toBe("pending");
  });
});

describe("events", () => {
  it("emits one approval event per gated action at its outcome", async () => {
    const events: Event[] = [];
    const { gate } = testGate(policy, { approvers: { finance: auto(() => approve()) }, sink: (e) => events.push(e) });
    await gate.authorize(refund(20));
    await gate.authorize(refund(900, "c9"));
    await gate.authorize({ tool: "nope" });
    expect(events.map((e) => (e as { status?: string }).status)).toEqual(["allowed", "approved", "denied"]);
    expect(events[1]).toMatchObject({
      type: "approval",
      tool_name: "issue_refund",
      call_id: "c9",
      decision: "ask",
      rules: ["large"],
      decided_by: "auto:finance",
    });
    expect(events[0]).toMatchObject({ decided_by: "policy" });
  });
});

describe("host reviewer (D3)", () => {
  const permPolicy = {
    approvers: {
      finance: { channel: "inbox", members: { permission: "refunds.approve" } },
      ops: { channel: "inbox", members: ["inbox:dana", "inbox:bob"] },
    },
    rules: { r: { ask: "issue_refund", approver: "finance" }, d: { ask: "deploy", approver: "ops" } },
  };

  it("a permission without a reviewer is a PolicyError", () => {
    expect(() => new Gate(permPolicy)).toThrow(/needs a reviewer/);
  });

  it("the reviewer decides permissions; lists need membership and the reviewer's yes; errors reject", async () => {
    const asked: string[] = [];
    const { gate } = testGate(permPolicy, {
      channels: [inbox()],
      reviewer: (approver, identity) => {
        asked.push(`${approver.name}:${approver.permission ?? "list"}:${identity}`);
        if (identity === "inbox:boom") throw new Error("auth service down");
        return identity === "inbox:dana";
      },
    });
    const p = await gate.authorize(refund(900), { wait: false });
    const id = p.approval?.id as string;
    expect(await gate.respond(id, approve({ by: "inbox:eve" }))).toMatchObject({
      status: "rejected",
      code: "hitl.not_a_member",
    });
    expect(await gate.respond(id, approve({ by: "inbox:boom" }))).toMatchObject({
      status: "rejected",
      code: "hitl.not_a_member",
    });
    // Digest and self-approval run before the reviewer is asked.
    const before = asked.length;
    expect((await gate.respond(id, approve({ by: "inbox:dana", digest: D("0") }))).status).toBe("rejected");
    expect(asked.length).toBe(before);
    expect(await gate.respond(id, approve({ by: "inbox:dana" }))).toMatchObject({
      status: "accepted",
      approval: { status: "approved" },
    });
    expect(asked).toContain("finance:refunds.approve:inbox:dana");
    const d = await gate.authorize({ tool: "deploy", call_id: "d1" }, { wait: false });
    expect((await gate.respond(d.approval?.id as string, approve({ by: "inbox:bob" }))).status).toBe("rejected");
    expect((await gate.respond(d.approval?.id as string, approve({ by: "inbox:dana" }))).status).toBe("accepted");
  });

  it("a reviewer that times out rejects", async () => {
    const clock = new FakeClock();
    const gate = new Gate(permPolicy, {
      clock,
      channels: [inbox()],
      reviewerTimeoutMs: 1000,
      reviewer: () => new Promise<boolean>(() => {}),
    });
    const p = await gate.authorize(refund(900), { wait: false });
    const pending = gate.respond(p.approval?.id as string, approve({ by: "inbox:dana" }));
    for (let i = 0; i < 100 && clock.pending === 0; i++) await new Promise((r) => setImmediate(r));
    clock.advance(1000);
    expect(await pending).toMatchObject({ status: "rejected", code: "hitl.not_a_member" });
  });
});
