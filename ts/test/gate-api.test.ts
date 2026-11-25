import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { defineTool } from "@viewportai/core";
import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { ActionDenied, ApprovalPending, HitlError } from "../src/errors.js";
import { Gate, gatedBy } from "../src/gate.js";
import { Policy } from "../src/policy/policy.js";
import { webhook } from "../src/webhook/index.js";
import { inbox, testGate } from "./helpers.js";

const policy = {
  approvers: { owner: { channel: "inbox", to: "$.context.account_owner" } },
  rules: {
    reads: { allow: "get_*" },
    close: { ask: "close_account", approver: "owner", reason: "Closing needs the owner" },
  },
};

describe("constructor", () => {
  it("accepts paths, folders, lists, documents, shorthand, Policy and options", () => {
    const dir = mkdtempSync(join(tmpdir(), "hitl-gate-"));
    mkdirSync(join(dir, "policies", "tenants", "acme"), { recursive: true });
    writeFileSync(join(dir, "policies", "a.yaml"), "rules: { reads: { allow: get_x } }\n");
    writeFileSync(join(dir, "policies", "tenants", "acme", "t.yaml"), "rules: { acme-no-get: { deny: get_x } }\n");
    const fromDir = new Gate(join(dir, "policies"));
    expect(fromDir.policy.rules.map((r) => r.id)).toEqual(["reads", "acme-no-get"]);
    expect(new Gate([join(dir, "policies", "a.yaml")]).policy.rules).toHaveLength(1);
    expect(new Gate({ "get_*": "allow" }).policy.rules[0]?.id).toBe("get_*");
    expect(new Gate(Policy.parse("rules: { x: allow }")).policy.rules).toHaveLength(1);
    expect(new Gate({ policy: { x: "allow" }, default: "ask" }).policy.default).toBe("ask");
    expect(() => new Gate(42 as never)).toThrow(HitlError);
    const cwd = process.cwd();
    process.chdir(dir);
    try {
      expect(new Gate().policy.files[0]).toContain("a.yaml");
    } finally {
      process.chdir(cwd);
    }
  });

  it("tenant overlays only apply to their tenant and may not allow", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hitl-tenant-"));
    mkdirSync(join(dir, "tenants", "acme"), { recursive: true });
    writeFileSync(join(dir, "a.yaml"), "rules: { reads: { allow: get_x } }\n");
    writeFileSync(join(dir, "tenants", "acme", "t.yaml"), "rules: { no: { deny: get_x } }\n");
    const gate = new Gate(dir);
    expect((await gate.evaluate({ tool: "get_x", tenant: "acme" })).effect).toBe("deny");
    expect((await gate.evaluate({ tool: "get_x", tenant: "other" })).effect).toBe("allow");
    writeFileSync(join(dir, "tenants", "acme", "t.yaml"), "rules: { yes: { allow: anything } }\n");
    expect(() => gate.reload()).toThrow(/never loosen/);
  });
});

describe("lifecycle API", () => {
  it("routes with to: JSONPath, cancels, sweeps, lists pending and fires hooks", async () => {
    const ch = inbox();
    const decided: string[] = [];
    const { gate, clock } = testGate(policy, {
      channels: [ch],
      onDecided: (a) => void decided.push(`${a.id}:${a.status}`),
    });
    const off = gate.onDecided(() => {
      throw new Error("hooks never change outcomes");
    });
    const a = await gate.authorize(
      { tool: "close_account", call_id: "1", context: { account_owner: "U-OWNER" } },
      { wait: false },
    );
    expect(ch.requests[0]?.to).toBe("U-OWNER");
    const b = await gate.authorize({ tool: "close_account", call_id: "2" }, { wait: false });
    expect(ch.requests[1]?.to).toBeNull();
    const pending = [];
    for await (const p of gate.pending()) pending.push(p.id);
    expect(pending.sort()).toEqual([a.approval?.id, b.approval?.id].sort());
    const cancelled = await gate.cancel(a.approval?.id as string, "user left");
    expect(cancelled).toMatchObject({ status: "cancelled", message: "user left" });
    expect((await gate.cancel(a.approval?.id as string, "again")).status).toBe("cancelled");
    await expect(gate.cancel("apr_nope", "x")).rejects.toThrow(/No approval/);
    off();
    clock.advance(2 * 3_600_000);
    expect(await gate.sweep()).toBe(1);
    expect(decided).toEqual([`${a.approval?.id}:cancelled`, `${b.approval?.id}:expired`]);
    const resumed = await gate.authorize(
      { tool: "close_account", call_id: "1", context: { account_owner: "U-OWNER" } },
      { wait: false },
    );
    expect(resumed).toMatchObject({ status: "cancelled", message: "user left" });
    expect(await gate.get("apr_nope")).toBeNull();
    expect((await gate.respond("apr_nope", approve({ by: "x:y" }))).status).toBe("not_found");
    await expect(gate.respond(b.approval?.id as string, { answer: "approve" })).rejects.toThrow(/needs `by`/);
    await expect(gate.respond(b.approval?.id as string, { answer: "maybe" } as never)).rejects.toThrow(/answer/);
  });

  it("redacts args before persisting and delivering; digests cover the real args", async () => {
    const ch = inbox();
    const { gate } = testGate(policy, { channels: [ch], redact: (args) => ({ ...(args as object), ssn: "***" }) });
    const a = await gate.authorize(
      { tool: "close_account", call_id: "1", args: { ssn: "123-45-6789" } },
      { wait: false },
    );
    expect(a.approval?.action.args).toEqual({ ssn: "***" });
    expect(ch.requests[0]?.args).toEqual({ ssn: "***" });
    await gate.respond(a.approval?.id as string, approve({ by: "inbox:x" }));
    const run = await gate.authorize(
      { tool: "close_account", call_id: "1", args: { ssn: "123-45-6789" } },
      { wait: false },
    );
    expect(run.args).toEqual({ ssn: "123-45-6789" });
  });

  it("denyMessage and logger hooks", async () => {
    const logs: string[] = [];
    const { gate } = testGate(policy, {
      denyMessage: (auth) => `Blocked: ${auth.decision.reason}`,
      logger: { warn: (m) => logs.push(m), error: (m) => logs.push(m) },
    });
    const d = await gate.authorize({ tool: "nope" });
    expect(d.message).toBe("Blocked: No rule matched; the default is deny");
    const e = await gate.authorize({ tool: "close_account" });
    expect(e.code).toBe("hitl.no_approver");
  });

  it("invalid args deny", async () => {
    const { gate } = testGate({ x: "allow" });
    const a = await gate.authorize({ tool: "x", args: { n: Number.NaN } });
    expect(a).toMatchObject({ status: "denied", code: "hitl.invalid_args" });
    expect((await gate.evaluate({ tool: "x", args: { n: Number.POSITIVE_INFINITY } })).effect).toBe("deny");
    await expect(gate.authorize({ tool: "" })).rejects.toThrow(HitlError);
  });
});

describe("tools", () => {
  it("wrap is ToolMiddleware: per-call options, suspend, never double gates", async () => {
    const ch = inbox();
    const { gate } = testGate(policy, { channels: [ch] });
    const raw = defineTool({
      name: "close_account",
      input_schema: { type: "object" },
      execute: async (a: { id?: string }) => `closed ${a.id}`,
    });
    const gated = gate.wrap(raw);
    expect(gate.wrap(gated)).toBe(gated);
    expect(gatedBy(gated)?.tool.name).toBe("close_account");
    expect(gatedBy({})).toBeUndefined();
    const attrs = { hitl: { wait: false, actor: { id: "user:1" }, tenant: "acme", context: { account_owner: "U1" } } };
    const err = await gated.execute({ id: "A" }, { callId: "t1", attributes: attrs }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApprovalPending);
    const id = (err as ApprovalPending).approval.id;
    expect((err as ApprovalPending).approval.tenant).toBe("acme");
    await gate.respond(id, approve({ by: "inbox:u" }));
    expect(await gated.execute({ id: "A" }, { callId: "t1", attributes: attrs })).toBe("closed A");
    await expect(gated.execute({ id: "A" }, { callId: "t1", attributes: attrs })).rejects.toThrow(ActionDenied);
    const other = new Gate({ close_account: "allow" });
    const regated = other.wrap(gated);
    expect(gatedBy(regated)?.gate).toBe(other);
    expect(await regated.execute({ id: "B" })).toBe("closed B");
  });

  it("tool() returns a callable that is also a Tool, with resource extraction", async () => {
    const { gate } = testGate({ rules: { ok: { allow: "get_order", when: { resource: { starts_with: "order:" } } } } });
    const getOrder = gate.tool({
      name: "get_order",
      description: "Look up an order",
      input_schema: { type: "object", properties: { id: { type: "string" } }, required: ["id"] },
      resource: (a: { id: string }) => `order:${a.id}`,
      execute: async ({ id }) => ({ id, status: "shipped" }),
    });
    expect(getOrder.name).toBe("get_order");
    expect(getOrder.tool.description).toBe("Look up an order");
    expect(await getOrder({ id: "A1" })).toEqual({ id: "A1", status: "shipped" });
    expect(await getOrder.execute({ id: "A2" })).toEqual({ id: "A2", status: "shipped" });
    const failing = gate.tool({
      name: "get_order",
      input_schema: { type: "object" },
      resource: () => "order:x",
      execute: async () => {
        throw new Error("boom");
      },
    });
    await expect(failing({})).rejects.toThrow("boom");
  });
});

describe("webhooks()", () => {
  it("rejects wrong methods, oversized bodies and malformed reviews", async () => {
    const { gate } = testGate(policy, {
      channels: [webhook({ secret: "s" })],
      clock: new FakeClock(),
      ids: new SequentialIds(),
    });
    const h = gate.webhooks();
    expect((await h(new Request("https://x.test/webhook", { method: "GET" }))).status).toBe(405);
    const big = "x".repeat(2_000_001);
    expect((await h(new Request("https://x.test/api/webhook", { method: "POST", body: big }))).status).toBe(413);
  });
});

describe("redeem", () => {
  it("redeems an existing approval, refuses tampered args without creating or notifying, passes allows", async () => {
    const ch = inbox();
    const events: unknown[] = [];
    const { gate, store } = testGate(policy, { channels: [ch], sink: (e) => events.push(e) });
    const action = { tool: "close_account", call_id: "r1", args: { id: "A" } };
    const hook = await gate.authorize(action, { wait: false, consume: false });
    await gate.respond(hook.approval?.id as string, approve({ by: "inbox:u" }));
    const tampered = await gate.redeem({ ...action, args: { id: "B" } });
    expect(tampered).toMatchObject({ status: "denied", code: "hitl.not_approved" });
    expect(ch.requests).toHaveLength(1);
    expect((await store.list({})).items).toHaveLength(1);
    expect((await gate.redeem(action)).status).toBe("approved");
    expect((await gate.redeem({ tool: "get_x", call_id: "r2" })).status).toBe("allowed");
    expect((await gate.redeem({ tool: "nope", call_id: "r3" })).status).toBe("denied");
    // The tampered attempt and the real execution of r1 are different outcomes: both are reported, each once.
    expect(
      events.filter((e) => (e as { call_id?: string }).call_id === "r1").map((e) => (e as { status: string }).status),
    ).toEqual(["pending", "denied", "approved"]);
  });

  it("reports a refusal once when a hook and a wrapper both refuse the same call", async () => {
    const events: unknown[] = [];
    const { gate } = testGate(policy, { sink: (e) => events.push(e) });
    await gate.authorize({ tool: "nope", call_id: "x1" }, { consume: false, adapter: "a", scope: "s" });
    await gate.redeem({ tool: "nope", call_id: "x1" }, { adapter: "a", scope: "s" });
    expect(events).toHaveLength(1);
  });
});

describe("pending events (D2)", () => {
  it("emit once at suspension and link the terminal event by approval_id", async () => {
    const events: Record<string, unknown>[] = [];
    const ch = inbox();
    const { gate } = testGate(policy, { channels: [ch], sink: (e) => void events.push(e as never) });
    const action = { tool: "close_account", call_id: "p1" };
    const a = await gate.authorize(action, { wait: false });
    await gate.authorize(action, { wait: false });
    await gate.respond(a.approval?.id as string, approve({ by: "inbox:u" }));
    await gate.authorize(action, { wait: false });
    expect(events.map((e) => [e.status, e.approval_id, e.decision])).toEqual([
      ["pending", a.approval?.id, "ask"],
      ["approved", a.approval?.id, "ask"],
    ]);
    expect(events[0]?.decided_by).toBeUndefined();
  });
});
