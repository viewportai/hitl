import { trace } from "@viewportai/core";
import { FakeClock } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { Gate } from "../src/gate.js";
import type { ReceiptStore } from "../src/store/types.js";
import { inbox } from "./helpers.js";

const until = async (cond: () => boolean) => {
  for (let i = 0; i < 1000 && !cond(); i++) await new Promise((r) => setImmediate(r));
};
const riskPolicy = { risk: ["slow"], rules: { ok: { allow: "t" }, risky: { deny: "*", when: { risk: { gte: 80 } } } } };

describe("waits use the injected clock", () => {
  it("a 4h approval timeout in wait mode expires on a FakeClock with no real waiting", async () => {
    const clock = new FakeClock();
    const gate = new Gate(
      {
        approvers: { finance: { channel: "inbox", timeout: "4h" } },
        rules: { r: { ask: "pay", approver: "finance" } },
      },
      { clock, channels: [inbox()], pollMs: { min: 60_000, max: 3_600_000 } },
    );
    const t0 = performance.now();
    const waiting = gate.authorize({ tool: "pay", args: { amount: 900 } });
    await until(() => clock.pending > 0);
    clock.advance(4 * 3_600_000);
    const auth = await waiting;
    expect(auth.status).toBe("expired");
    expect(auth.granted).toBe(false);
    expect(performance.now() - t0).toBeLessThan(2000);
  });

  it("scorer timeouts fire on the injected clock", async () => {
    const clock = new FakeClock();
    const gate = new Gate(riskPolicy, {
      clock,
      scorerTimeoutMs: 60_000,
      scorers: { slow: () => new Promise<number>(() => {}) },
    });
    const pending = gate.authorize({ tool: "t" });
    await until(() => clock.pending > 0);
    clock.advance(60_000);
    expect((await pending).decision.risk).toBe(100);
  });

  it("user clocks without sleep fall back to real timers", async () => {
    const clock = { now: () => Date.now() };
    const gate = new Gate(riskPolicy, {
      clock: clock as never,
      scorerTimeoutMs: 10,
      scorers: { slow: () => new Promise<number>(() => {}) },
    });
    expect((await gate.authorize({ tool: "t" })).decision.risk).toBe(100);
  });

  it("executed-receipt retries back off on the injected clock, then report hitl.receipt_lost", async () => {
    let calls = 0;
    const flaky: ReceiptStore = {
      append: async (r) => (++calls === 1 ? r : Promise.reject(new Error("disk full"))),
      head: async () => null,
      read: async function* () {},
    };
    const lost: string[] = [];
    const clock = new FakeClock();
    const gate = new Gate({ t: "allow" }, { clock, receipts: flaky, onError: (e) => lost.push(e.code) });
    const auth = await gate.authorize({ tool: "t" });
    let done = false;
    const settled = auth.succeeded().then(() => (done = true));
    for (let i = 0; i < 10 && !done; i++) {
      await until(() => clock.pending > 0 || done);
      clock.advance(10_000);
    }
    await settled;
    expect(calls).toBe(5);
    expect(lost).toContain("hitl.receipt_lost");
  });
});

describe("approval events", () => {
  it("carry tool_call_id: the recorded tool_call they belong to", async () => {
    const gate = new Gate({ get_x: "allow" });
    const getX = gate.tool({ name: "get_x", input_schema: { type: "object" }, execute: async () => 1 });
    const { events } = await trace(() => getX({}, { callId: "c1" }));
    const call = events.find((e) => e.type === "tool_call");
    const approval = events.find((e) => e.type === "approval");
    expect(approval).toMatchObject({ tool_call_id: call?.id, call_id: "c1", status: "allowed", parent_id: call?.id });
  });
});
