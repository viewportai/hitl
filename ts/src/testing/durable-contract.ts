import { FakeClock } from "@viewportai/core/testing";
import { afterEach, describe, expect, it } from "vitest";
import { approve } from "../approvers/index.js";
import type { Gate, GateOptions } from "../gate.js";
import type { Receipt } from "../receipts/chain.js";
import type { HitlStore } from "../store/types.js";
import type { Action } from "../types.js";

export interface DurableContractOptions {
  /** A fresh store per scenario. Every gate in a scenario shares it (a fresh gate models a new process). */
  makeStore: () => HitlStore | Promise<HitlStore>;
  cleanup?: (store: HitlStore) => Promise<void> | void;
  skip?: string | false;
}

/** The policy the contract runs: a counted limit (so reservations are observable) and one approval rule. */
export const DURABLE_POLICY = {
  approvers: { ops: { channel: "durable" } },
  rules: {
    sends: { allow: "send" },
    "send-budget": { ask: "send", limit: { max: 100, per: "24h" } },
    deploys: { ask: "deploy", approver: "ops" },
  },
};

const HOUR = 3_600_000;

/**
 * The durable-execution contract (DESIGN D1): crashes injected before, between and after consume, effect and settle.
 * A crash is modeled by dropping the gate and building a fresh one on the same store (a new process). Asserts the
 * effect is granted on recovery, reservations are committed exactly once, exactly one `executed` receipt is written,
 * and nothing leaks after `sweep()`.
 *
 * `makeGate(options)` must pass `options` through to `new Gate(...)` (store, clock, receipts, channels, policy).
 */
export function durableContract(
  name: string,
  makeGate: (options: GateOptions) => Gate,
  options: DurableContractOptions,
): void {
  const suite = options.skip ? describe.skip : describe;
  suite(`durable contract: ${name}${options.skip ? ` (skipped: ${options.skip})` : ""}`, () => {
    let store: HitlStore | undefined;
    afterEach(async () => {
      if (store) await options.cleanup?.(store);
      store = undefined;
    });

    async function world() {
      store = await options.makeStore();
      const clock = new FakeClock(Date.UTC(2026, 10, 25, 10));
      const s = store;
      const gate = () =>
        makeGate({
          policy: DURABLE_POLICY,
          store: s,
          clock,
          receipts: true,
          channels: [{ name: "durable", deliver: async () => undefined }],
        });
      const usage = () => s.usage("-|send-budget|*", 24 * HOUR, clock.now());
      const executed = async () => {
        const out: Receipt[] = [];
        for await (const r of s.receipts?.read() ?? []) if (r.kind === "executed") out.push(r);
        return out;
      };
      return { store: s, clock, gate, usage, executed };
    }

    const send = (call: string): Action => ({ tool: "send", args: { to: "a@example.com" }, call_id: call });
    const k = (call: string) => `durable:${call}`;

    it("crash after consume, before the effect: recovery is granted and settles once", async () => {
      const w = await world();
      const a = await w.gate().authorize(send("c1"), { executionKey: k("c1"), wait: false });
      expect(a.status).toBe("allowed");
      const b = await w.gate().authorize(send("c1"), { executionKey: k("c1"), wait: false });
      expect(b).toMatchObject({ status: "allowed", consumed: true, executionKey: k("c1") });
      await b.succeeded();
      expect(await w.usage()).toBe(1);
      expect(await w.executed()).toHaveLength(1);
    });

    it("crash after the effect, before settle: another process settles by key; settle is idempotent", async () => {
      const w = await world();
      await w.gate().authorize(send("c2"), { executionKey: k("c2"), wait: false });
      const g = w.gate();
      expect((await g.settle(k("c2"), { ok: true })).changed).toBe(true);
      expect((await w.gate().settle(k("c2"), { ok: true })).changed).toBe(false);
      expect((await w.gate().settle(k("c2"), { ok: false, errorType: "late" })).execution.ok).toBe(true);
      expect(await w.usage()).toBe(1);
      expect(await w.executed()).toHaveLength(1);
    });

    it("crash after settle: a retried step is refused, nothing is counted twice", async () => {
      const w = await world();
      const a = await w.gate().authorize(send("c3"), { executionKey: k("c3"), wait: false });
      await a.succeeded();
      const retry = await w.gate().authorize(send("c3"), { executionKey: k("c3"), wait: false });
      expect(retry).toMatchObject({ status: "denied", code: "hitl.already_used" });
      expect(await w.usage()).toBe(1);
      expect(await w.executed()).toHaveLength(1);
    });

    it("an approved action recovers across processes and its approval is used once", async () => {
      const w = await world();
      const deploy: Action = { tool: "deploy", args: { svc: "api" }, call_id: "d1" };
      const p = await w.gate().authorize(deploy, { wait: false });
      expect(p.status).toBe("pending");
      await w.gate().respond(p.approval?.id as string, approve({ by: "durable:ops" }));
      await w.gate().authorize(deploy, { executionKey: k("d1"), wait: false });
      const again = await w.gate().authorize(deploy, { executionKey: k("d1"), wait: false });
      expect(again).toMatchObject({ status: "approved", consumed: true });
      const other = await w.gate().authorize(deploy, { executionKey: k("d1-other"), wait: false });
      expect(other).toMatchObject({ status: "denied", code: "hitl.already_used" });
      await w.gate().settle(k("d1"), { ok: true });
      expect(await w.executed()).toHaveLength(1);
    });

    it("the same key with a different action is refused", async () => {
      const w = await world();
      await w.gate().authorize(send("c4"), { executionKey: k("c4"), wait: false });
      const other = await w
        .gate()
        .authorize({ ...send("c4"), args: { to: "b@example.com" } }, { executionKey: k("c4"), wait: false });
      expect(other).toMatchObject({ status: "denied", code: "hitl.execution_key_mismatch" });
      await expect(w.gate().settle("durable:unknown", { ok: true })).rejects.toThrow(/No execution/);
    });

    it("unsettled executions keep counting, and sweep commits them and records them unsettled (fail closed)", async () => {
      const w = await world();
      await w.gate().authorize(send("c5"), { executionKey: k("c5"), wait: false });
      expect(await w.usage()).toBe(1);
      w.clock.advance(16 * 60_000);
      // Past the reservation TTL the effect may still be running: its usage is not forgotten (M1).
      expect(await w.usage()).toBe(1);
      expect(await w.gate().sweep()).toBeGreaterThanOrEqual(1);
      expect(await w.usage()).toBe(1);
      const [receipt] = await w.executed();
      expect(receipt).toMatchObject({ ok: false, error_type: "hitl.unsettled", execution_key: k("c5") });
      expect(await w.gate().sweep()).toBe(0);
    });

    it("concurrent consumes under one key reserve once", async () => {
      const w = await world();
      const results = await Promise.all(
        Array.from({ length: 8 }, () => w.gate().authorize(send("c6"), { executionKey: k("c6"), wait: false })),
      );
      expect(results.every((r) => r.status === "allowed")).toBe(true);
      await Promise.all(results.map((r) => r.succeeded()));
      expect(await w.usage()).toBe(1);
      expect(await w.executed()).toHaveLength(1);
    });
  });
}
