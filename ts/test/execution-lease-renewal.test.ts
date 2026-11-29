import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { jsonSchema, tool } from "ai";
import { describe, expect, it } from "vitest";
import { approval } from "../src/ai-sdk/index.js";
import { approve } from "../src/approvers/index.js";
import type { HitlError } from "../src/errors.js";
import { Gate } from "../src/gate.js";
import { PostgresStore } from "../src/postgres/index.js";
import { SqliteStore } from "../src/sqlite/index.js";
import { MemoryStore } from "../src/store/memory.js";
import type { HitlStore } from "../src/store/types.js";
import { inbox, waitFor } from "./helpers.js";
import { SQLITE_DRIVER } from "./sqlite-driver.js";

const policy = {
  approvers: { finance: { channel: "inbox" } },
  rules: {
    r: { ask: "issueRefund", approver: "finance" },
    cap: { deny: "issueRefund", limit: { max: 1, per: "24h" } },
  },
};
const dsn = process.env.VIEWPORT_HITL_TEST_POSTGRES_DSN;
let pgSeq = 0;

describe("leases are renewed while the effect runs; settle is owner-bound", () => {
  for (const [label, make] of [
    ["memory", () => new MemoryStore()],
    ["sqlite", () => new SqliteStore(":memory:", { driver: SQLITE_DRIVER })],
    ...(dsn
      ? ([["postgres", () => new PostgresStore(dsn, { prefix: `hitl_n2_${process.pid}_${++pgSeq}_` })]] as const)
      : []),
  ] as const) {
    it(`${label}: a replay during a 10 minute effect is refused, the refund runs once`, async () => {
      const clock = new FakeClock();
      const store: HitlStore = make();
      const gate = new Gate(policy, { store, clock, ids: new SequentialIds(), channels: [inbox()] });
      let refunds = 0;
      let release: () => void = () => {};
      const t = tool({
        description: "r",
        inputSchema: jsonSchema({ type: "object" }),
        execute: async () => {
          refunds++;
          await new Promise<void>((r) => {
            release = r;
          });
          return "ok";
        },
      } as never);
      const s = approval(gate, { issueRefund: t }, { scope: "conv-1" });
      await s.toolApproval({ toolCall: { toolCallId: "call_1", toolName: "issueRefund", input: { amount: 900 } } });
      for await (const a of gate.pending()) await gate.respond(a.id, approve({ by: "inbox:dana" }));
      const exec = (s.tools.issueRefund as { execute: (a: unknown, o: unknown) => Promise<unknown> }).execute;
      const opts = { toolCallId: "call_1", messages: [] };
      const first = exec({ amount: 900 }, opts);
      // The keep-alive is the only clock timer: wait until it is scheduled again (its renewal landed) before each step.
      for (let i = 0; i < 6; i++) {
        await waitFor(() => clock.pending > 0, "the next keep-alive renewal timer");
        clock.advance(100_000);
      }
      await waitFor(() => clock.pending > 0, "the last renewal to land");
      await expect(exec({ amount: 900 }, opts)).rejects.toThrow(/already executing/);
      release();
      expect(await first).toBe("ok");
      expect(refunds).toBe(1);
      await expect(exec({ amount: 900 }, opts)).rejects.toThrow(/already used/);
      await gate.idle();
      if (store instanceof PostgresStore) await store.dropTables();
      await store.close?.();
    });
  }

  it("after a takeover the stale owner's settle is refused; the winner settles", async () => {
    const clock = new FakeClock();
    const errors: HitlError[] = [];
    const store = new MemoryStore();
    const gate = new Gate({ send: "allow" }, { store, clock, onError: (e) => void errors.push(e) });
    const action = { tool: "send", args: {}, call_id: "c1" };
    const stale = await gate.authorize(action, { adapter: "x" });
    clock.advance(5 * 60_000);
    const winner = await gate.authorize(action, { adapter: "x" });
    expect(winner.granted).toBe(true);
    expect(await stale.renew()).toBe(false);
    await stale.failed(new Error("timeout"));
    expect(errors.map((e) => e.code)).toEqual(["hitl.execution_lost"]);
    await winner.succeeded();
    const key = winner.executionKey as string;
    expect((await store.getExecution(key))?.ok).toBe(true);
    const r = await gate.settle(key, { ok: false });
    expect(r.changed).toBe(false);
    // A settle by key alone, without the owner, is refused for a leased key.
    const third = await gate.authorize({ ...action, call_id: "c2" }, { adapter: "x" });
    expect(await gate.settle(third.executionKey as string, { ok: true })).toMatchObject({
      changed: false,
      reason: "hitl.execution_lost",
    });
    expect(await third.renew()).toBe(true);
    expect(await gate.renew(third.executionKey as string, { owner: "own_nobody" })).toBe(false);
  });
});
