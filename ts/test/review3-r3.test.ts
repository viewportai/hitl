import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { Gate } from "../src/gate.js";
import { PostgresStore } from "../src/postgres/index.js";
import { inbox } from "./helpers.js";

const dsn = process.env.VIEWPORT_HITL_TEST_POSTGRES_DSN;

describe("R3: waiters share one LISTEN connection (review c5)", () => {
  it.skipIf(!dsn)(
    "12 concurrent wait-mode approvals on a pool of 10 all complete",
    async () => {
      const store = new PostgresStore(dsn as string, { prefix: `hitl_r3${process.pid}_`, max: 10 });
      try {
        const ch = inbox();
        const gate = new Gate(
          { x: "ask" },
          { store, channels: [ch], defaultChannel: "inbox", pollMs: { min: 200, max: 1000 } },
        );
        const waits = Array.from({ length: 12 }, (_, i) => gate.authorize({ tool: "x", call_id: `c${i}` }));
        for (let i = 0; i < 200 && ch.requests.length < 12; i++) await new Promise((r) => setTimeout(r, 25));
        expect(ch.requests).toHaveLength(12);
        for (const r of ch.requests) await gate.respond(r.approval_id, approve({ by: "inbox:dana" }));
        const done = await Promise.all(waits);
        expect(done.every((a) => a.status === "approved")).toBe(true);
      } finally {
        await store.dropTables();
        await store.close();
      }
    },
    20_000,
  );
});
