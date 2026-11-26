import { FakeClock } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { Gate } from "../src/gate.js";
import { PostgresStore } from "../src/postgres/index.js";

const dsn = process.env.VIEWPORT_HITL_TEST_POSTGRES_DSN;

describe("N3: lease expiry on the database clock", () => {
  it.skipIf(!dsn)("a gate whose clock runs 10 minutes ahead cannot take over a live lease on Postgres", async () => {
    const store = new PostgresStore(dsn as string, { prefix: `hitl_n3${process.pid}_` });
    try {
      const now = Date.now();
      const a = new Gate({ send: "allow" }, { store, clock: new FakeClock(now) });
      const skewed = new Gate({ send: "allow" }, { store, clock: new FakeClock(now + 10 * 60_000) });
      const action = { tool: "send", args: {}, call_id: "c1" };
      const first = await a.authorize(action, { adapter: "x" });
      expect(first.granted).toBe(true);
      const second = await skewed.authorize(action, { adapter: "x" });
      expect(second.code).toBe("hitl.execution_in_progress");
      const lease = (await store.getExecution(first.executionKey as string))?.lease_until as number;
      expect(Math.abs(lease - (Date.now() + 5 * 60_000))).toBeLessThan(60_000);
    } finally {
      await store.dropTables();
      await store.close();
    }
  });
});
