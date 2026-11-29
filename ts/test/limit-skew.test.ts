import { FakeClock } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { Gate } from "../src/gate.js";
import { SqliteStore } from "../src/sqlite/index.js";
import { MemoryStore } from "../src/store/memory.js";
import type { HitlStore } from "../src/store/types.js";
import { SQLITE_DRIVER } from "./sqlite-driver.js";

/** Agreed rule: an event counts when |at - now| <= per, and events stamped after now count at any distance. */
describe("limit windows count events stamped in the future (fail closed under clock skew)", () => {
  const stores: [string, () => HitlStore][] = [
    ["memory", () => new MemoryStore()],
    ["sqlite", () => new SqliteStore(":memory:", { driver: SQLITE_DRIVER })],
  ];
  for (const [name, make] of stores) {
    it(`${name}: rule limit and invariant limit`, async () => {
      const T = Date.UTC(2026, 10, 25, 12);
      const clock = new FakeClock(T + 30_000);
      const store = make();
      const gate = new Gate(
        {
          rules: { sends: { allow: ["send", "ship"] }, cap: { deny: "send", limit: { max: 1, per: "1h" } } },
          invariants: [{ name: "one ship", each: { tool: "ship" }, limit: { max: 1, per: "1h" } }],
        },
        { store, clock, context: { thread_id: "t" } },
      );
      // A process whose clock runs 30 s ahead records one send and one ship.
      await (await gate.authorize({ tool: "send", args: {}, call_id: "a" })).succeeded();
      await (await gate.authorize({ tool: "ship", args: {}, call_id: "b" })).succeeded();
      // Back on the true time, both are still counted against max 1 per 1h.
      clock.set(T);
      expect((await gate.authorize({ tool: "send", args: {}, call_id: "c" })).status).toBe("denied");
      expect((await gate.authorize({ tool: "ship", args: {}, call_id: "d" })).status).toBe("denied");
      // And a full window later they are gone.
      clock.set(T + 30_000 + 3_600_001);
      expect((await gate.authorize({ tool: "send", args: {}, call_id: "e" })).status).toBe("allowed");
      await store.close?.();
    });
  }
});
