import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { jsonSchema, tool } from "ai";
import { describe, expect, it } from "vitest";
import { approval } from "../src/ai-sdk/index.js";
import { approve } from "../src/approvers/index.js";
import { Gate } from "../src/gate.js";
import { MemoryStore } from "../src/store/memory.js";
import { inbox, waitFor } from "./helpers.js";

describe("R2: one failed renewal does not end keep-alive (review c2)", () => {
  it("an ECONNRESET on the first renew is retried; a replay at +8m is refused; one refund", async () => {
    const clock = new FakeClock();
    const store = new MemoryStore();
    const take = store.takeoverExecution.bind(store);
    let glitches = 1;
    store.takeoverExecution = async (...a: Parameters<typeof take>) => {
      if (a[4].expired === false && glitches-- > 0)
        throw Object.assign(new Error("ECONNRESET"), { code: "ECONNRESET" });
      return take(...a);
    };
    const gate = new Gate(
      { approvers: { finance: { channel: "inbox" } }, rules: { r: { ask: "issueRefund", approver: "finance" } } },
      { store, clock, ids: new SequentialIds(), channels: [inbox()] },
    );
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
    await s.toolApproval({ toolCall: { toolCallId: "call_1", toolName: "issueRefund", input: {} } });
    for await (const a of gate.pending()) await gate.respond(a.id, approve({ by: "inbox:dana" }));
    const exec = (s.tools.issueRefund as { execute: (a: unknown, o: unknown) => Promise<unknown> }).execute;
    const opts = { toolCallId: "call_1", messages: [] };
    const first = exec({}, opts);
    // Advance 8 minutes in 1 s steps so retries and renewals run on the fake clock.
    // Renewals and their retries all sleep on the clock: wait until the next one is scheduled before each step.
    for (let t = 0; t < 480; t += 20) {
      await waitFor(() => clock.pending > 0, "the next keep-alive or retry timer");
      clock.advance(20_000);
    }
    await waitFor(() => clock.pending > 0, "the last renewal to land");
    await expect(exec({}, opts)).rejects.toThrow(/already executing/);
    release();
    expect(await first).toBe("ok");
    expect(refunds).toBe(1);
    expect(glitches).toBeLessThan(0);
    await gate.idle();
  });
});
