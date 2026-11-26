import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { Gate, type IdentityResolver } from "../src/gate.js";
import { MemoryStore } from "../src/store/memory.js";
import { inbox, waitFor } from "./helpers.js";

const policy = {
  approvers: { finance: { channel: "slack" } },
  rules: { r: { ask: "issue_refund", approver: "finance" } },
};
const dir: Record<string, string> = { "slack:UDANA": "dana", "user:42": "dana" };

async function answer(identities: IdentityResolver, clock = new FakeClock()) {
  const gate = new Gate(policy, {
    store: new MemoryStore(),
    clock,
    ids: new SequentialIds(),
    channels: [inbox("slack")],
    identities,
    identitiesTimeoutMs: 1000,
  });
  const p = await gate.authorize(
    { tool: "issue_refund", args: { amount: 9 }, call_id: "c1", actor: { id: "user:42" } },
    { wait: false },
  );
  return { gate, id: p.approval?.id as string, clock };
}

describe("H4: an identity resolver failure rejects, never falls back to raw ids", () => {
  it("a working resolver catches self-approval", async () => {
    const { gate, id } = await answer(async (p) => dir[p] ?? null);
    expect(await gate.respond(id, approve({ by: "slack:UDANA" }))).toMatchObject({
      status: "rejected",
      code: "hitl.self_approval",
    });
  });

  it("throws, returns no string, or times out: hitl.identity_unavailable", async () => {
    for (const fn of [
      async (p: string) => {
        if (p.startsWith("slack:")) throw new Error("ldap down");
        return dir[p] ?? null;
      },
      async (p: string) => (p.startsWith("slack:") ? null : (dir[p] ?? null)),
      async (p: string) => (p === "user:42" ? 42 : "dana") as never,
    ]) {
      const { gate, id } = await answer(fn);
      expect(await gate.respond(id, approve({ by: "slack:UDANA" }))).toMatchObject({
        status: "rejected",
        code: "hitl.identity_unavailable",
      });
      expect((await gate.get(id))?.status).toBe("pending");
    }
    const { gate, id, clock } = await answer(
      async (p) => (p.startsWith("slack:") ? new Promise<string>(() => {}) : dir[p]) as never,
    );
    const r = gate.respond(id, approve({ by: "slack:UDANA" }));
    await waitFor(() => clock.pending > 0, "the identity lookup timer");
    clock.advance(1000);
    expect(await r).toMatchObject({ status: "rejected", code: "hitl.identity_unavailable" });
  });

  it("a map without an entry compares the raw id", async () => {
    const { gate, id } = await answer({ "user:42": "dana" });
    expect((await gate.respond(id, approve({ by: "slack:UBOB" }))).status).toBe("accepted");
  });
});
