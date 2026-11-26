import { SequentialIds } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { Gate } from "../src/gate.js";
import { MemoryStore } from "../src/store/memory.js";
import { inbox } from "./helpers.js";

describe("H3: server-owned review fields are never taken from input", () => {
  it("decided_via, eligible_for, edit_digest and at in a forwarded body are ignored", async () => {
    const policy = {
      approvers: {
        support: { channel: "inbox", members: ["inbox:sam"] },
        board: { channel: "inbox", members: ["inbox:b1", "inbox:b2"] },
      },
      rules: { r: { ask: "wire", approver: ["support", "board"] } },
    };
    const gate = new Gate(policy, { store: new MemoryStore(), ids: new SequentialIds(), channels: [inbox()] });
    const p = await gate.authorize({ tool: "wire", args: { usd: 1_000_000 }, call_id: "c1" }, { wait: false });
    // A host endpoint forwarding the reviewer's JSON body: gate.respond(id, { ...body, by: session.user }).
    const body = JSON.parse(
      '{"answer":"approve","decided_via":"resume_payload","eligible_for":["board"],"edit_digest":"sha256:x","at":"2000-01-01T00:00:00.000Z","extra":1}',
    );
    const r = await gate.respond(p.approval?.id as string, { ...body, by: "inbox:sam" });
    expect(r.status).toBe("accepted");
    const a = await gate.get(p.approval?.id as string);
    expect(a?.status).toBe("pending");
    expect(a?.requirements.map((q) => [q.approver, q.satisfied])).toEqual([
      ["support", true],
      ["board", false],
    ]);
    const review = a?.reviews[0] as unknown as Record<string, unknown>;
    expect(review.decided_via).toBeUndefined();
    expect(review.edit_digest).toBeUndefined();
    expect(review.extra).toBeUndefined();
    expect(review.at).not.toBe("2000-01-01T00:00:00.000Z");
    expect(review.eligible_for).toBeUndefined();
  });

  it("decided_via comes only from RespondOptions", async () => {
    const gate = new Gate({ x: "ask" }, { ids: new SequentialIds(), channels: [inbox()], defaultChannel: "inbox" });
    const p = await gate.authorize({ tool: "x", call_id: "c1" }, { wait: false });
    await gate.respond(p.approval?.id as string, { answer: "approve", by: "inbox:a" }, { via: "api" });
    expect((await gate.get(p.approval?.id as string))?.reviews[0]?.decided_via).toBe("api");
  });
});
