import { describe, expect, it } from "vitest";
import { personOf } from "../src/approval/lifecycle.js";
import { approve } from "../src/approvers/index.js";
import { inbox, testGate } from "./helpers.js";

describe("N6: one shared-secret webhook channel is one person", () => {
  it("personOf maps webhook:<channel>:<by> to webhook:<channel>", () => {
    const r = (by: string, identity?: string) => ({
      id: "r",
      answer: "approve" as const,
      by,
      digest: "d",
      ...(identity ? { identity } : {}),
    });
    expect(personOf(r("webhook:ops:alice"))).toBe("webhook:ops");
    expect(personOf(r("webhook:webhook:bob", "x"))).toBe("webhook:webhook");
    expect(personOf(r("webhook:dana"))).toBe("webhook:dana");
    expect(personOf(r("slack:U1", "dana"))).toBe("dana");
  });

  it("two webhook senders count once toward two approvers", async () => {
    const { gate } = testGate(
      {
        approvers: { a: { channel: "hooks" }, b: { channel: "hooks" } },
        rules: { r: { ask: "x", approver: ["a", "b"] } },
      },
      { channels: [inbox("hooks")] },
    );
    const p = await gate.authorize({ tool: "x", call_id: "c1" }, { wait: false });
    const id = p.approval?.id as string;
    await gate.respond(id, approve({ by: "webhook:hooks:alice" }));
    await gate.respond(id, approve({ by: "webhook:hooks:bob" }));
    expect((await gate.get(id))?.status).toBe("pending");
  });
});
