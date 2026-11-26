import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { lintPolicy } from "../src/policy/lint.js";
import { Policy } from "../src/policy/policy.js";
import { web } from "../src/web/index.js";
import { webhook } from "../src/webhook/index.js";
import { inbox, testGate } from "./helpers.js";

describe("H2: one review satisfies one requirement", () => {
  it("rules routing to one approver merge into one requirement (max quorum)", () => {
    const p = Policy.fromObject({
      approvers: { finance: { channel: "inbox" } },
      rules: {
        a: { ask: "pay", approver: "finance" },
        b: { ask: "pay", approver: "finance", quorum: 2 },
      },
    });
    expect(p.evaluate({ tool: "pay" }).requirements).toEqual([
      { rule: "a", approver: "finance", quorum: 2, satisfied: false, rules: ["a", "b"] },
    ]);
  });

  it("explain lists every rule merged into a requirement", () => {
    const p = Policy.fromObject({
      approvers: { owner: { channel: "inbox" } },
      rules: {
        "outbound-texts": { ask: "send_sms", approver: "owner" },
        "texts-per-customer": { ask: "send_sms", approver: "owner" },
      },
    });
    expect(p.evaluate({ tool: "send_sms" }).explain()).toContain(
      "needs: owner x1 (outbound-texts, texts-per-customer)",
    );
  });

  it("two approvers need two people: one person eligible for both counts once", async () => {
    const { gate } = testGate(
      {
        approvers: { support: { channel: "inbox" }, finance: { channel: "inbox" } },
        rules: { r: { ask: "pay", approver: ["support", "finance"] } },
      },
      { channels: [inbox()] },
    );
    const p = await gate.authorize({ tool: "pay", call_id: "c1" }, { wait: false });
    const id = p.approval?.id as string;
    expect((await gate.respond(id, approve({ by: "inbox:dana" }))).status).toBe("accepted");
    expect((await gate.get(id))?.status).toBe("pending");
    expect((await gate.respond(id, approve({ by: "inbox:dana" }))).status).toBe("accepted");
    expect((await gate.get(id))?.status).toBe("pending");
    await gate.respond(id, approve({ by: "inbox:bob" }));
    expect((await gate.get(id))?.status).toBe("approved");
  });

  it("an identities resolver makes two accounts of one person count once", async () => {
    const { gate } = testGate(
      { approvers: { board: { channel: "inbox", quorum: 2 } }, rules: { r: { ask: "pay", approver: "board" } } },
      { channels: [inbox()], identities: async (p) => (p === "inbox:dana2" ? "inbox:dana" : p) },
    );
    const p = await gate.authorize({ tool: "pay", call_id: "c1" }, { wait: false });
    const id = p.approval?.id as string;
    await gate.respond(id, approve({ by: "inbox:dana" }));
    await gate.respond(id, approve({ by: "inbox:dana2" }));
    expect((await gate.get(id))?.status).toBe("pending");
  });

  it("a web link review counts only for the approver its link was signed for", async () => {
    const w = web({ baseUrl: "https://approve.example/a", secret: "s" });
    const { gate, clock } = testGate(
      {
        approvers: { support: { channel: "web" }, finance: { channel: "web" } },
        rules: { r: { ask: "pay", approver: ["support", "finance"] } },
      },
      { channels: [w] },
    );
    const p = await gate.authorize({ tool: "pay", call_id: "c1" }, { wait: false });
    const a = p.approval as NonNullable<typeof p.approval>;
    const url = await w.link(gate.request(a, "finance"), { answer: "approve", subject: "dana" });
    const token = new URL(url).searchParams.get("token") as string;
    void clock;
    const res = await gate.webhooks()(
      new Request("https://x.test/web", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: `token=${encodeURIComponent(token)}`,
      }),
    );
    expect((await res.json()).status).toBe("accepted");
    const after = await gate.get(a.id);
    expect(after?.requirements.map((r) => [r.approver, r.satisfied])).toEqual([
      ["support", false],
      ["finance", true],
    ]);
  });

  it("a quorum over one shared webhook secret is a load error (N6, was a warning)", () => {
    const p = Policy.fromObject({
      approvers: { ops: { channel: "hooks", quorum: 2 } },
      rules: { r: { ask: "x", approver: "ops" } },
    });
    const kind = webhook({ name: "hooks", secret: "s" }).kind as string;
    expect(lintPolicy(p, { channelKinds: { hooks: kind } })).toContainEqual(
      expect.objectContaining({ level: "error", code: "shared_secret_quorum" }),
    );
    expect(() =>
      testGate(
        { approvers: { ops: { channel: "webhook", quorum: 2 } }, rules: { r: { ask: "x", approver: "ops" } } },
        { channels: [webhook({ secret: "s" })] },
      ),
    ).toThrow(expect.objectContaining({ issues: [expect.objectContaining({ code: "shared_secret_quorum" })] }));
  });
});
