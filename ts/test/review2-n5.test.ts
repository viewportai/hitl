import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { inbox, testGate } from "./helpers.js";

describe("N5: review assignment is a maximum matching (review b3)", () => {
  it("ops=[dana, ed], security=[dana]: dana then ed approves", async () => {
    const { gate } = testGate(
      {
        approvers: {
          ops: { channel: "inbox", members: ["inbox:dana", "inbox:ed"] },
          security: { channel: "inbox", members: ["inbox:dana"] },
        },
        rules: { r: { ask: "deploy", approver: ["ops", "security"] } },
      },
      { channels: [inbox()] },
    );
    const p = await gate.authorize({ tool: "deploy", call_id: "c1" }, { wait: false });
    const id = p.approval?.id as string;
    await gate.respond(id, approve({ by: "inbox:dana" }));
    expect((await gate.get(id))?.status).toBe("pending");
    await gate.respond(id, approve({ by: "inbox:ed" }));
    expect((await gate.get(id))?.status).toBe("approved");
  });

  it("quorum slots: two people fill a quorum-2 requirement and a third covers the other", async () => {
    const { gate } = testGate(
      {
        approvers: {
          board: { channel: "inbox", members: ["inbox:a", "inbox:b", "inbox:c"], quorum: 2 },
          legal: { channel: "inbox", members: ["inbox:a"] },
        },
        rules: { r: { ask: "wire", approver: ["board", "legal"] } },
      },
      { channels: [inbox()] },
    );
    const p = await gate.authorize({ tool: "wire", call_id: "c1" }, { wait: false });
    const id = p.approval?.id as string;
    for (const by of ["inbox:a", "inbox:b"]) await gate.respond(id, approve({ by }));
    expect((await gate.get(id))?.status).toBe("pending");
    await gate.respond(id, approve({ by: "inbox:c" }));
    expect((await gate.get(id))?.status).toBe("approved");
  });
});
