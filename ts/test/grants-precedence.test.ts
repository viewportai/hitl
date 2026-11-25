import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { ActionDenied } from "../src/errors.js";
import { inbox, testGate } from "./helpers.js";

const policy = { rules: { discounts: { ask: "apply_discount", edits: true } } };
const act = (call: string, percent = 40) => ({
  tool: "apply_discount",
  args: { percent },
  call_id: call,
  context: { thread_id: "t" },
});

describe("an approval of the call's own takes precedence over grants (security)", () => {
  it("edit + remember: the call runs once with the edited args and consumes its approval", async () => {
    const { gate } = testGate(policy, { channels: [inbox()] });
    const p = await gate.authorize(act("c1"), { wait: false });
    await gate.respond(
      p.approval?.id as string,
      approve({ by: "inbox:ana", edited_args: { percent: 25 }, remember: { scope: "thread", match: "tool" } }),
    );
    const run = await gate.authorize(act("c1"), { wait: false });
    expect(run.status).toBe("approved");
    expect(run.args).toEqual({ percent: 25 });
    expect(run.approval?.consumed_at).not.toBeNull();
    await run.succeeded();
    // The same call again never runs twice, grant or not.
    expect((await gate.authorize(act("c1"), { wait: false })).code).toBe("hitl.already_used");
    // Redeem with the edited args finds the same (now used) approval, not the grant.
    expect((await gate.redeem({ ...act("c1"), args: { percent: 25 } })).code).toBe("hitl.already_used");
  });

  it("remember without an edit: the approval is consumed (approved, not allowed)", async () => {
    const { gate } = testGate(policy, { channels: [inbox()] });
    const p = await gate.authorize(act("c1"), { wait: false });
    await gate.respond(
      p.approval?.id as string,
      approve({ by: "inbox:ana", remember: { scope: "thread", match: "tool" } }),
    );
    const run = await gate.authorize(act("c1"), { wait: false });
    expect(run.status).toBe("approved");
    expect(run.approval?.consumed_at).not.toBeNull();
  });

  it("a different later call in scope is covered by the grant", async () => {
    const ch = inbox();
    const { gate } = testGate(policy, { channels: [ch] });
    const p = await gate.authorize(act("c1"), { wait: false });
    await gate.respond(
      p.approval?.id as string,
      approve({ by: "inbox:ana", remember: { scope: "thread", match: "tool" } }),
    );
    const later = await gate.authorize(act("c2", 10), { wait: false });
    expect(later.status).toBe("allowed");
    expect(later.decision.rules[0]).toMatch(/^grant:/);
    expect(ch.requests).toHaveLength(1);
  });
});

describe("small API fixes", () => {
  it("suspend mode needs no key for an action the policy allows", async () => {
    const { gate } = testGate({ rules: { ok: { allow: "read" }, w: { ask: "write" } } }, { channels: [inbox()] });
    expect((await gate.authorize({ tool: "read" }, { wait: false })).status).toBe("allowed");
    await expect(gate.authorize({ tool: "write" }, { wait: false })).rejects.toMatchObject({
      code: "hitl.key_required",
    });
  });

  it("ActionDenied carries the full Authorization (decision and code)", async () => {
    const { gate } = testGate({ rules: { no: { deny: "x", reason: "Never" } } });
    const auth = await gate.authorize({ tool: "x" });
    try {
      auth.raiseForStatus();
    } catch (e) {
      expect(e).toBeInstanceOf(ActionDenied);
      expect((e as ActionDenied).authorization.decision.reason).toBe("Never");
    }
    expect.assertions(2);
  });
});
