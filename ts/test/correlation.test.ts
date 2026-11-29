import { describe, expect, it } from "vitest";
import { checkInvariants } from "../src/invariants/evaluate.js";
import { parseInvariants } from "../src/invariants/schema.js";

const inv = (kind: "after" | "not_after", same: unknown = "$.call_id") =>
  parseInvariants([
    { name: "i", each: { tool: "send" }, [kind]: { approval: { tool: "send", status: "approved" } }, same },
  ]);
const send = (over: Record<string, unknown> = {}) => ({ tool: "send", args: { to: "a" }, ...over });
const approval = (over: Record<string, unknown> = {}) => ({
  type: "approval",
  tool_name: "send",
  status: "approved",
  ...over,
});
const status = (invs: ReturnType<typeof inv>, action: ReturnType<typeof send>, history: unknown[], extra = {}) =>
  checkInvariants(invs, action, { history: { thread: history as never }, ...extra })[0]?.status;

describe("same: $.call_id against approval events (core correlation rule)", () => {
  it("tool_call_id correlates with the guarded event id; the gate's own outcome carries it", () => {
    expect(status(inv("after"), send(), [approval({ tool_call_id: "t1" })], { toolCallId: "t1" })).toBe("pass");
    expect(status(inv("after"), send(), [approval({ tool_call_id: "t1" })], { toolCallId: "t2" })).toBe("violated");
    expect(status(inv("after"), send(), [approval({ tool_call_id: "t1" })])).toBe("violated");
    expect(status(inv("after"), send(), [], { toolCallId: "t9", self: "approved" })).toBe("pass");
    // An approval with a call_id never matches a call without one by order.
    expect(status(inv("after"), send(), [approval({ call_id: "c1" })])).toBe("violated");
  });

  it("not_after uses the same correlation; other same paths still apply and fail closed", () => {
    expect(status(inv("not_after"), send({ call_id: "c1" }), [approval({ call_id: "c1" })])).toBe("violated");
    expect(status(inv("not_after"), send({ call_id: "c1" }), [approval({ call_id: "c2" })])).toBe("pass");
    const both = inv("after", ["$.call_id", "$.args.to"]);
    expect(status(both, send(), [approval({ args: { to: "a" } })])).toBe("pass");
    expect(status(both, send(), [approval({ args: { to: "b" } })])).toBe("violated");
    expect(status(both, send({ args: {} }), [approval({ args: { to: "a" } })])).toBe("violated");
  });

  it("calls correlated by id do not consume id-less approvals", () => {
    const history = [
      approval(),
      approval({ call_id: "c1" }),
      { type: "tool_call", tool_name: "send", call_id: "c1", ok: true },
    ];
    expect(status(inv("after"), send(), history)).toBe("pass");
  });
});

describe("unknown never produces an allow in invariants", () => {
  const typed = (kind: "after" | "not_after") =>
    parseInvariants([
      { name: "i", each: { tool: "send" }, [kind]: { tool: "check", args: { score: { gt: 5 } } }, same: "$.args.to" },
    ]);
  const event = (score: unknown) => ({ type: "tool_call", tool_name: "check", args: { to: "a", score } });
  it("an earlier event that might match counts for not_after and satisfies no after", () => {
    expect(status(typed("not_after"), send(), [event("9")])).toBe("violated");
    expect(status(typed("not_after"), send(), [event(1)])).toBe("pass");
    expect(status(typed("after"), send(), [event("9")])).toBe("violated");
    expect(status(typed("after"), send(), [event(9)])).toBe("pass");
  });
});

describe("runtime did-you-mean for a field pattern used as an operator", () => {
  it("names the likely operator in the indeterminate reason", async () => {
    const { Policy } = await import("../src/policy/policy.js");
    const p = Policy.fromObject({ rules: { r: { ask: "pay", when: { args: { to: { in: ["evil"] } } } } } });
    expect(p.evaluate({ tool: "pay", args: { to: "evil" } }).reason).toMatch(/did you mean any_of/);
  });
});

describe("invariant tool selectors with an undecidable tool name", () => {
  const byTool = (kind: "after" | "not_after") =>
    parseInvariants([{ name: "i", each: { tool: "send" }, [kind]: { tool: "/fs/**" }, same: "$.args.to" }]);
  const call = (tool_name: string) => ({ type: "tool_call", tool_name, args: { to: "a" } });
  it("might match: it counts for not_after and satisfies no after", () => {
    for (const name of ["/../fs/secrets/read", "/fs/secrets\u0000/read"]) {
      expect(status(byTool("not_after"), send(), [call(name)])).toBe("violated");
      expect(status(byTool("after"), send(), [call(name)])).toBe("violated");
    }
    expect(status(byTool("not_after"), send(), [call("/fs/secrets/read")])).toBe("violated");
    expect(status(byTool("after"), send(), [call("/fs/secrets/read")])).toBe("pass");
    expect(status(byTool("not_after"), send(), [call("/other/read")])).toBe("pass");
  });
});
