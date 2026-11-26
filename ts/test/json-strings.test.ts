import { describe, expect, it } from "vitest";
import { Policy } from "../src/policy/policy.js";
import { testGate } from "./helpers.js";

/** HITL never reads string args as JSON (core parseJsonStrings: false). */
const policy = Policy.fromObject({
  default: "deny",
  rules: {
    "plain-string": { allow: "note", when: { args: { text: { json_schema: { type: "string" } } } } },
    "object-only": { allow: "pay", when: { args: { payload: { json_schema: { type: "object" } } } } },
    "path-into": { allow: "ship", when: { args: { order: { jsonpath: { "$.id": "A-1" } } } } },
    "path-root": { allow: "echo", when: { args: { text: { jsonpath: { $: "hello" } } } } },
  },
});

describe("policy conditions never parse strings as JSON", () => {
  it("json_schema type string matches a plain string; a string holding JSON is not an object", () => {
    expect(policy.evaluate({ tool: "note", args: { text: "hello" } }).effect).toBe("allow");
    expect(policy.evaluate({ tool: "note", args: { text: '{"a":1}' } }).effect).toBe("allow");
    expect(policy.evaluate({ tool: "pay", args: { payload: { a: 1 } } }).effect).toBe("allow");
    expect(policy.evaluate({ tool: "pay", args: { payload: '{"a":1}' } }).effect).toBe("deny");
  });

  it("jsonpath on a string resolves only $", () => {
    expect(policy.evaluate({ tool: "ship", args: { order: { id: "A-1" } } }).effect).toBe("allow");
    expect(policy.evaluate({ tool: "ship", args: { order: '{"id":"A-1"}' } }).effect).toBe("deny");
    expect(policy.evaluate({ tool: "echo", args: { text: "hello" } }).effect).toBe("allow");
  });

  it("invariant selectors do not parse either; the gate's input-schema check does not", async () => {
    const { gate } = testGate({
      rules: { all: { allow: "*" } },
      invariants: [{ name: "no x", never: { tool: "send", args: { body: { jsonpath: { "$.to": "x" } } } } }],
    });
    expect((await gate.authorize({ tool: "send", args: { body: { to: "x" } } })).status).toBe("denied");
    // JSON text is never parsed; a path into it is undecidable (core 60d7437), so a never selector fails closed.
    expect((await gate.authorize({ tool: "send", args: { body: '{"to":"x"}' } })).status).toBe("denied");
    expect((await gate.authorize({ tool: "send", args: { body: "plain text" } })).status).toBe("allowed");
    const typed = await gate.authorize(
      { tool: "pay", args: { amount: "5" } },
      { inputSchema: { type: "object", properties: { amount: { type: "number" } } } },
    );
    expect(typed.code).toBe("hitl.invalid_args");
  });
});

describe("JSON text that fails an object condition is unknown, so deny and ask still apply (core 60d7437)", () => {
  it("a deny rule with a json_schema object condition denies the JSON text", async () => {
    const p = Policy.fromObject({
      rules: {
        ok: { allow: "pay" },
        "no-objects": { deny: "pay", when: { args: { payload: { json_schema: { type: "object" } } } } },
        "check-objects": { ask: "ship", when: { args: { payload: { json_schema: { type: "object" } } } } },
        ships: { allow: "ship" },
      },
    });
    expect(p.evaluate({ tool: "pay", args: { payload: '{"a":1}' } }).effect).toBe("deny");
    expect(p.evaluate({ tool: "pay", args: { payload: "plain" } }).effect).toBe("allow");
    expect(p.evaluate({ tool: "ship", args: { payload: "[1,2]" } }).effect).toBe("ask");
  });
});
