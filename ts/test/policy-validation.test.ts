import { describe, expect, it } from "vitest";
import { PolicyError } from "../src/errors.js";
import { lintPolicy } from "../src/policy/lint.js";
import { Policy } from "../src/policy/policy.js";
import { runPolicyTests } from "../src/policy/tests.js";

const codes = (doc: Record<string, unknown>): string[] => {
  try {
    Policy.fromObject(doc);
  } catch (e) {
    return (e as PolicyError).issues.map((i) => `${i.path}:${i.code}`);
  }
  return [];
};

describe("policy validation", () => {
  it("reports every problem with a path", () => {
    expect(codes({ version: 2, default: "maybe", rules: [] })).toEqual(
      expect.arrayContaining(["version:version", "default:enum", "rules:type"]),
    );
    expect(codes({ approvers: { a: { to: 1 } } })).toContain("approvers.a.channel:required");
    expect(
      codes({
        approvers: {
          a: {
            channel: "x",
            to: 3,
            members: ["nocolon"],
            quorum: 0,
            timeout: "1 hour",
            on_timeout: "maybe",
            self_approval: 1,
            escalate: 2,
            bogus: 1,
          },
        },
      }),
    ).toEqual(
      expect.arrayContaining([
        "approvers.a.to:type",
        "approvers.a.members:type",
        "approvers.a.quorum:type",
        "approvers.a.timeout:duration_invalid",
        "approvers.a.on_timeout:enum",
        "approvers.a.self_approval:type",
        "approvers.a.escalate:type",
        "approvers.a.bogus:unknown_key",
      ]),
    );
    expect(codes({ approvers: "x", risk: [1], tests: {} })).toEqual(
      expect.arrayContaining(["approvers:type", "risk:type", "tests:type"]),
    );
    expect(
      codes({
        rules: {
          r: {
            ask: "x",
            limit: { max: -1, sum: "$.args.a", by: "nope", unit: "eur", what: 1 },
            reason: 3,
            edits: "yes",
          },
        },
      }),
    ).toEqual(
      expect.arrayContaining([
        "rules.r.limit.max:type",
        "rules.r.limit.per:required",
        "rules.r.limit.by:path_invalid",
        "rules.r.limit.unit:enum",
        "rules.r.limit.what:unknown_key",
        "rules.r.reason:type",
        "rules.r.edits:type",
      ]),
    );
    expect(
      codes({ rules: { r: 5, "bad id!": { allow: "x" }, l: { ask: "x", limit: "n" }, t: { allow: [] } } }),
    ).toEqual(
      expect.arrayContaining([
        "rules.r:type",
        'rules["bad id!"]:name_invalid',
        "rules.l.limit:type",
        "rules.t.allow:type",
      ]),
    );
    expect(
      codes({ rules: { a: { ask: "x", approver: "e" } }, approvers: { e: { channel: "c", escalate: "ghost" } } }),
    ).toContain("approvers.e.escalate:unknown_approver");
    expect(
      codes({
        tests: [
          1,
          { action: {} },
          { action: { tool: "x" }, expect: "maybe" },
          { action: { tool: "x" }, expect: { effect: "allow", extra: 1 }, facts: 2 },
        ],
      }),
    ).toEqual(
      expect.arrayContaining([
        "tests[0]:type",
        "tests[1].action:type",
        "tests[2].expect:type",
        "tests[3].expect.extra:unknown_key",
        "tests[3].facts:type",
      ]),
    );
    expect(() =>
      Policy.fromDocuments([Policy.document("rules: { a: allow }"), Policy.document("rules: { a: deny }")]),
    ).toThrow(/also defined/);
    expect(() =>
      Policy.fromDocuments([
        Policy.document("approvers: { a: { channel: x } }"),
        Policy.document("approvers: { a: { channel: y } }"),
      ]),
    ).toThrow(/defined twice/);
    expect(() => Policy.from(5 as never)).toThrow(/expected a policy/);
    expect(() => Policy.load("/definitely/not/here")).toThrow(PolicyError);
  });

  it("explains, lints and runs policy tests", () => {
    const p = Policy.parse(`
default: allow
approvers: { fin: { channel: slack, on_timeout: allow } }
rules:
  reads: { allow: get_x }
  shadow: { deny: get_x }
  money: { ask: pay, approver: fin, when: { args: { nothere: { gt: 1 } } } }
tests:
  - { action: { tool: get_x }, expect: { effect: deny, rules: [shadow], approvers: [] } }
  - { action: { tool: pay, args: { nothere: 5 } }, expect: { effect: ask, approvers: [someone] } }
`);
    const lint = lintPolicy(p, {
      channels: ["terminal"],
      tools: [{ name: "pay", input_schema: { properties: { amount: {} } } }, { name: "zzz" }],
    }).map((f) => f.code);
    expect(lint).toEqual(
      expect.arrayContaining([
        "default_allow",
        "fail_open_timeout",
        "allow_shadowed",
        "approver_unreachable",
        "tool_uncovered",
        "dead_path",
      ]),
    );
    const results = runPolicyTests(p);
    expect(results.map((r) => r.passed)).toEqual([true, false]);
    expect(results[1]?.failures[0]).toMatch(/approvers/);
    expect(p.evaluate({ tool: "pay", args: { nothere: 5 } }).explain()).toContain("needs: fin x1 (money)");
  });
});

describe("policy issue hints", () => {
  it("say did-you-mean exactly once (in the suggestion, not the message)", async () => {
    const { formatIssue } = await import("@viewportai/core");
    const { Policy } = await import("../src/policy/policy.js");
    const issuesOf = (doc: Record<string, unknown>) => {
      try {
        Policy.fromObject(doc);
      } catch (e) {
        return (e as { issues: Parameters<typeof formatIssue>[0][] }).issues;
      }
      return [];
    };
    const lines = [
      ...issuesOf({ rules: { r: { allow: "x" } }, rsk: [] }),
      ...issuesOf({ rules: { r: { ask: "x", approver: "finanse" } }, approvers: { finance: { channel: "terminal" } } }),
    ].map((i) => formatIssue(i));
    expect(lines).toHaveLength(2);
    for (const l of lines) expect(l.match(/Did you mean/g) ?? []).toHaveLength(1);
    expect(lines.join("\n")).toMatch(/Did you mean "risk"/);
    expect(lines.join("\n")).toMatch(/Did you mean "finance"/);
  });
});

describe("operator names core does not know", () => {
  it("fail at load with the file, line and path, and suggest the operator", async () => {
    const { mkdtempSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const file = join(mkdtempSync(join(tmpdir(), "hitl-op-")), "pay.yaml");
    writeFileSync(file, "rules:\n  big:\n    ask: pay\n    when:\n      args:\n        amount: { greater: 5 }\n");
    let err: PolicyError | undefined;
    try {
      Policy.load(file);
    } catch (e) {
      err = e as PolicyError;
    }
    expect(err?.issues).toEqual([
      expect.objectContaining({
        path: "rules.big.when.args.amount.greater",
        code: "unknown_operator",
        suggestion: "gt",
        file,
        line: 6,
      }),
    ]);
  });

  it("leave ordinary field names alone, and `fields` matches a field named like one", () => {
    const p = Policy.fromObject({
      rules: {
        a: { allow: "x", when: { args: { limits: { max: 5, min: 1 }, in: "eu" } } },
        b: { allow: "y", when: { args: { fields: { greater: 5 } } } },
      },
    });
    expect(p.evaluate({ tool: "x", args: { limits: { max: 5, min: 1 }, in: "eu" } }).effect).toBe("allow");
    expect(p.evaluate({ tool: "y", args: { greater: 5 } }).effect).toBe("allow");
  });
});

describe("a misspelled field in an ask or deny condition", () => {
  const policy = {
    approvers: { finance: { channel: "inbox" } },
    rules: {
      refunds: { allow: "issue_refund" },
      large: { ask: "issue_refund", approver: "finance", when: { args: { amout: { gt: 50 } } } },
    },
  };
  const schema = {
    type: "object",
    properties: { order_id: { type: "string" }, amount: { type: "number" } },
    required: ["order_id", "amount"],
  };

  it("denies at run time with hitl.policy_invalid (never allows), naming the likely field", async () => {
    const { Gate } = await import("../src/gate.js");
    const gate = new Gate(policy, { channels: [{ name: "inbox", deliver: async () => undefined }] });
    let ran = 0;
    const refund = gate.tool({
      name: "issue_refund",
      input_schema: schema,
      execute: async () => {
        ran++;
        return "ok";
      },
    });
    await expect(refund({ order_id: "A", amount: 900 })).rejects.toMatchObject({
      authorization: { code: "hitl.policy_invalid" },
    });
    const r = await gate.authorize(
      { tool: "issue_refund", args: { order_id: "A", amount: 900 } },
      { wait: false, inputSchema: schema },
    );
    expect(r.code).toBe("hitl.policy_invalid");
    expect(r.decision.reason).toBe("rule large: args.amout is not a field of issue_refund; did you mean amount?");
    expect(ran).toBe(0);
  });

  it("a correct path is unaffected, and a schema that allows other fields is not checked", async () => {
    const { Gate } = await import("../src/gate.js");
    const fixed = {
      ...policy,
      rules: { ...policy.rules, large: { ...policy.rules.large, when: { args: { amount: { gt: 50 } } } } },
    };
    const gate = new Gate(fixed, { channels: [{ name: "inbox", deliver: async () => undefined }] });
    expect(
      (
        await gate.authorize(
          { tool: "issue_refund", args: { order_id: "A", amount: 900 }, call_id: "c1" },
          { wait: false, inputSchema: schema },
        )
      ).status,
    ).toBe("pending");
    const open = new Gate(policy, { channels: [{ name: "inbox", deliver: async () => undefined }] });
    const r = await open.authorize(
      { tool: "issue_refund", args: { order_id: "A", amount: 900 }, call_id: "c1" },
      { wait: false, inputSchema: { ...schema, additionalProperties: true } },
    );
    expect(r.code).not.toBe("hitl.policy_invalid");
  });

  it("check reports it as an error on an ask or deny rule", () => {
    const findings = lintPolicy(Policy.fromObject(policy), {
      tools: [{ name: "issue_refund", input_schema: schema }],
    });
    expect(findings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ level: "error", code: "dead_path", path: "rules.large.when" }),
      ]),
    );
  });
});
