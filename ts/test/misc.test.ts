import { describe, expect, it } from "vitest";
import { defaultFetch, env, renderArgs, required } from "../src/channel/util.js";
import { fromBase64, hmacSha256, timingSafeEqual, toHex, verifyStandardWebhook } from "../src/crypto/index.js";
import { PolicyError } from "../src/errors.js";
import { lintPolicy } from "../src/policy/lint.js";
import { Policy } from "../src/policy/policy.js";
import { runPolicyTests } from "../src/policy/tests.js";
import { slack } from "../src/slack/index.js";
import { webhook } from "../src/webhook/index.js";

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

describe("channel utilities and config", () => {
  it("env, required, renderArgs, defaultFetch", () => {
    process.env.VIEWPORT_HITL_TEST_X = "1";
    expect(env("VIEWPORT_HITL_TEST_X")).toBe("1");
    expect(env("VIEWPORT_HITL_TEST_MISSING")).toBeUndefined();
    expect(() => required(undefined, "Thing", "ENV_X")).toThrow(/ENV_X/);
    expect(renderArgs({ a: "x".repeat(50) }, 10)).toMatchObject({ truncated: true });
    expect(renderArgs({ a: 1 }, 100)).toMatchObject({ truncated: false });
    expect(typeof defaultFetch()).toBe("function");
  });

  it("slack and webhook fail clearly without config or destination", async () => {
    const s = slack({
      token: "t",
      signingSecret: "s",
      fetch: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ ok: false, error: "channel_not_found" }),
        text: async () => "",
      }),
    });
    const r = {
      approval_id: "a",
      tool: "t",
      args: {},
      args_digest: "d",
      digest: "d",
      risk: 0,
      rules: [],
      reason: "",
      requester: null,
      tenant: null,
      expires_at: "",
      approver: "x",
      to: null,
      edits: false,
      answers: ["approve", "deny"] as const,
    };
    await expect(s.deliver?.(r, {})).rejects.toThrow(/No Slack destination/);
    await expect(s.deliver?.({ ...r, to: "#c" }, {})).rejects.toThrow(/channel_not_found/);
    const w = webhook({ secret: "s" });
    expect(w.deliver).toBeUndefined();
    const failing = webhook({
      url: "https://h",
      secret: "s",
      fetch: async () => ({ ok: false, status: 500, json: async () => ({}), text: async () => "" }),
    });
    await expect(failing.deliver?.(r, {})).rejects.toThrow(/answered 500/);
    delete process.env.VIEWPORT_HITL_SLACK_SIGNING_SECRET;
    const rec = slack({ token: "t" }).receiver?.();
    await expect(
      rec?.verify({ method: "POST", path: "", headers: new Headers(), body: "", query: new URLSearchParams() }, 0),
    ).rejects.toThrow(/signing secret/);
  });

  it("crypto helpers", async () => {
    expect(timingSafeEqual("abc", "abc")).toBe(true);
    expect(timingSafeEqual("abc", "abd")).toBe(false);
    expect(timingSafeEqual("abc", "abcd")).toBe(false);
    expect(toHex(await hmacSha256(new Uint8Array([1, 2]), "m"))).toHaveLength(64);
    expect(fromBase64("AQI")).toEqual(new Uint8Array([1, 2]));
    const bad = new Headers({ "webhook-id": "1", "webhook-timestamp": "nope", "webhook-signature": "v1,x" });
    expect(await verifyStandardWebhook("s", bad, "", 0)).toMatchObject({ code: "hitl.signature_invalid" });
    expect(await verifyStandardWebhook("s", new Headers(), "", 0)).toMatchObject({ code: "hitl.signature_missing" });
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
