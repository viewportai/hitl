import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { answer, check, explain, init, pending, receiptsVerify, test } from "../src/cli/commands.js";
import { Gate } from "../src/gate.js";
import { sqlite } from "../src/sqlite/index.js";
import { SQLITE_DRIVER } from "./sqlite-driver.js";

function io() {
  const out: string[] = [];
  const err: string[] = [];
  return { out, err, io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l) } };
}

function workspace(policy: string, tests?: string) {
  const dir = mkdtempSync(join(tmpdir(), "hitl-cli-"));
  mkdirSync(join(dir, "policies"));
  writeFileSync(join(dir, "policies", "refunds.yaml"), policy);
  if (tests) writeFileSync(join(dir, "policies", "refunds.test.yaml"), tests);
  return dir;
}

const POLICY = `
approvers:
  finance: { channel: terminal, on_timeout: allow }
rules:
  refunds: { allow: issue_refund }
  large:
    ask: issue_refund
    when: { args: { amount: { gt: 50 } } }
    approver: finance
    reason: Big refund
tests:
  - action: { tool: issue_refund, args: { amount: 20 } }
    expect: allow
`;

describe("viewport-hitl", () => {
  it("check reports lint findings and fails on errors", () => {
    const dir = workspace(POLICY);
    const a = io();
    expect(check([join(dir, "policies")], {}, a.io)).toBe(0);
    expect(a.out.join("\n")).toContain("fail_open_timeout");
    const b = io();
    expect(check([join(dir, "policies")], { channels: ["slack"] }, b.io)).toBe(1);
    expect(b.err.join("\n")).toContain("approver_unreachable");
    const bad = workspace("rules: { r: { allow: x, wehn: {} } }");
    const c = io();
    expect(check([join(bad, "policies")], {}, c.io)).toBe(1);
    expect(c.err.join("\n")).toMatch(/refunds.yaml:1:\d+ .*wehn/);
  });

  it("check --tools flags uncovered tools", () => {
    const dir = workspace(POLICY);
    writeFileSync(
      join(dir, "tools.json"),
      JSON.stringify([{ name: "issue_refund", input_schema: { properties: { amount: {} } } }, "delete_user"]),
    );
    const a = io();
    check([join(dir, "policies")], { tools: join(dir, "tools.json") }, a.io);
    expect(a.out.join("\n")).toContain('no rule mentions tool "delete_user"');
  });

  it("explain prints the trace", () => {
    const dir = workspace(POLICY);
    const a = io();
    expect(
      explain(
        [join(dir, "policies")],
        { tool: "issue_refund", args: '{"amount": 900}', context: ["env=production"] },
        a.io,
      ),
    ).toBe(0);
    expect(a.out[0]).toMatch(/^ASK by large: Big refund/);
  });

  it("test runs inline and *.test.yaml tests", () => {
    const dir = workspace(
      POLICY,
      "tests:\n  - { name: big asks, action: { tool: issue_refund, args: { amount: 900 } }, expect: { effect: ask, rules: [large] } }\n  - { name: wrong, action: { tool: x }, expect: allow }\n",
    );
    const a = io();
    expect(test([join(dir, "policies")], a.io)).toBe(1);
    expect(a.out).toContain("pass big asks");
    expect(a.err.join("\n")).toContain("FAIL wrong");
  });

  it("init writes a starter policy that loads", () => {
    const dir = workspace(POLICY);
    writeFileSync(
      join(dir, "tools.json"),
      JSON.stringify({ tools: [{ name: "get_order" }, { name: "issue_refund" }, { name: "mcp__db__list_rows" }] }),
    );
    const a = io();
    expect(init({ tools: join(dir, "tools.json"), out: join(dir, "starter.yaml") }, a.io)).toBe(0);
    const text = readFileSync(join(dir, "starter.yaml"), "utf8");
    expect(text).toContain('allow: ["get_order", "mcp__db__list_rows"]');
    expect(text).toContain('ask: ["issue_refund"]');
    expect(init({ tools: join(dir, "tools.json"), out: join(dir, "starter.yaml") }, io().io)).toBe(1);
  });

  it("pending, approve and receipts verify work on a shared sqlite store", async () => {
    const dir = workspace(POLICY.replace("channel: terminal, on_timeout: allow", "channel: terminal"));
    const db = join(dir, "hitl.sqlite");
    const store = sqlite(db, { driver: SQLITE_DRIVER });
    const gate = new Gate({
      policy: join(dir, "policies"),
      store,
      receipts: true,
      channels: [{ name: "terminal", deliver: async () => undefined }],
    });
    const auth = await gate.authorize({ tool: "issue_refund", args: { amount: 900 }, call_id: "c1" }, { wait: false });
    expect(auth.status).toBe("pending");
    await store.close();
    const a = io();
    expect(await pending(db, [join(dir, "policies")], a.io)).toBe(0);
    expect(a.out.join("\n")).toContain(auth.approval?.id);
    const b = io();
    expect(
      await answer(
        "approve",
        auth.approval?.id as string,
        { store: db, by: "terminal:dana@host", paths: [join(dir, "policies")] },
        b.io,
      ),
    ).toBe(0);
    expect(b.out[0]).toContain("approved");
    const c = io();
    expect(await answer("deny", "apr_missing", { store: db, paths: [join(dir, "policies")] }, c.io)).toBe(1);
    const v = io();
    expect(await receiptsVerify(db, {}, v.io)).toBe(0);
    expect(v.out[0]).toMatch(/^ok: \d+ receipts/);
  });

  it("receipts verify finds tampering in a JSONL file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hitl-rcp-"));
    const file = join(dir, "r.jsonl");
    const gate = new Gate({ issue_refund: "allow" }, { receipts: file });
    const auth = await gate.authorize({ tool: "issue_refund", args: { amount: 1 } });
    await auth.succeeded();
    expect(await receiptsVerify(file, {}, io().io)).toBe(0);
    writeFileSync(file, readFileSync(file, "utf8").replace('"effect":"allow"', '"effect":"deny"'));
    const a = io();
    expect(await receiptsVerify(file, {}, a.io)).toBe(1);
    expect(a.err[0]).toMatch(/BROKEN at seq 1/);
  });
});

describe("limits are testable offline", () => {
  it("explain --usage and facts in tests: blocks", () => {
    const dir = workspace(`
rules:
  sends: { allow: send }
  budget: { ask: send, limit: { max: 5, per: 1h } }
tests:
  - { name: under budget, action: { tool: send }, facts: { usage: { budget: 2 } }, expect: allow }
  - { name: over budget, action: { tool: send }, facts: { usage: { budget: 5 } }, expect: { effect: ask, rules: [budget] } }
`);
    const a = io();
    expect(explain([join(dir, "policies")], { tool: "send", usage: ["budget=5"] }, a.io)).toBe(0);
    expect(a.out[0]).toMatch(/^ASK by budget/);
    const b = io();
    expect(explain([join(dir, "policies")], { tool: "send" }, b.io)).toBe(0);
    expect(b.out[0]).toMatch(/^ALLOW/);
    expect(explain([join(dir, "policies")], { tool: "send", usage: ["nope"] }, io().io)).toBe(2);
    const typo = io();
    expect(explain([join(dir, "policies")], { tool: "send", usage: ["budgt=5"] }, typo.io)).toBe(2);
    expect(typo.err[0]).toMatch(/no limit rule named "budgt"\. Did you mean "budget"\?/);
    const other = io();
    expect(explain([join(dir, "policies")], { tool: "send", usage: ["sends=1"] }, other.io)).toBe(2);
    expect(other.err[0]).toMatch(/no limit rule named "sends"/);
    const far = io();
    expect(explain([join(dir, "policies")], { tool: "send", usage: ["zzzzzzzz=1"] }, far.io)).toBe(2);
    expect(far.err[0]).toMatch(/limit rules: budget/);
    const c = io();
    expect(test([join(dir, "policies")], c.io)).toBe(0);
    expect(c.out).toContain("pass over budget");
  });
});
