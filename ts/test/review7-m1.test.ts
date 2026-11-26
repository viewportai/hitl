/** Review round 7 M7-1: the policy engine itself never prints a masked value (explain, policy tests, Policy.evaluate). */
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { explain, test } from "../src/cli/commands.js";
import { Policy } from "../src/policy/policy.js";

const SECRET = "4111-1111-1111-111X";
const PAY = `
secrets:
  "pay": ["$.args.card"]
approvers:
  finance: { channel: inbox }
rules:
  base: { ask: pay, approver: finance }
  probe: { deny: pay, when: { args: { card: { gt: 5 } } } }
  limit: { deny: pay, limit: { max: 1, per: 24h, by: $.args.card } }
tests:
  - action: { tool: pay, args: { card: "${SECRET}" } }
    expect: allow
`;

function capture() {
  const lines: string[] = [];
  return { lines, io: { out: (l: string) => lines.push(l), err: (l: string) => lines.push(l) } };
}

function workspace(policy: string) {
  const dir = mkdtempSync(join(tmpdir(), "hitl-m71-"));
  mkdirSync(join(dir, "policies"));
  writeFileSync(join(dir, "policies", "pay.yaml"), policy);
  return dir;
}

describe("M7-1: failure lines are masked in the policy engine", () => {
  it("viewport-hitl explain and test never print the policy's declared secret", () => {
    const dir = workspace(PAY);
    const e = capture();
    expect(explain([join(dir, "policies")], { tool: "pay", args: JSON.stringify({ card: SECRET }) }, e.io)).toBe(0);
    expect(e.lines.join("\n")).toContain("args.card: gt could not be decided on a string (value masked)");
    expect(e.lines.join("\n")).not.toContain("4111");
    const t = capture();
    expect(test([join(dir, "policies")], t.io)).toBe(1);
    expect(t.lines.join("\n")).not.toContain("4111");
  });

  it("explain --schema masks the tool schema's declared secrets; a bad schema file is a usage error", () => {
    const dir = workspace(`
approvers: { finance: { channel: inbox } }
rules:
  probe: { ask: pay, approver: finance, when: { args: { code: { gt: 5 } } } }
`);
    const schema = join(dir, "pay.schema.json");
    writeFileSync(
      schema,
      JSON.stringify({ type: "object", properties: { code: { type: "string", writeOnly: true } } }),
    );
    const plain = capture();
    explain([join(dir, "policies")], { tool: "pay", args: '{"code":"9876-5432"}' }, plain.io);
    expect(plain.lines.join("\n")).toContain("9876-5432");
    const masked = capture();
    expect(explain([join(dir, "policies")], { tool: "pay", args: '{"code":"9876-5432"}', schema }, masked.io)).toBe(0);
    expect(masked.lines.join("\n")).not.toContain("9876");
    writeFileSync(schema, "[]");
    expect(explain([join(dir, "policies")], { tool: "pay", schema }, capture().io)).toBe(2);
  });

  it("Policy.evaluate masks by default; masked: null opts out", () => {
    const policy = Policy.fromObject({
      secrets: { pay: ["$.args.card"] },
      approvers: { finance: { channel: "inbox" } },
      rules: { probe: { ask: "pay", approver: "finance", when: { args: { card: { gt: 5 } } } } },
    });
    const action = { tool: "pay", args: { card: SECRET } };
    expect(policy.evaluate(action).reason).not.toContain("4111");
    expect(policy.evaluate(action, {}, { masked: null }).reason).toContain(SECRET);
  });
});
