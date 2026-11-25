import type { Action, Effect, Grant } from "../types.js";
import type { PolicyTest } from "./normalize.js";
import type { Policy } from "./policy.js";

export interface PolicyTestResult {
  name: string;
  passed: boolean;
  expected: PolicyTest["expect"];
  actual: { effect: Effect; rules: string[]; approvers: string[] };
  file?: string;
  line?: number;
  /** Why it failed, one line per difference. */
  failures: string[];
}

const sameSet = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && [...a].sort().join("\u0000") === [...b].sort().join("\u0000");

/** Run `tests:` blocks (and `*.test.yaml` documents) against a policy with the pure engine. */
export function runPolicyTests(policy: Policy, tests: readonly PolicyTest[] = policy.tests): PolicyTestResult[] {
  return tests.map((t, i) => {
    const facts = t.facts ?? {};
    const decision = policy.evaluate(t.action as unknown as Action, {
      ...(facts.usage !== undefined ? { usage: facts.usage as Record<string, number> } : {}),
      ...(facts.grants !== undefined ? { grants: facts.grants as Grant[] } : {}),
      ...(typeof facts.action_digest === "string" ? { actionDigest: facts.action_digest } : {}),
    });
    const actual = {
      effect: decision.effect,
      rules: decision.rules,
      approvers: [...new Set(decision.requirements.map((r) => r.approver))],
    };
    const failures: string[] = [];
    if (actual.effect !== t.expect.effect) failures.push(`effect: expected ${t.expect.effect}, got ${actual.effect}`);
    if (t.expect.rules && !sameSet(t.expect.rules, actual.rules)) {
      failures.push(`rules: expected [${t.expect.rules.join(", ")}], got [${actual.rules.join(", ")}]`);
    }
    if (t.expect.approvers && !sameSet(t.expect.approvers, actual.approvers)) {
      failures.push(`approvers: expected [${t.expect.approvers.join(", ")}], got [${actual.approvers.join(", ")}]`);
    }
    return {
      name: t.name ?? `${String(t.action.tool)} -> ${t.expect.effect} (#${i + 1})`,
      passed: failures.length === 0,
      expected: t.expect,
      actual,
      ...(t.source?.file !== undefined ? { file: t.source.file } : {}),
      ...(t.source?.line !== undefined ? { line: t.source.line } : {}),
      failures,
    };
  });
}
