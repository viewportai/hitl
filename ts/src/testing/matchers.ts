import type { Matcher } from "@viewportai/core";
import type { Facts } from "../policy/evaluate.js";
import type { PolicyInput } from "../policy/policy.js";
import type { Action, Effect } from "../types.js";
import { decide, type FakeApprovals } from "./index.js";

interface MatcherContext {
  isNot: boolean;
  utils?: { printReceived(v: unknown): string };
}
type Spec = { args?: Matcher; rules?: Matcher };
const result = (pass: boolean, message: string) => ({ pass, message: () => message });

/** `expect.extend(hitlMatchers)`: toHaveAsked, toHaveAllowed, toHaveDenied, toDecide. */
export const hitlMatchers = {
  toHaveAsked(this: MatcherContext, received: FakeApprovals, tool?: string, spec?: Spec) {
    const r = received.asked(tool, spec);
    return result(
      r.passed,
      r.passed
        ? `expected no ask${tool ? ` for ${tool}` : ""}`
        : `expected an ask${tool ? ` for ${tool}` : ""}:\n${r.message}`,
    );
  },
  toHaveAllowed(this: MatcherContext, received: FakeApprovals, tool?: string, spec?: Spec) {
    const r = received.allowed(tool, spec);
    return result(
      r.passed,
      r.passed
        ? `expected ${tool ?? "nothing"} not to be allowed`
        : `expected ${tool ?? "an action"} to be allowed:\n${r.message}`,
    );
  },
  toHaveDenied(this: MatcherContext, received: FakeApprovals, tool?: string, spec?: Spec) {
    const r = received.denied(tool, spec);
    return result(
      r.passed,
      r.passed
        ? `expected ${tool ?? "nothing"} not to be denied`
        : `expected ${tool ?? "an action"} to be denied:\n${r.message}`,
    );
  },
  toDecide(
    this: MatcherContext,
    received: PolicyInput,
    action: Action,
    expected: Effect | { effect: Effect; rules?: string[] },
    facts?: Facts,
  ) {
    const d = decide(received, action, facts);
    const want = typeof expected === "string" ? { effect: expected } : expected;
    const pass =
      d.effect === want.effect &&
      (want.rules === undefined || [...want.rules].sort().join() === [...d.rules].sort().join());
    return result(pass, `expected ${action.tool} to be ${JSON.stringify(want)}, got:\n${d.explain()}`);
  },
};

export interface HitlMatchers<R = unknown> {
  toHaveAsked(tool?: string, spec?: Spec): R;
  toHaveAllowed(tool?: string, spec?: Spec): R;
  toHaveDenied(tool?: string, spec?: Spec): R;
  toDecide(action: Action, expected: Effect | { effect: Effect; rules?: string[] }, facts?: Facts): R;
}
