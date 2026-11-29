/** Approval routing must not read model-written args. */
import { describe, expect, it } from "vitest";
import { lintPolicy } from "../src/policy/lint.js";
import { Policy } from "../src/policy/policy.js";

const findings = (to: string) =>
  lintPolicy(
    Policy.fromObject({
      approvers: { ops: { channel: "slack", members: ["slack:U1"], to } },
      rules: { r: { ask: "x", approver: "ops" } },
    }),
  ).filter((f) => f.code === "model_routed_approver");

describe("lint: model_routed_approver", () => {
  it("warns on a to: path that can read the args", () => {
    for (const to of ["$.args.notify_channel", "$['args'].c", "$.*.c"])
      expect(findings(to), to).toEqual([
        expect.objectContaining({
          level: "warning",
          path: "approvers.ops.to",
          message: "approval routing reads model-written args; route from context instead",
        }),
      ]);
  });

  it("stays quiet for a fixed destination or a context path", () => {
    for (const to of ["#ops", "$.context.team_channel", "$.argsx"]) expect(findings(to), to).toEqual([]);
  });
});
