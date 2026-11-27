import { describe, expect, it } from "vitest";
import { ActionDenied } from "../src/errors.js";
import { Gate } from "../src/gate.js";
import { decide, fakeApprovals, fakeGate } from "../src/testing/index.js";
import { type HitlMatchers, hitlMatchers } from "../src/vitest/index.js";

expect.extend(hitlMatchers);
declare module "vitest" {
  interface Matchers<R extends void | Promise<void> = void | Promise<void>, T = unknown> extends HitlMatchers<R> {}
}

const policy = {
  rules: {
    refunds: { allow: "issue_refund" },
    "large-refunds": {
      ask: "issue_refund",
      when: { args: { amount: { gt: 50 } } },
      approver: "finance",
      reason: "Big",
    },
  },
  approvers: { finance: { channel: "slack", to: "#finance" } },
};

// The production gate, built at import time.
const gate = new Gate(policy);
const issueRefund = gate.tool({
  name: "issue_refund",
  input_schema: {
    type: "object",
    properties: { order_id: { type: "string" }, amount: { type: "number" } },
    required: ["order_id", "amount"],
  },
  execute: async ({ order_id, amount }) => `Refunded $${amount} on ${order_id}`,
});

describe("fakeApprovals", () => {
  it("answers through the script with the real policy", async () => {
    using approvals = fakeApprovals({ answer: "deny" });
    await expect(issueRefund({ order_id: "A-1002", amount: 900 })).rejects.toThrow(ActionDenied);
    expect(approvals).toHaveAsked("issue_refund", { args: { amount: { gt: 50 } } });
    expect(approvals).toHaveDenied("issue_refund");
    expect(approvals.last?.rules).toEqual(["large-refunds"]);
  });

  it("approves by default and records allows", async () => {
    using approvals = fakeApprovals();
    expect(await issueRefund({ order_id: "A-1", amount: 20 })).toBe("Refunded $20 on A-1");
    expect(approvals).toHaveAllowed("issue_refund");
    expect(approvals).not.toHaveAsked();
    expect(await issueRefund({ order_id: "A-2", amount: 900 })).toBe("Refunded $900 on A-2");
    expect(approvals.asked("issue_refund").passed).toBe(true);
  });

  it("supports sequences, maps, functions, timeouts and run()", async () => {
    await fakeApprovals.run({ answer: ["approve", "deny"] }, async () => {
      await issueRefund({ order_id: "A", amount: 100 });
      await expect(issueRefund({ order_id: "B", amount: 100 })).rejects.toThrow(ActionDenied);
    });
    await fakeApprovals.run({ answer: { issue_refund: "timeout" } }, async (approvals) => {
      const err = await issueRefund({ order_id: "C", amount: 100 }).catch((e: unknown) => e);
      expect((err as ActionDenied).status).toBe("expired");
      expect(approvals.last?.status).toBe("expired");
    });
    await fakeApprovals.run(
      { answer: (r) => ((r.args as { amount: number }).amount > 500 ? "deny" : "approve") },
      async () => {
        await issueRefund({ order_id: "D", amount: 100 });
      },
    );
  });

  it("strict mode fails on unexpected asks", async () => {
    await expect(
      fakeApprovals.run({ strict: true, answer: {} }, () =>
        issueRefund({ order_id: "E", amount: 100 }).catch(() => undefined),
      ),
    ).rejects.toThrow(/unexpected ask/);
  });

  it("rejects invalid args before any rule runs", async () => {
    using approvals = fakeApprovals();
    // Core validates tool args against input_schema before middlewares run, so the gate never sees them.
    await expect(issueRefund({ order_id: "A", amount: "lots" } as never)).rejects.toThrow();
    expect(approvals.decisions).toHaveLength(0);
    // Direct authorize calls with a schema are denied by the gate itself.
    const auth = await gate.authorize(
      { tool: "issue_refund", args: { amount: "lots" } },
      { inputSchema: { type: "object", properties: { amount: { type: "number" } } } },
    );
    expect(auth).toMatchObject({ status: "denied", code: "hitl.invalid_args" });
  });

  it("decide and toDecide check policies without running tools", () => {
    expect(decide(policy, { tool: "issue_refund", args: { amount: 900 } }).effect).toBe("ask");
    expect(policy).toDecide({ tool: "issue_refund", args: { amount: 10 } }, "allow");
    expect(policy).toDecide({ tool: "x" }, { effect: "deny", rules: [] });
  });

  it("fakeGate pins a scope to one gate", async () => {
    const g = fakeGate({ policy, answer: "approve" });
    const auth = await g.authorize({ tool: "issue_refund", args: { amount: 900 } });
    expect(auth.status).toBe("approved");
    expect(g.approvals.items).toHaveLength(1);
  });
});

describe("@viewportai/hitl/testing never imports vitest", () => {
  it("no module reachable from src/testing/index.ts imports vitest", async () => {
    const { readFileSync } = await import("node:fs");
    const { dirname, join, resolve } = await import("node:path");
    const seen = new Set<string>();
    const offenders: string[] = [];
    const visit = (file: string) => {
      if (seen.has(file)) return;
      seen.add(file);
      const text = readFileSync(file, "utf8");
      for (const m of text.matchAll(
        /(?:import|export)[^"']*?from\s+["']([^"']+)["']|import\(\s*["']([^"']+)["']\s*\)/g,
      )) {
        const spec = (m[1] ?? m[2]) as string;
        if (spec === "vitest" || spec.startsWith("vitest/") || spec.startsWith("@vitest/")) offenders.push(file);
        else if (spec.startsWith(".")) visit(resolve(dirname(file), spec.replace(/\.js$/, ".ts")));
      }
    };
    visit(join(import.meta.dirname, "../src/testing/index.ts"));
    expect(seen.size).toBeGreaterThan(5);
    expect(offenders).toEqual([]);
    // The scan itself works: the vitest entry does reach vitest.
    visit(join(import.meta.dirname, "../src/vitest/index.ts"));
    expect(offenders.length).toBeGreaterThan(0);
  });
});
