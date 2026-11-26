/** Review round 6 H6-4: values masked in an action never appear in reasons, traces, explain, events or receipts. */
import { describe, expect, it } from "vitest";
import type { ApprovalRequest } from "../src/channel/types.js";
import type { Receipt } from "../src/receipts/chain.js";
import { inbox, testGate } from "./helpers.js";

const SECRET = "4111-1111-1111-111X";

async function receipts(store: { receipts: { read(): AsyncIterable<Receipt> } }): Promise<string> {
  const out: Receipt[] = [];
  for await (const r of store.receipts.read()) out.push(r);
  return JSON.stringify(out);
}

function setup(policy: Record<string, unknown>) {
  const ch = inbox();
  const events: unknown[] = [];
  const logs: string[] = [];
  const log = (m: string, f?: unknown) => logs.push(m + JSON.stringify(f ?? {}));
  const t = testGate(policy, {
    channels: [ch],
    receipts: true,
    sink: (e: unknown) => events.push(e),
    logger: { debug: log, info: log, warn: log, error: log },
  } as never);
  return { ...t, ch, events, logs };
}

const leaks = (s: string) => s.includes(SECRET) || s.includes("4111");

describe("H6-4: masked values never leak through messages", () => {
  it("declared secrets (policy secrets:) in indeterminate and failed matchers", async () => {
    const fx = setup({
      approvers: { default: { channel: "inbox" } },
      secrets: { "*": ["$.args.card"] },
      rules: {
        big: { ask: "pay", when: { args: { card: { gt: 5 } } } },
        fmt: { ask: "pay", when: { args: { card: { regex: "^5" } } } },
        eq: { ask: "pay", when: { args: { equals: { card: "x" } } } },
      },
    });
    const a = await fx.gate.authorize({ tool: "pay", args: { card: SECRET }, call_id: "c1" }, { wait: false });
    expect(a.decision.reason).toBe(
      "Rule big: indeterminate: args.card: gt could not be decided on a string (value masked)",
    );
    const surfaces = {
      reason: a.decision.reason,
      explain: a.decision.explain(),
      trace: JSON.stringify(a.decision.trace),
      delivery: JSON.stringify(fx.ch.requests as ApprovalRequest[]),
      approval: JSON.stringify(await fx.store.list({})),
      events: JSON.stringify(fx.events),
      receipts: await receipts(fx.store as never),
      logs: fx.logs.join("\n"),
    };
    for (const [where, s] of Object.entries(surfaces)) expect(leaks(s), where).toBe(false);
  });

  it("schema-declared secrets in the invalid-args refusal, and heuristically masked keys", async () => {
    const fx = setup({
      approvers: { default: { channel: "inbox" } },
      rules: { r: { ask: "pay", when: { args: { password: { gt: 1 } } } } },
    });
    const schema = {
      type: "object",
      properties: { card: { type: "string", pattern: "^[0-9]{16}$", "x-viewport-secret": true } },
    };
    const b = await fx.gate.authorize(
      { tool: "pay", args: { card: SECRET }, call_id: "c2" },
      { wait: false, inputSchema: schema },
    );
    expect(b.status).toBe("denied");
    expect(leaks(`${b.message} ${b.decision.reason}`)).toBe(false);
    expect(b.decision.reason).toContain("args.card: json_schema did not match on a string (value masked)");
    const c = await fx.gate.authorize(
      { tool: "pay", args: { password: "hunter2-hunter2" }, call_id: "c3" },
      { wait: false },
    );
    expect(c.decision.reason).not.toContain("hunter2");
    expect(c.decision.explain()).not.toContain("hunter2");
  });

  it("unmasked values keep their full messages", async () => {
    const fx = setup({
      approvers: { default: { channel: "inbox" } },
      rules: { r: { ask: "pay", when: { args: { amount: { gt: 5 } } } } },
    });
    const a = await fx.gate.authorize({ tool: "pay", args: { amount: "lots" }, call_id: "c4" }, { wait: false });
    expect(a.decision.reason).toContain('got "lots"');
  });

  it("with redact: false nothing is withheld", async () => {
    const { gate } = testGate(
      {
        approvers: { default: { channel: "inbox" } },
        secrets: { "*": ["$.args.card"] },
        rules: { big: { ask: "pay", when: { args: { card: { gt: 5 } } } } },
      },
      { channels: [inbox()], redact: false },
    );
    const a = await gate.authorize({ tool: "pay", args: { card: SECRET }, call_id: "c5" }, { wait: false });
    expect(a.decision.reason).toContain(SECRET);
  });
});
