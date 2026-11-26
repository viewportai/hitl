import { describe, expect, it } from "vitest";
import { Gate } from "../src/gate.js";
import { Policy } from "../src/policy/policy.js";
import { inbox, testGate } from "./helpers.js";

const MASK = /^\[redacted hmac:[0-9a-f]{12}\]$/;

describe("declared secrets: the redaction guarantee", () => {
  it("policy secrets mask any shape at the declared paths, unioned across files", async () => {
    const ch = inbox();
    const policy = Policy.fromDocuments([
      Policy.document("rules: { r: { ask: 'pay_*' } }\nsecrets: { 'pay_*': $.args.card.number }"),
      Policy.document("secrets: { pay_card: ['$.args.meta', '$.args.lines[*].iban'] }"),
    ]);
    expect(policy.secretPaths("pay_card")).toEqual(["$.args.card.number", "$.args.meta", "$.args.lines[*].iban"]);
    const gate = new Gate(policy, { channels: [ch], defaultChannel: "inbox" });
    await gate.authorize(
      {
        tool: "pay_card",
        args: {
          card: { number: "4111 1111", holder: "Dana" },
          meta: { x: 1 },
          lines: [{ iban: "DE89 3704" }, { iban: "FR76" }],
        },
        call_id: "c1",
      },
      { wait: false },
    );
    const args = ch.requests[0]?.args as {
      card: { number: string; holder: string };
      meta: string;
      lines: { iban: string }[];
    };
    expect(args.card.number).toMatch(MASK);
    expect(args.card.holder).toBe("Dana");
    expect(args.meta).toMatch(MASK);
    expect(args.lines.every((l) => MASK.test(l.iban))).toBe(true);
    expect(ch.requests[0]?.redacted).toBe(true);
  });

  it("schema annotations mask; a custom redact cannot undo declared masking; redact: false turns it all off", async () => {
    const schema = {
      type: "object",
      properties: {
        token_ref: { type: "string", "x-viewport-secret": true },
        pass: { type: "string", format: "password" },
      },
    };
    const action = { tool: "x", args: { token_ref: "plain words", pass: "a b c", other: "visible" }, call_id: "c1" };
    const ch = inbox();
    const { gate } = testGate(
      { x: "ask" },
      { channels: [ch], defaultChannel: "inbox", redact: (a) => ({ ...(a as object), token_ref: "UNDONE" }) },
    );
    await gate.authorize(action, { wait: false, inputSchema: schema });
    const args = ch.requests[0]?.args as Record<string, string>;
    expect(args.token_ref).toMatch(MASK);
    expect(args.pass).toMatch(MASK);
    expect(args.other).toBe("visible");
    const off = inbox();
    const g2 = testGate({ x: "ask" }, { channels: [off], defaultChannel: "inbox", redact: false });
    await g2.gate.authorize(action, { wait: false, inputSchema: schema });
    expect(off.requests[0]?.args).toEqual(action.args);
  });
});
