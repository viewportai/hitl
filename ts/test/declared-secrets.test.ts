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

import { z } from "zod";
import { maskDeclared } from "../src/redact-declared.js";

describe("schema walker on a zod-generated schema (review H6-1)", () => {
  it("masks declared fields through nested objects, optionals, records and arrays", () => {
    const Card = z.object({ number: z.string().meta({ "x-viewport-secret": true }), holder: z.string() });
    const schema = z.toJSONSchema(
      z.object({
        card: Card,
        backup: Card.optional(),
        pin: z.string().meta({ writeOnly: true }).nullable().optional(),
        env: z.record(z.string(), z.string().meta({ format: "password" })),
        cards: z.array(Card),
      }),
    );
    const out = maskDeclared(
      {
        card: { number: "4111", holder: "Dana" },
        backup: { number: "5500", holder: "Bo" },
        pin: "1234",
        env: { DB: "x" },
        cards: [{ number: "3700", holder: "Al" }],
      },
      (v) => `M(${v})`,
      { inputSchema: schema },
    );
    expect(out).toEqual({
      card: { number: "M(4111)", holder: "Dana" },
      backup: { number: "M(5500)", holder: "Bo" },
      pin: "M(1234)",
      env: { DB: "M(x)" },
      cards: [{ number: "M(3700)", holder: "Al" }],
    });
  });
});

describe("secretsSchema (review H6-2)", () => {
  it("masks declared secrets from both inputSchema and secretsSchema, and secretsSchema never validates", async () => {
    const ch = inbox();
    const { gate, store } = testGate(
      { approvers: { a: { channel: "inbox" } }, rules: { r: { ask: "pay", approver: "a" } } },
      { channels: [ch] },
    );
    const inputSchema = { type: "object", properties: { a: { type: "string", writeOnly: true } } };
    const secretsSchema = { type: "object", properties: { b: { type: "integer", "x-viewport-secret": true } } };
    // b is a string: secretsSchema says integer but only locates secrets, so the call is not refused.
    const auth = await gate.authorize(
      { tool: "pay", args: { a: "alpha", b: "beta", c: "plain" }, call_id: "c1" },
      { wait: false, inputSchema, secretsSchema },
    );
    expect(auth.status).toBe("pending");
    const shown = (ch.requests[0]?.args ?? {}) as Record<string, string>;
    expect(shown.a).toMatch(/^\[redacted hmac:/);
    expect(shown.b).toMatch(/^\[redacted hmac:/);
    expect(shown.c).toBe("plain");
    expect(JSON.stringify((await store.list({})).items[0]?.action.args)).not.toMatch(/alpha|beta/);
  });
});
