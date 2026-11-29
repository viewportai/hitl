/** The Slack card always shows every top-level key, cuts long values per field, and never offers Approve otherwise. */
import { describe, expect, it } from "vitest";
import { MIN_FIELD_CHARS, renderArgs } from "../src/channel/util.js";
import { requestBlocks, TOO_LONG } from "../src/slack/index.js";

const request = (args: unknown) =>
  ({
    approval_id: "apr_1",
    approver: "ops",
    tool: "send_email",
    reason: "Email",
    rules: [],
    risk: 0,
    expires_at: "2026-11-25T10:00:00Z",
    digest: "sha256:abc",
    args,
  }) as never;

type Block = { type: string; elements?: { action_id?: string; text?: unknown }[]; text?: { text: string } };
const actions = (blocks: unknown[]) =>
  ((blocks as Block[]).find((b) => b.type === "actions")?.elements ?? []).map((e) => e.action_id);

describe("Slack card args", () => {
  it("repro: a long body never pushes to or subject off the card", () => {
    const args = { body: "x".repeat(6000), subject: "Q3 numbers", to: "everyone@corp.test", bcc: "leak@evil.test" };
    const blocks = requestBlocks(request(args));
    const card = JSON.stringify(blocks);
    for (const k of ["body", "subject", "to", "bcc", "Q3 numbers", "everyone@corp.test", "leak@evil.test"])
      expect(card).toContain(k);
    expect(card).toMatch(/more chars; full value covered by the digest/);
    expect(actions(blocks)).toEqual(["viewport_hitl_approve", "viewport_hitl_deny"]);
  });

  it("a card that cannot show every key offers only Deny and says why", () => {
    const args = Object.fromEntries(Array.from({ length: 120 }, (_, i) => [`field_${i}`, "y".repeat(200)]));
    const blocks = requestBlocks(request(args));
    expect(actions(blocks)).toEqual(["viewport_hitl_deny"]);
    expect(JSON.stringify(blocks)).toContain(TOO_LONG);
  });

  it("short args render whole; values are cut to one cap with a note", () => {
    expect(renderArgs({ a: 1 }, 100)).toEqual({ text: '{\n  "a": 1\n}', truncated: false, fits: true });
    const r = renderArgs({ a: "s", b: "z".repeat(500) }, 200);
    expect(r.fits).toBe(true);
    expect(r.text).toContain('"a": "s"');
    expect(r.text).toMatch(/"b": "z+…\(\d+ more chars; full value covered by the digest\)/);
    expect([...r.text].length).toBeLessThanOrEqual(200);
    expect(renderArgs({ a: "z".repeat(500), b: "z".repeat(500) }, 60).fits).toBe(false);
    expect(MIN_FIELD_CHARS).toBe(40);
    const arr = renderArgs(["q".repeat(300)], 100);
    expect(arr.fits).toBe(true);
    expect([...arr.text].length).toBeLessThanOrEqual(100);
  });
});
