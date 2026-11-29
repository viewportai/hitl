/** An edit built from the masked view must never run a redaction marker in place of the secret. */
import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { terminal } from "../src/terminal/index.js";
import { webhookRequest } from "../src/testing/index.js";
import { webhook } from "../src/webhook/index.js";
import { inbox, testGate, waitFor } from "./helpers.js";

const policy = {
  secrets: { update_card: ["$.args.card"] },
  approvers: { ops: { channel: "inbox" } },
  rules: { card: { ask: "update_card", approver: "ops", edits: "redacted" } },
};
const args = { customer_id: "C-1", card: "4111111111111111", limit: 500 };
const MASKED = /^\[redacted hmac:[0-9a-f]{12}\]$/;

async function asked(p: Record<string, unknown> = policy, options = {}) {
  const ch = inbox();
  const t = testGate(p, { channels: [ch], ...options });
  const a = await t.gate.authorize({ tool: "update_card", args, call_id: "c1" }, { wait: false, consume: false });
  const request = ch.requests[0];
  if (!request || !a.approval) throw new Error("no request");
  return { ...t, ch, approval: a.approval, request };
}

describe("hitl.edit_touches_redacted", () => {
  it("refuses an edit that keeps a marker; the approval stays pending and undecided", async () => {
    const { gate, approval, request } = await asked();
    const masked = request.args as typeof args;
    expect(masked.card).toMatch(MASKED);
    const r = await gate.respond(approval.id, approve({ by: "inbox:ops", edited_args: { ...masked, limit: 300 } }));
    expect(r).toMatchObject({
      status: "rejected",
      code: "hitl.edit_touches_redacted",
      message: "This edit still contains a redacted value; approve without editing, or deny",
    });
    const after = await gate.get(approval.id);
    expect(after?.status).toBe("pending");
    expect(after?.decided_by).toBeNull();
    expect(after?.granted_args).toBeNull();
    expect(after?.consumed_at).toBeNull();
  });

  it("refuses a marker anywhere: nested, in an array, or inside a longer string", async () => {
    const { gate, approval, request } = await asked();
    const marker = (request.args as typeof args).card;
    for (const edited of [
      { ...args, meta: { nested: [marker] } },
      { ...args, card: `x${marker}y` },
    ]) {
      const r = await gate.respond(approval.id, approve({ by: "inbox:ops", edited_args: edited }));
      expect(r).toMatchObject({ status: "rejected", code: "hitl.edit_touches_redacted" });
    }
  });

  it("accepts an edit that replaces the marker with a real value", async () => {
    const { gate, approval } = await asked();
    const real = { ...args, card: "4000056655665556", limit: 300 };
    const r = await gate.respond(approval.id, approve({ by: "inbox:ops", edited_args: real }));
    expect(r.status).toBe("accepted");
    expect((await gate.get(approval.id))?.granted_args).toEqual(real);
    const ran: unknown[] = [];
    const tool = gate.tool({
      name: "update_card",
      input_schema: { type: "object" },
      execute: async (x: unknown) => void ran.push(x),
    });
    await tool(args as never, { callId: "c1", attributes: { hitl: { wait: false } } });
    expect(ran).toEqual([real]);
  });

  it("the gate refuses granted args holding a marker before anything runs, and consumes nothing", async () => {
    const { gate, store, approval, request } = await asked();
    await gate.respond(approval.id, approve({ by: "inbox:ops", edited_args: { ...args, limit: 300 } }));
    const approved = await store.get(approval.id);
    if (!approved) throw new Error("missing");
    // Bypass the review path: a granted grant that still holds a marker (an older record, a custom store).
    const updated = await store.update(
      {
        ...approved,
        version: approved.version + 1,
        granted_args: { ...args, card: (request.args as typeof args).card },
      },
      approved.version,
    );
    expect(updated).not.toHaveProperty("conflict");
    const ran: unknown[] = [];
    const tool = gate.tool({
      name: "update_card",
      input_schema: { type: "object" },
      execute: async (a: unknown) => void ran.push(a),
    });
    await expect(tool(args as never, { callId: "c1", attributes: { hitl: { wait: false } } })).rejects.toMatchObject({
      authorization: { code: "hitl.edit_touches_redacted" },
    });
    expect(ran).toEqual([]);
    expect((await store.get(approval.id))?.consumed_at).toBeNull();
    const peek = await gate.authorize({ tool: "update_card", args, call_id: "c1" }, { wait: false, consume: false });
    expect(peek.code).toBe("hitl.edit_touches_redacted");
  });

  it("a webhook answer with a marker in the edit gets 422 and the code", async () => {
    const p = { ...policy, approvers: { ops: { channel: "webhook" } } };
    const { gate, clock } = testGate(p, { channels: [webhook({ secret: "out-secret", inboundSecret: "in-secret" })] });
    const a = await gate.authorize({ tool: "update_card", args, call_id: "c1" }, { wait: false, consume: false });
    const stored = await gate.get(a.approval?.id as string);
    const masked = stored?.action.args as typeof args;
    expect(masked.card).toMatch(MASKED);
    const now = clock.now();
    const req = await webhookRequest({
      secret: "in-secret",
      body: {
        approval_id: a.approval?.id,
        answer: "approve",
        by: "ci",
        digest: a.approval?.action_digest,
        edited_args: { ...masked, limit: 300 },
      },
      now,
    });
    const res = await gate.webhooks()(req);
    expect(res.status).toBe(422);
    expect(await res.json()).toEqual({
      status: "rejected",
      approval_status: "pending",
      code: "hitl.edit_touches_redacted",
      message: "This edit still contains a redacted value; approve without editing, or deny",
    });
    expect((await gate.get(a.approval?.id as string))?.status).toBe("pending");
  });

  it("the terminal shows the message and asks again", async () => {
    const input = new PassThrough() as PassThrough & { isTTY: boolean };
    input.isTTY = true;
    const output = new PassThrough();
    let text = "";
    output.on("data", (d) => {
      text += String(d);
    });
    const edits = [
      (shown: string) => shown, // the masked view, unchanged: refused
      (shown: string) => JSON.stringify({ ...JSON.parse(shown), card: "4000056655665556" }),
    ];
    const p = { ...policy, approvers: { ops: { channel: "terminal" } } };
    const { gate } = testGate(p, {
      channels: [
        terminal({
          input,
          output,
          identity: "terminal:dana@host",
          editor: (s) => (edits.shift() as (x: string) => string)(s),
        }),
      ],
    });
    const prompts = () => text.split("[a]pprove").length - 1;
    const done = gate.authorize({ tool: "update_card", args, call_id: "c1" }, { consume: false });
    await waitFor(() => prompts() === 1 && text.endsWith(": "), "first prompt");
    input.write("e\n");
    await waitFor(() => prompts() === 2, "asked again");
    expect(text).toContain("This edit still contains a redacted value; approve without editing, or deny");
    input.write("e\n");
    const a = await done;
    expect(a.status).toBe("approved");
    expect(a.args).toMatchObject({ card: "4000056655665556" });
  });
});
