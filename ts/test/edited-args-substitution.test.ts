/** Edited approvals run through core's substitution: what runs and what the trajectory records is the edited view. */
import { jcsDigest } from "@viewportai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { approve } from "../src/approvers/index.js";
import { inbox, testGate } from "./helpers.js";

const policy = {
  approvers: { ops: { channel: "inbox" } },
  rules: { big: { ask: "pay", approver: "ops", edits: true } },
};

type Ev = { type: string; args?: unknown; attributes?: Record<string, unknown> };

function setup(schema: z.ZodType = z.object({ to: z.string(), amount: z.number() }), extra: object = {}) {
  const ch = inbox();
  const t = testGate({ ...policy, ...extra }, { channels: [ch], receipts: true });
  const ran: unknown[] = [];
  const pay = t.gate.tool({
    name: "pay",
    input_schema: schema as never,
    execute: async (args: unknown) => {
      ran.push(args);
      return "paid";
    },
  });
  return { ...t, ch, ran, pay };
}

const ctx = (sink?: (e: Ev) => void) => ({
  callId: "c1",
  attributes: { hitl: { wait: false } },
  ...(sink ? { sink: sink as never } : {}),
});

describe("edited approvals run as the edited view", () => {
  it("the recorded tool_call shows the edited args, the requested digest and substituted_by hitl", async () => {
    const { gate, ch, ran, pay } = setup();
    const original = { to: "a@x", amount: 900 };
    await expect(pay(original as never, ctx())).rejects.toThrow();
    await gate.respond(
      ch.requests[0]?.approval_id as string,
      approve({ by: "inbox:ops", edited_args: { to: "a@x", amount: 90 } }),
    );
    const events: Ev[] = [];
    expect(
      await pay(
        original as never,
        ctx((e) => void events.push(e)),
      ),
    ).toBe("paid");
    expect(ran).toEqual([{ to: "a@x", amount: 90 }]);
    const call = events.filter((e) => e.type === "tool_call").at(-1);
    expect(call?.args).toEqual({ to: "a@x", amount: 90 });
    expect(call?.attributes?.["viewport.args.requested_digest"]).toBe(jcsDigest(original));
    expect(call?.attributes?.["viewport.args.substituted_by"]).toBe("hitl");
  });

  it("an unedited approval records no substitution", async () => {
    const { gate, ch, pay } = setup();
    const original = { to: "a@x", amount: 900 };
    await expect(pay(original as never, ctx())).rejects.toThrow();
    await gate.respond(ch.requests[0]?.approval_id as string, approve({ by: "inbox:ops" }));
    const events: Ev[] = [];
    await pay(
      original as never,
      ctx((e) => void events.push(e)),
    );
    const call = events.filter((e) => e.type === "tool_call").at(-1);
    expect(call?.args).toEqual(original);
    expect(call?.attributes?.["viewport.args.substituted_by"]).toBeUndefined();
  });

  it("an edit the validator would change again is refused: nothing runs, the execution fails", async () => {
    // Idempotent for the original, not for the edit: a value starting with e gains a ! every time it is validated.
    const schema = z.object({ to: z.string().transform((s) => (s.startsWith("e") ? `${s}!` : s)), amount: z.number() });
    const { gate, ch, ran, pay, store } = setup(schema);
    await expect(pay({ to: "a@x", amount: 900 } as never, ctx())).rejects.toThrow();
    const id = ch.requests[0]?.approval_id as string;
    await gate.respond(id, approve({ by: "inbox:ops", edited_args: { to: "evil@x", amount: 900 } }));
    await expect(pay({ to: "a@x", amount: 900 } as never, ctx())).rejects.toMatchObject({
      code: "core.tool_args_unstable",
    });
    expect(ran).toEqual([]);
    const exec = (await store.list({})).items[0]?.execution_key;
    expect(exec).toBeTruthy();
    expect((await gate.execution(exec as string))?.ok).toBe(false);
  });

  it("an edit the validator normalizes is refused as a digest mismatch: what would run is not what was approved", async () => {
    const schema = z.object({ to: z.string().trim(), amount: z.number() });
    const { gate, ch, ran, pay } = setup(schema);
    await expect(pay({ to: "a@x", amount: 900 } as never, ctx())).rejects.toThrow();
    await gate.respond(
      ch.requests[0]?.approval_id as string,
      approve({ by: "inbox:ops", edited_args: { to: " b@x ", amount: 900 } }),
    );
    await expect(pay({ to: "a@x", amount: 900 } as never, ctx())).rejects.toMatchObject({
      code: "hitl.digest_mismatch",
    });
    expect(ran).toEqual([]);
  });

  it("a redacted approval still runs: the args come from the caller and no substitution is recorded", async () => {
    const { gate, ch, ran, pay } = setup(undefined, { secrets: { pay: ["$.args.to"] } });
    const original = { to: "a@x", amount: 900 };
    await expect(pay(original as never, ctx())).rejects.toThrow();
    expect(JSON.stringify(ch.requests[0])).not.toContain("a@x");
    await gate.respond(ch.requests[0]?.approval_id as string, approve({ by: "inbox:ops" }));
    const events: Ev[] = [];
    expect(
      await pay(
        original as never,
        ctx((e) => void events.push(e)),
      ),
    ).toBe("paid");
    expect(ran).toEqual([original]);
    const call = events.filter((e) => e.type === "tool_call").at(-1);
    expect(call?.attributes?.["viewport.args.substituted_by"]).toBeUndefined();
  });
});
