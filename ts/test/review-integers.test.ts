import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { inbox, testGate } from "./helpers.js";

describe("integers beyond +/-(2^53 - 1) are invalid args (review Low)", () => {
  it("in args: refused before any approval or delivery; bigint too", async () => {
    const ch = inbox();
    const { gate, store } = testGate({ rules: { r: { ask: "pay", edits: true } } }, { channels: [ch] });
    for (const args of [{ n: 2 ** 53 }, { a: [{ b: -(2 ** 53) - 2 }] }, { n: 10n }]) {
      const r = await gate.authorize({ tool: "pay", args, call_id: "c1" }, { wait: false });
      expect(r.code).toBe("hitl.invalid_args");
    }
    expect(ch.requests).toHaveLength(0);
    expect((await store.list({})).items).toHaveLength(0);
    const ok = await gate.authorize({ tool: "pay", args: { n: 2 ** 53 - 1 }, call_id: "c2" }, { wait: false });
    expect(ok.status).toBe("pending");
    const edit = await gate.respond(
      ok.approval?.id as string,
      approve({ by: "inbox:dana", edited_args: { n: 2 ** 53 } }),
    );
    expect(edit).toMatchObject({ status: "rejected", code: "hitl.invalid_args" });
  });
});
