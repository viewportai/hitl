import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { trace } from "@viewportai/core";
import { SequentialIds } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { approve, auto } from "../src/approvers/index.js";
import { Gate } from "../src/gate.js";
import { FileReceipts } from "../src/receipts/file.js";
import { MemoryStore } from "../src/store/memory.js";
import type { ReceiptStore } from "../src/store/types.js";
import { inbox, waitFor } from "./helpers.js";

describe("same: $.call_id at runtime (no framework call id)", () => {
  it("a plain gated function in a core trace: each call needs its own approval, matched by its tool_call event id", async () => {
    const store = new MemoryStore();
    let asked = 0;
    const gate = new Gate(
      {
        rules: { sends: { allow: "send" } },
        invariants: [
          {
            name: "approve each send",
            each: { tool: "send" },
            after: { approval: { tool: "send", status: "approved" } },
            same: "$.call_id",
            effect: "ask",
          },
        ],
      },
      {
        store,
        ids: new SequentialIds(),
        context: { thread_id: "t" },
        approvers: {
          default: auto(() => {
            asked++;
            return approve();
          }),
        },
      },
    );
    const send = gate.tool({ name: "send", input_schema: { type: "object" }, execute: async () => "sent" });
    const traced = await trace(async () => {
      await send({});
      await send({});
    });
    expect(asked).toBe(2);
    const spans = traced.trajectory.events.filter((e) => e.type === "tool_call").map((e) => e.id);
    const history = (await store.readHistory("-|thread:t")).map((h) => h.event);
    const approvals = history.filter((e) => e.type === "approval");
    expect(approvals.map((e) => e.tool_call_id)).toEqual(spans);
    expect(approvals.every((e) => e.call_id === undefined)).toBe(true);
    expect(history.filter((e) => e.type === "tool_call").map((e) => e.id)).toEqual(spans);
  });
});

describe("receipt order under a concurrent respond", () => {
  it.each(Array.from({ length: 15 }, (_, i) => i))(
    "approval_decided precedes the waiting consume's decision (yielding file store, run %i)",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "hitl-order-"));
      try {
        const file = new FileReceipts(join(dir, "r.jsonl"));
        // Yield between every receipt operation, like a slow disk.
        const slow: ReceiptStore = {
          append: async (r, h) => {
            await new Promise((res) => setTimeout(res, Math.random() * 4));
            return file.append(r, h);
          },
          head: async (c) => {
            await new Promise((res) => setTimeout(res, Math.random() * 4));
            return file.head(c);
          },
          read: (o) => file.read(o as never),
        };
        const ch = inbox();
        const gate = new Gate(
          { x: "ask" },
          {
            store: new MemoryStore(),
            receipts: slow,
            channels: [ch],
            defaultChannel: "inbox",
            pollMs: { min: 1, max: 2 },
          },
        );
        const waiting = gate.authorize({ tool: "x", call_id: "c1" });
        await waitFor(() => ch.requests.length > 0, "the approval request");
        const req = ch.requests[0];
        expect(req).toBeDefined();
        await gate.respond(req?.approval_id as string, approve({ by: "inbox:dana" }));
        expect((await waiting).status).toBe("approved");
        const kinds: string[] = [];
        for await (const r of file.read()) kinds.push(`${r.kind}${r.phase ? `:${r.phase}` : ""}`);
        expect(kinds).toEqual([
          "decision:authorize",
          "approval_requested",
          "approval_response",
          "approval_decided",
          "decision:consume",
        ]);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  );
});
