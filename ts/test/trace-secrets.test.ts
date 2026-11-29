/** No declared secret reaches core's recorded tool_call events, whichever way it is declared. */
import { defineTool } from "@viewportai/core";
import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { afterEach, describe, expect, it, vi } from "vitest";
import { approve } from "../src/approvers/index.js";
import { allArgPaths, argPathsOf, Gate } from "../src/gate.js";
import { Policy } from "../src/policy/policy.js";
import { MemoryStore } from "../src/store/memory.js";
import { inbox } from "./helpers.js";

const SECRET = "4111111111111111";
type Ev = { type: string; args?: unknown; error?: unknown };
const POLICY = { approvers: { ops: { channel: "inbox" } }, rules: { r: { ask: "pay", approver: "ops" } } };
const plain = { type: "object", properties: { card: { type: "string" }, amount: { type: "number" } } };
const withCard = (card: Record<string, unknown>) => ({ ...plain, properties: { ...plain.properties, card } });

type Declare = { schema: Record<string, unknown>; secrets?: Record<string, string[]>; resolved?: boolean };

async function run(how: "gate.tool" | "gate.wrap", d: Declare) {
  const ch = inbox();
  const policy = { ...POLICY, ...(d.secrets ? { secrets: d.secrets } : {}) };
  const common = { store: new MemoryStore(), clock: new FakeClock(), ids: new SequentialIds(), channels: [ch] };
  const gate = d.resolved
    ? new Gate({ ...common, tenant: "acme", policyResolver: async () => policy })
    : new Gate(policy, common);
  const ran: unknown[] = [];
  const execute = async (a: unknown) => {
    ran.push(a);
    return "ok";
  };
  const pay =
    how === "gate.tool"
      ? gate.tool({ name: "pay", input_schema: d.schema as never, execute })
      : gate.wrap(defineTool({ name: "pay", input_schema: d.schema as never, execute })).execute;
  const events: Ev[] = [];
  const ctx = { callId: "c1", attributes: { hitl: { wait: false } }, sink: ((e: Ev) => void events.push(e)) as never };
  const args = { card: SECRET, amount: 5 };
  await expect(pay(args as never, ctx)).rejects.toThrow(); // pending: the refused call is recorded too
  await gate.respond(ch.requests[0]?.approval_id as string, approve({ by: "inbox:ops" }));
  expect(await pay(args as never, ctx)).toBe("ok");
  expect(ran).toEqual([args]); // the tool still runs with the real value
  return events.filter((e) => e.type === "tool_call");
}

const CASES: [string, Declare][] = [
  ["writeOnly", { schema: withCard({ type: "string", writeOnly: true }) }],
  ["x-viewport-secret", { schema: withCard({ type: "string", "x-viewport-secret": true }) }],
  ['format: "password"', { schema: withCard({ type: "string", format: "password" }) }],
  ["static policy secrets:", { schema: plain, secrets: { pay: ["$.args.card"] } }],
  ["tenant-resolved policy secrets:", { schema: plain, secrets: { pay: ["$.args.card"] }, resolved: true }],
];

describe("declared secrets never reach trace events", () => {
  for (const how of ["gate.tool", "gate.wrap"] as const)
    for (const [name, d] of CASES)
      it(`${how}: ${name}`, async () => {
        const evs = await run(how, d);
        expect(evs.length).toBeGreaterThanOrEqual(1);
        expect(JSON.stringify(evs)).toContain("amount");
        expect(JSON.stringify(evs)).not.toContain(SECRET);
      });

  it("masks the whole arguments, nested leaves included, when the tenant policy cannot be resolved", async () => {
    const ch = inbox();
    const gate = new Gate({
      store: new MemoryStore(),
      clock: new FakeClock(),
      ids: new SequentialIds(),
      channels: [ch],
      tenant: "acme",
      policyResolver: async () => {
        throw new Error("policy service down");
      },
    });
    const ran: unknown[] = [];
    const pay = gate.tool({
      name: "pay",
      input_schema: { type: "object" },
      execute: async (a: unknown) => void ran.push(a),
    });
    const events: Ev[] = [];
    const args = {
      payment: { card: { number: SECRET, "it's\\odd": "PLAIN-QUOTE" } },
      items: [{ note: "PLAIN-NOTE" }],
      memo: "PLAIN-MEMO",
    };
    await expect(
      pay(args as never, { callId: "c1", sink: ((e: Ev) => void events.push(e)) as never }),
    ).rejects.toThrow();
    expect(ran).toEqual([]);
    const recorded = JSON.stringify(events.filter((e) => e.type === "tool_call"));
    expect(recorded).toContain("[redacted hmac:");
    for (const leaf of [SECRET, "PLAIN-QUOTE", "PLAIN-NOTE", "PLAIN-MEMO"]) expect(recorded).not.toContain(leaf);
  });

  describe("a secrets path core refuses", () => {
    afterEach(() => vi.restoreAllMocks());
    it("masks the whole arguments and fails the call; nothing runs", async () => {
      vi.spyOn(Policy.prototype, "secretPaths").mockReturnValue(["$.args.["]);
      const ch = inbox();
      const gate = new Gate(POLICY, {
        store: new MemoryStore(),
        clock: new FakeClock(),
        ids: new SequentialIds(),
        channels: [ch],
      });
      const ran: unknown[] = [];
      const pay = gate.tool({
        name: "pay",
        input_schema: plain as never,
        execute: async (a: unknown) => void ran.push(a),
      });
      const events: Ev[] = [];
      const ctx = {
        callId: "c1",
        attributes: { hitl: { wait: false } },
        sink: ((e: Ev) => void events.push(e)) as never,
      };
      await expect(pay({ card: SECRET, amount: 77 } as never, ctx)).rejects.toMatchObject({
        code: "core.path_invalid",
      });
      expect(ran).toEqual([]);
      expect(ch.requests).toEqual([]);
      const recorded = JSON.stringify(events.filter((e) => e.type === "tool_call"));
      expect(recorded).not.toContain(SECRET);
      expect(recorded).not.toMatch(/"amount":77/);
    });
  });

  it("allArgPaths: bracket paths with quote and backslash escaped", () => {
    expect(allArgPaths({ card: 1, "it's": 2, "a\\b": 3 })).toEqual(["$['card']", "$['it\\'s']", "$['a\\\\b']"]);
    expect(allArgPaths([1, 2])).toEqual(["$[0]", "$[1]"]);
    expect(allArgPaths({})).toEqual([]);
  });

  it("maps policy paths over the action to paths over the arguments", () => {
    expect(
      argPathsOf(["$.args.card", "$['args'].a[*].b", "$.*.x", "$..cvv", "$.context.token", "$.args", "$.argsx.y"]),
    ).toEqual(["$.card", "$.a[*].b", "$.x", "$..cvv", "$"]);
  });
});
