import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import type { Channel, StatusQuery } from "../src/channel/types.js";
import { verifyStandardWebhook } from "../src/crypto/index.js";
import { Gate } from "../src/gate.js";
import { slack } from "../src/slack/index.js";
import { MemoryStore } from "../src/store/memory.js";
import { statusRequest } from "../src/testing/index.js";
import type { ReviewInput } from "../src/types.js";
import { webhook } from "../src/webhook/index.js";
import { inbox } from "./helpers.js";

const policy = {
  approvers: { ops: { channel: "webhook" }, other: { channel: "inbox" } },
  rules: {
    big: { ask: "issue_refund", when: { args: { amount: { gt: 50 } } }, approver: "ops" },
    del: { ask: "delete_user", approver: "other" },
  },
};
const T0 = Date.UTC(2026, 10, 25, 10, 0, 0);

function setup() {
  const clock = new FakeClock(T0);
  const sent: unknown[] = [];
  const wh = webhook({
    url: "https://ops.test/in",
    secret: "out-secret",
    inboundSecret: "in-secret",
    now: () => clock.now(),
    fetch: async (_u, init) => {
      sent.push(JSON.parse(init.body));
      return { ok: true, status: 200, json: async () => ({}), text: async () => "" };
    },
  });
  const gate = new Gate(policy, { clock, ids: new SequentialIds(), channels: [wh, inbox()] });
  return { gate, clock, sent, handler: gate.webhooks({ basePath: "/hitl" }) };
}

describe("signed status reads at gate.webhooks() (Console H7)", () => {
  it("serves the lifecycle (never args), signed with the outbound secret", async () => {
    const { gate, clock, handler } = setup();
    const p = await gate.authorize(
      { tool: "issue_refund", args: { amount: 900, card: "4111" }, call_id: "c1" },
      { wait: false },
    );
    const id = p.approval?.id as string;
    const res = await handler(await statusRequest({ secret: "in-secret", approvalId: id, now: clock.now() }));
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).not.toContain("4111");
    expect(JSON.parse(body)).toMatchObject({
      type: "approval.status",
      data: {
        approval_id: id,
        status: "pending",
        tool: "issue_refund",
        requirements: [{ approver: "ops", satisfied: false }],
      },
    });
    expect((await verifyStandardWebhook("out-secret", res.headers, body, clock.now())).ok).toBe(true);
  });

  it("unauthenticated, forged, replayed-for-another-id or stale reads get 401 and no data", async () => {
    const { gate, clock, handler } = setup();
    const a = await gate.authorize({ tool: "issue_refund", args: { amount: 900 }, call_id: "c1" }, { wait: false });
    const b = await gate.authorize({ tool: "issue_refund", args: { amount: 901 }, call_id: "c2" }, { wait: false });
    const id = a.approval?.id as string;
    const bare = await handler(new Request(`https://example.test/hitl/webhook/approvals/${id}`));
    expect(bare.status).toBe(401);
    expect(await bare.text()).not.toContain(id);
    const wrong = await handler(await statusRequest({ secret: "out-secret", approvalId: id, now: clock.now() }));
    expect(wrong.status).toBe(401);
    // A signature for approval A replayed against B's URL.
    const signed = await statusRequest({ secret: "in-secret", approvalId: id, now: clock.now() });
    const replay = new Request(`https://example.test/hitl/webhook/approvals/${b.approval?.id}`, {
      headers: signed.headers,
    });
    expect((await handler(replay)).status).toBe(401);
    const stale = await handler(
      await statusRequest({ secret: "in-secret", approvalId: id, now: clock.now() - 600_000 }),
    );
    expect(stale.status).toBe(401);
  });

  it("404 for approvals this channel was never asked about, unknown ids, and channels without status", async () => {
    const { gate, clock, handler } = setup();
    const other = await gate.authorize({ tool: "delete_user", call_id: "d1" }, { wait: false });
    const notMine = await handler(
      await statusRequest({ secret: "in-secret", approvalId: other.approval?.id as string, now: clock.now() }),
    );
    expect(notMine.status).toBe(404);
    expect(
      (await handler(await statusRequest({ secret: "in-secret", approvalId: "apr_nope", now: clock.now() }))).status,
    ).toBe(404);
    const g2 = new Gate(policy, { channels: [slack({ token: "x", signingSecret: "s", channel: "C1" })] });
    const r = await g2.webhooks()(new Request("https://example.test/slack/approvals/apr_1"));
    expect(r.status).toBe(404);
  });
});

/** A channel that holds answers the gate never received (a lost callback) and serves them on status pull. */
function pullChannel() {
  const held = new Map<string, ReviewInput[]>();
  const queries: StatusQuery[] = [];
  let fail = false;
  const ch: Channel & { held: typeof held; queries: StatusQuery[]; setFail(v: boolean): void } = {
    name: "remote",
    held,
    queries,
    setFail: (v) => {
      fail = v;
    },
    async deliver() {
      return { ref: "r1" };
    },
    async status(q) {
      queries.push(q);
      if (fail) throw new Error("remote down");
      return held.get(q.approval_id) ?? [];
    },
  };
  return ch;
}

describe("Channel.status pulls missed answers (Console H7)", () => {
  it("the wait loop pulls on the clock and a review is applied once, whichever way it arrives", async () => {
    const clock = new FakeClock(T0);
    const ch = pullChannel();
    const gate = new Gate(
      { x: "ask" },
      { clock, ids: new SequentialIds(), channels: [ch], defaultChannel: "remote", pollMs: { min: 1000, max: 1000 } },
    );
    const p = gate.authorize({ tool: "x", call_id: "c1" });
    for (let i = 0; i < 50 && clock.pending === 0; i++) await Promise.resolve();
    const a = (await gate.get("apr_1")) as NonNullable<Awaited<ReturnType<Gate["get"]>>>;
    ch.held.set(a.id, [
      { answer: "deny", by: "remote:x" } as ReviewInput,
      { ...approve({ by: "remote:dana" }), id: "remote:msg_1" },
    ]);
    for (let i = 0; i < 40; i++) {
      clock.advance(1000);
      for (let j = 0; j < 30; j++) await Promise.resolve();
    }
    const auth = await p;
    expect(auth.status).toBe("approved");
    expect(ch.queries[0]?.delivery.channel).toBe("remote");
    // The same review arriving through the callback later is a duplicate.
    expect((await gate.respond(a.id, { ...approve({ by: "remote:dana" }), id: "remote:msg_1" })).status).toBe(
      "duplicate",
    );
    expect((await gate.get(a.id))?.reviews).toHaveLength(1);
  });

  it("sweep() pulls for pending approvals; failures change nothing", async () => {
    const ch = pullChannel();
    const store = new MemoryStore();
    const gate = new Gate({ x: "ask" }, { store, ids: new SequentialIds(), channels: [ch], defaultChannel: "remote" });
    const p = await gate.authorize({ tool: "x", call_id: "c1" }, { wait: false });
    const id = p.approval?.id as string;
    ch.setFail(true);
    expect(await gate.sweep()).toBe(0);
    expect((await gate.get(id))?.status).toBe("pending");
    ch.setFail(false);
    ch.held.set(id, [{ ...approve({ by: "remote:dana" }), id: "remote:msg_2" }]);
    expect(await gate.sweep()).toBe(1);
    expect((await gate.get(id))?.status).toBe("approved");
  });
});
