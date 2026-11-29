/** Consume by approval id, approvals bound to one execution key, the stored-key trap, and reading an execution. */
import { describe, expect, it } from "vitest";
import { approve, deny } from "../src/approvers/index.js";
import { inbox, testGate } from "./helpers.js";

const policy = {
  approvers: { ops: { channel: "inbox" } },
  rules: { review: { ask: "send", approver: "ops" } },
};

function setup(extra: Record<string, unknown> = {}) {
  const ch = inbox();
  return { ch, ...testGate({ ...policy, ...extra }, { channels: [ch] }) };
}

const send = (over: Record<string, unknown> = {}) => ({ tool: "send", args: { to: "a@example.com" }, ...over });

describe("gate.consume(approvalId)", () => {
  it("consumes an approved approval by id, re-entrantly; another key on a consumed approval is already_used", async () => {
    const { gate } = setup();
    const asked = await gate.authorize(send({ call_id: "c1" }), { wait: false, consume: false });
    const id = asked.approval?.id as string;
    expect((await gate.consume(id, { executionKey: "msg-1" })).status).toBe("pending");
    await gate.respond(id, approve({ by: "inbox:ops" }));
    const a = await gate.consume(id, { executionKey: "msg-1" });
    expect(a.status).toBe("approved");
    expect(a.args).toEqual({ to: "a@example.com" });
    const again = await gate.consume(id, { executionKey: "msg-1" });
    expect(again.status).toBe("approved");
    expect(again.executionKey).toBe("msg-1");
    expect((await gate.consume(id, { executionKey: "msg-2" })).code).toBe("hitl.already_used");
    await a.succeeded();
  });

  it("refuses denied approvals, other tenants' ids, and a missing key", async () => {
    const { gate } = setup();
    const asked = await gate.authorize(send({ call_id: "c1", tenant: "t1" }), { wait: false, consume: false });
    const id = asked.approval?.id as string;
    await expect(gate.consume(id, { executionKey: "k" })).rejects.toMatchObject({ code: "hitl.not_found" });
    await expect(gate.consume(id, { executionKey: "k", tenant: "t2" })).rejects.toMatchObject({
      code: "hitl.not_found",
    });
    await expect(gate.consume(id, { executionKey: "", tenant: "t1" })).rejects.toMatchObject({
      code: "hitl.key_required",
    });
    await gate.respond(id, deny({ by: "inbox:ops", message: "no" }));
    expect((await gate.consume(id, { executionKey: "k", tenant: "t1" })).status).toBe("denied");
  });

  it("re-evaluates the current policy on the approved args (edited args when edited)", async () => {
    const { gate } = setup({ rules: { review: { ask: "send", approver: "ops", edits: true } } });
    const asked = await gate.authorize(send({ call_id: "c1" }), { wait: false, consume: false });
    const id = asked.approval?.id as string;
    await gate.respond(id, approve({ by: "inbox:ops", edited_args: { to: "b@example.com" } }));
    const a = await gate.consume(id, { executionKey: "k1" });
    expect(a.status).toBe("approved");
    expect(a.args).toEqual({ to: "b@example.com" });
  });

  it("needs the args when the stored ones are redacted, and they must be the approved ones", async () => {
    const { gate } = setup({ secrets: { send: ["$.args.to"] } });
    const asked = await gate.authorize(send({ call_id: "c1" }), { wait: false, consume: false });
    const id = asked.approval?.id as string;
    await gate.respond(id, approve({ by: "inbox:ops" }));
    await expect(gate.consume(id, { executionKey: "k1" })).rejects.toMatchObject({ code: "hitl.args_required" });
    expect((await gate.consume(id, { executionKey: "k1", args: { to: "evil@example.com" } })).code).toBe(
      "hitl.digest_mismatch",
    );
    const a = await gate.consume(id, { executionKey: "k2", args: { to: "a@example.com" } });
    expect(a.status).toBe("approved");
  });
});

describe("approvals bound to one execution key", () => {
  it("bindExecutionKey: any other key, or none, is refused; the bound key consumes", async () => {
    const { gate } = setup();
    const asked = await gate.authorize(send({ call_id: "c1" }), {
      wait: false,
      consume: false,
      bindExecutionKey: "th:c1",
    });
    const id = asked.approval?.id as string;
    expect(asked.approval?.bound_execution_key).toBe("th:c1");
    await gate.respond(id, approve({ by: "inbox:ops" }));
    expect((await gate.consume(id, { executionKey: "anything" })).code).toBe("hitl.execution_key_mismatch");
    expect((await gate.authorize(send({ call_id: "c1" }), { wait: false, executionKey: "other" })).code).toBe(
      "hitl.execution_key_mismatch",
    );
    expect((await gate.authorize(send({ call_id: "c1" }), { wait: false })).code).toBe("hitl.execution_key_mismatch");
    expect((await gate.consume(id, { executionKey: "th:c1" })).status).toBe("approved");
  });

  it('executionKey "call_id": the call id is the key and the approval is bound to it', async () => {
    const { gate } = setup();
    const asked = await gate.authorize(send({ call_id: "msg-7" }), { wait: false, executionKey: "call_id" });
    const id = asked.approval?.id as string;
    expect(asked.approval?.bound_execution_key).toBe("callid:-:-:-:msg-7");
    await gate.respond(id, approve({ by: "inbox:ops" }));
    expect((await gate.authorize(send({ call_id: "msg-7" }), { wait: false, executionKey: "anything" })).code).toBe(
      "hitl.execution_key_mismatch",
    );
    const ok = await gate.authorize(send({ call_id: "msg-7" }), { wait: false, executionKey: "call_id" });
    expect(ok.status).toBe("approved");
    expect(ok.executionKey).toBe("callid:-:-:-:msg-7");
    expect((await gate.authorize(send(), { wait: false, executionKey: "call_id" })).code).toBe("hitl.key_required");
  });
});

describe('executionKey "call_id" is a derived, leased key', () => {
  it("a second authorize before settle is execution_in_progress, never a second grant", async () => {
    const { gate } = setup();
    const act = { tool: "send", args: { to: "a@x" }, call_id: "toolu_1" };
    const asked = await gate.authorize(act, { wait: false, executionKey: "call_id" });
    await gate.respond(asked.approval?.id as string, approve({ by: "inbox:ops" }));
    const first = await gate.authorize(act, { wait: false, executionKey: "call_id" });
    const second = await gate.authorize(act, { wait: false, executionKey: "call_id" });
    expect([first.status, second.code]).toEqual(["approved", "hitl.execution_in_progress"]);
    await first.succeeded();
    expect((await gate.authorize(act, { wait: false, executionKey: "call_id" })).code).toBe("hitl.already_used");
  });

  it("two tenants using the same call id do not collide", async () => {
    const { gate } = setup();
    const keys: string[] = [];
    for (const tenant of ["t1", "t2"]) {
      const act = { tool: "send", args: { to: "a@x" }, call_id: "toolu_1", tenant };
      const asked = await gate.authorize(act, { wait: false, executionKey: "call_id" });
      await gate.respond(asked.approval?.id as string, approve({ by: "inbox:ops" }));
      const ok = await gate.authorize(act, { wait: false, executionKey: "call_id" });
      expect(ok.status).toBe("approved");
      keys.push(ok.executionKey as string);
      await ok.succeeded();
    }
    expect(keys).toEqual(["callid:t1:-:-:toolu_1", "callid:t2:-:-:toolu_1"]);
  });
});

describe("a call-id key stays leased on every route", () => {
  const act = { tool: "send", args: { to: "a@x" }, call_id: "toolu_1" };
  async function approvedBound() {
    const { gate } = setup();
    const p = await gate.authorize(act, { wait: false, executionKey: "call_id" });
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:ops" }));
    return { gate, id: p.approval?.id as string, bound: p.approval?.bound_execution_key as string };
  }

  it("consume by id with the bound string twice, then authorize: one grant, then execution_in_progress", async () => {
    const { gate, id, bound } = await approvedBound();
    expect(bound).toBe("callid:-:-:-:toolu_1");
    const first = await gate.consume(id, { executionKey: bound });
    const second = await gate.consume(id, { executionKey: bound });
    const third = await gate.authorize(act, { wait: false, executionKey: "call_id" });
    expect([first.status, second.code, third.code]).toEqual([
      "approved",
      "hitl.execution_in_progress",
      "hitl.execution_in_progress",
    ]);
    await first.succeeded();
  });

  it("authorize, then consume by id with the bound string: one grant, then execution_in_progress", async () => {
    const { gate, id, bound } = await approvedBound();
    const first = await gate.authorize(act, { wait: false, executionKey: "call_id" });
    const second = await gate.consume(id, { executionKey: bound });
    expect([first.status, second.code]).toEqual(["approved", "hitl.execution_in_progress"]);
    await first.succeeded();
  });

  it('a caller-passed callid: key is refused; use executionKey: "call_id"', async () => {
    const { gate } = await approvedBound();
    const r = await gate.authorize(act, { wait: false, executionKey: "callid:-:-:-:toolu_1" });
    expect(r.code).toBe("hitl.key_required");
    expect(r.decision.reason).toContain('executionKey: "call_id"');
  });
});

describe("a stored idempotency key passed back as key", () => {
  it("finds the same approval instead of appending the digest again", async () => {
    const { gate } = setup();
    for (const action of [send({ call_id: "c1" }), send()]) {
      const opts = { wait: false, consume: false, key: "langgraph:th:c1", adapter: "langgraph", scope: "th" };
      const first = await gate.authorize(action, opts);
      const stored = await gate.get(first.approval?.id as string);
      expect(stored?.idempotency_key).toMatch(/^langgraph:th:c1:sha256:[0-9a-f]{64}$/);
      const again = await gate.authorize(action, { ...opts, key: stored?.idempotency_key as string });
      expect(again.approval?.id).toBe(first.approval?.id);
    }
  });
});

describe("gate.execution(key)", () => {
  it("reads an execution record, tenant-checked, for an idempotent verify after settle", async () => {
    const { gate } = setup();
    const asked = await gate.authorize(send({ call_id: "c1", tenant: "t1" }), { wait: false, consume: false });
    const id = asked.approval?.id as string;
    await gate.respond(id, approve({ by: "inbox:ops" }));
    const a = await gate.consume(id, { executionKey: "msg-1", tenant: "t1" });
    await gate.settle("msg-1", { ok: true, tenant: "t1" });
    expect((await gate.consume(id, { executionKey: "msg-1", tenant: "t1" })).code).toBe("hitl.already_used");
    const exec = await gate.execution("msg-1", { tenant: "t1" });
    expect(exec).toMatchObject({ key: "msg-1", approval_id: id });
    expect(exec?.settled_at).toBeTruthy();
    expect(await gate.execution("msg-1", { tenant: "t2" })).toBeNull();
    expect(await gate.execution("msg-1")).toBeNull();
    expect(await gate.execution("nope", { tenant: "t1" })).toBeNull();
    expect(a.status).toBe("approved");
  });
});

describe("execution keys per tenant", () => {
  it("tenant B consuming under msg-1 never blocks tenant A's msg-1", async () => {
    const { gate } = setup();
    const ids: string[] = [];
    for (const tenant of ["t1", "t2"]) {
      const asked = await gate.authorize(send({ call_id: "c1", tenant }), { wait: false, consume: false });
      ids.push(asked.approval?.id as string);
      await gate.respond(asked.approval?.id as string, approve({ by: "inbox:ops" }));
    }
    const b = await gate.consume(ids[1] as string, { executionKey: "msg-1", tenant: "t2" });
    expect(b.status).toBe("approved");
    const a = await gate.consume(ids[0] as string, { executionKey: "msg-1", tenant: "t1" });
    expect(a.status).toBe("approved");
    expect(await gate.execution("msg-1", { tenant: "t1" })).toMatchObject({ key: "msg-1", approval_id: ids[0] });
    expect(await gate.execution("msg-1", { tenant: "t2" })).toMatchObject({ key: "msg-1", approval_id: ids[1] });
    await a.succeeded();
    await b.succeeded();
    expect((await gate.execution("msg-1", { tenant: "t1" }))?.settled_at).toBeTruthy();
  });
});

describe("a stale bound approval asked again", () => {
  it("keeps its execution key binding", async () => {
    const { gate, clock } = setup({ approvers: { ops: { channel: "inbox", timeout: "1h" } } });
    const asked = await gate.authorize(send({ call_id: "c1" }), {
      wait: false,
      consume: false,
      bindExecutionKey: "th:c1",
    });
    const id = asked.approval?.id as string;
    await gate.respond(id, approve({ by: "inbox:ops" }));
    clock.advance(2 * 3_600_000);
    const again = await gate.consume(id, { executionKey: "th:c1" });
    expect(again.status).toBe("pending");
    expect(again.approval?.id).not.toBe(id);
    expect(again.approval?.bound_execution_key).toBe("th:c1");
  });
});
