import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Event } from "@viewportai/core";
import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import { afterAll, describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { receiptsVerify } from "../src/cli/commands.js";
import type { HitlError } from "../src/errors.js";
import { Gate, type GateOptions } from "../src/gate.js";
import { Policy } from "../src/policy/policy.js";
import { PostgresStore } from "../src/postgres/index.js";
import { type Receipt, verifyReceipts } from "../src/receipts/chain.js";
import { FileReceipts } from "../src/receipts/file.js";
import { SqliteStore } from "../src/sqlite/index.js";
import { MemoryStore } from "../src/store/memory.js";
import type { HitlStore, ReceiptStore } from "../src/store/types.js";
import { inbox, waitFor } from "./helpers.js";
import { HAS_BETTER_SQLITE3, SQLITE_DRIVER } from "./sqlite-driver.js";

const dir = mkdtempSync(join(tmpdir(), "hitl-tenancy-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const dsn = process.env.VIEWPORT_HITL_TEST_POSTGRES_DSN;

const POLICIES: Record<string, Record<string, unknown>> = {
  acme: {
    approvers: { finance: { channel: "inbox", members: ["inbox:dana"] } },
    rules: {
      refunds: { allow: "issue_refund" },
      large: { ask: "issue_refund", when: { args: { amount: { gt: 50 } } }, approver: "finance" },
    },
  },
  beta: { rules: { "no-refunds": { deny: "issue_refund", reason: "Beta never refunds" } } },
};
const refund = (tenant: string, amount: number, call = "c1") => ({
  tool: "issue_refund",
  args: { amount },
  call_id: call,
  tenant,
});

function setup(options: Partial<GateOptions> = {}, store: HitlStore = new MemoryStore()) {
  const ch = inbox();
  const calls: (string | null)[] = [];
  const events: Event[] = [];
  const errors: HitlError[] = [];
  const gate = new Gate({
    store,
    clock: new FakeClock(),
    ids: new SequentialIds(),
    channels: [ch],
    receipts: true,
    sink: (e) => void events.push(e),
    onError: (e) => void errors.push(e),
    policyResolver: (tenant) => {
      calls.push(tenant);
      const p = tenant === null ? undefined : POLICIES[tenant];
      if (!p) throw new Error(`no policy for ${tenant}`);
      return p;
    },
    ...options,
  });
  return { gate, ch, calls, events, errors, store };
}

async function chain(store: ReceiptStore, tenant: string | null): Promise<Receipt[]> {
  const out: Receipt[] = [];
  for await (const r of store.read({ chain: tenant })) out.push(r);
  return out;
}

describe("two tenants on one gate", () => {
  it("different policies, independent chains that verify alone, tenant on events and requests", async () => {
    const { gate, ch, events, store } = setup();
    const a = await gate.authorize(refund("acme", 900), { wait: false });
    expect(a.status).toBe("pending");
    expect(ch.requests[0]?.tenant).toBe("acme");
    const b = await gate.authorize(refund("beta", 900));
    expect(b.status).toBe("denied");
    expect(b.decision.reason).toBe("Beta never refunds");
    expect((await gate.authorize(refund("acme", 5))).status).toBe("allowed");
    // Membership comes from the approval's own tenant policy.
    const id = a.approval?.id as string;
    expect((await gate.respond(id, approve({ by: "inbox:eve" }))).status).toBe("rejected");
    expect((await gate.respond(id, approve({ by: "inbox:dana" }))).status).toBe("accepted");
    const r = await gate.authorize(refund("acme", 900), { wait: false });
    expect(r.status).toBe("approved");
    await r.succeeded();

    const receipts = store.receipts as ReceiptStore;
    const acme = await chain(receipts, "acme");
    const beta = await chain(receipts, "beta");
    expect(acme.every((x) => x.tenant === "acme")).toBe(true);
    expect(beta.every((x) => x.tenant === "beta")).toBe(true);
    expect(beta.map((x) => x.seq)).toEqual([1]);
    expect(acme.map((x) => x.kind)).toEqual(
      expect.arrayContaining(["decision", "approval_requested", "approval_response", "approval_decided", "executed"]),
    );
    expect(await chain(receipts, null)).toEqual([]);
    expect((await verifyReceipts(acme)).ok).toBe(true);
    expect((await verifyReceipts(beta)).ok).toBe(true);
    expect(await receipts.chains?.()).toEqual(["acme", "beta"]);
    const tenants = events.map((e) => (e as { tenant?: string }).tenant);
    expect(tenants).toContain("acme");
    expect(tenants).toContain("beta");
    expect(tenants.every((t) => t === "acme" || t === "beta")).toBe(true);
  });

  it("the resolver runs per call; parses are shared by content, never keyed by tenant", async () => {
    const shared = { rules: { all: { allow: "*" } } };
    const calls: (string | null)[] = [];
    const { gate } = setup({
      policyResolver: (t) => {
        calls.push(t);
        return { ...shared };
      },
    });
    const p1 = await gate.policyFor("one");
    const p2 = await gate.policyFor("two");
    expect(p1).toBe(p2);
    await gate.authorize(refund("one", 1));
    await gate.authorize({ tool: "issue_refund", args: {} });
    expect(calls).toEqual(["one", "two", "one", null]);
    expect(() => gate.policy).toThrow(/policyFor/);
    expect(gate.reload().rules).toBe(0);
    const p3 = await gate.policyFor("one");
    expect(p3).not.toBe(p1);
    expect(p3.digest).toBe(p1.digest);
  });

  it("accepts a Policy and paths from the resolver", async () => {
    const policy = Policy.fromObject({ rules: { all: { deny: "*" } } });
    const { gate } = setup({ policyResolver: (t) => (t === "p" ? policy : ["/no/such/policies"]) });
    expect((await gate.authorize(refund("p", 1))).status).toBe("denied");
    expect(await gate.policyFor("p")).toBe(policy);
    const bad = await gate.authorize(refund("q", 1));
    expect(bad.code).toBe("hitl.policy_unavailable");
  });

  it("a failing, invalid or slow resolver denies only that tenant (hitl.policy_unavailable)", async () => {
    const clock = new FakeClock();
    const { gate, errors, ch, store } = setup({
      clock,
      policyResolverTimeoutMs: 1000,
      policyResolver: async (tenant) => {
        if (tenant === "slow") return new Promise(() => {});
        if (tenant === "invalid") return { rules: { x: { maybe: "y" } } };
        if (tenant === "weird") return 42 as never;
        return POLICIES[tenant as string] ?? Promise.reject(new Error("down"));
      },
    });
    for (const t of ["gone", "invalid", "weird"]) {
      const r = await gate.authorize(refund(t, 900), { wait: false });
      expect(r.status).toBe("denied");
      expect(r.code).toBe("hitl.policy_unavailable");
    }
    const slow = gate.authorize(refund("slow", 900), { wait: false });
    await waitFor(() => clock.pending > 0, "the policy resolver timeout");
    clock.advance(1000);
    expect((await slow).code).toBe("hitl.policy_unavailable");
    expect((await gate.evaluate(refund("gone", 1))).effect).toBe("deny");
    expect(errors.map((e) => e.code)).toEqual(Array(5).fill("hitl.policy_unavailable"));
    expect(ch.requests).toEqual([]);
    expect((await gate.authorize(refund("acme", 5))).status).toBe("allowed");
    // The refusals are on the tenant's own chain.
    const gone = await chain(store.receipts as ReceiptStore, "gone");
    expect(gone.map((r) => r.code)).toEqual(["hitl.policy_unavailable"]);
  });

  it("a respond whose tenant policy is unavailable is rejected, never applied", async () => {
    let up = true;
    const { gate } = setup({
      policyResolver: (t) => {
        if (!up) throw new Error("down");
        return POLICIES[t as string] as Record<string, unknown>;
      },
    });
    const a = await gate.authorize(refund("acme", 900), { wait: false });
    up = false;
    const r = await gate.respond(a.approval?.id as string, approve({ by: "inbox:dana" }));
    expect(r).toMatchObject({ status: "rejected", code: "hitl.policy_unavailable" });
    expect((await gate.get(a.approval?.id as string))?.status).toBe("pending");
  });

  it("refuses policy together with policyResolver", () => {
    expect(() => new Gate({ policy: { rules: {} }, policyResolver: () => ({}) })).toThrow(/not both/);
  });

  it("request() renders with the tenant's last resolved policy", async () => {
    const { gate } = setup();
    const a = await gate.authorize(refund("acme", 900), { wait: false });
    expect(gate.request(a.approval as never, "finance").approver).toBe("finance");
  });

  it("concurrent appends for two tenants do not wait on each other", async () => {
    const inner = new MemoryStore();
    const receipts = inner.receipts as ReceiptStore;
    let release: () => void = () => {};
    const blocked = new Promise<void>((r) => {
      release = r;
    });
    const store = Object.assign(Object.create(inner) as MemoryStore, {
      receipts: {
        ...receipts,
        head: (c?: string | null) => receipts.head(c),
        read: (o?: never) => receipts.read(o),
        async append(r: Receipt, head: string | null) {
          if (r.tenant === "acme") await blocked;
          return receipts.append(r, head);
        },
      } satisfies ReceiptStore,
    });
    const { gate } = setup({}, store);
    const slow = gate.authorize(refund("acme", 5));
    const fast = await gate.authorize(refund("beta", 5));
    expect(fast.status).toBe("denied");
    expect(await chain(receipts, "beta")).toHaveLength(1);
    expect(await chain(receipts, "acme")).toHaveLength(0);
    release();
    expect((await slow).status).toBe("allowed");
  });
});

describe("store reads filtered by tenant", () => {
  async function seed(store: HitlStore) {
    const gate = new Gate(
      { x: "ask" },
      { store, clock: new FakeClock(), ids: new SequentialIds(), channels: [inbox()], defaultChannel: "inbox" },
    );
    for (const t of ["acme", "beta", "gamma"])
      await gate.authorize({ tool: "x", call_id: `c-${t}`, tenant: t }, { wait: false });
    await gate.authorize({ tool: "x", call_id: "c-none" }, { wait: false });
    return gate;
  }
  const tenants = async (it: AsyncIterable<{ tenant: string | null }>) => {
    const out: (string | null)[] = [];
    for await (const a of it) out.push(a.tenant);
    return out.sort((a, b) => String(a).localeCompare(String(b)));
  };
  const stores: [string, () => HitlStore, boolean][] = [
    ["memory", () => new MemoryStore(), true],
    ["sqlite", () => new SqliteStore(join(dir, `f${Math.random()}.sqlite`), { driver: SQLITE_DRIVER }), true],
    ["postgres", () => new PostgresStore(dsn as string, { prefix: `hitl_tn${process.pid}_` }), dsn !== undefined],
  ];
  for (const [name, make, enabled] of stores) {
    it.skipIf(!enabled)(`${name}: one tenant, a list, null, and an empty list`, async () => {
      const store = make();
      try {
        const gate = await seed(store);
        expect(await tenants(gate.pending({ tenant: "acme" }))).toEqual(["acme"]);
        expect(await tenants(gate.pending({ tenant: ["acme", "gamma"] }))).toEqual(["acme", "gamma"]);
        expect(await tenants(gate.pending({ tenant: [null, "beta"] }))).toEqual(["beta", null]);
        expect(await tenants(gate.pending({ tenant: null }))).toEqual([null]);
        expect(await tenants(gate.pending({ tenant: [] }))).toEqual([]);
        expect((await store.list({ tenant: "nobody" })).items).toEqual([]);
      } finally {
        if (store instanceof PostgresStore) await store.dropTables();
        await store.close?.();
      }
    });
  }
});

describe("read-only stores", () => {
  it("sqlite: reads and paged receipt reads work; every write raises hitl.read_only; no migrations", async () => {
    const path = join(dir, "ro.sqlite");
    const rw = new SqliteStore(path, { driver: SQLITE_DRIVER });
    const { gate } = setup({}, rw);
    await gate.authorize(refund("acme", 900), { wait: false });
    await gate.authorize(refund("beta", 1));
    await rw.close();
    for (const driver of [...(HAS_BETTER_SQLITE3 ? (["better-sqlite3"] as const) : []), "node:sqlite"] as const) {
      if (driver === "node:sqlite") {
        try {
          await import("node:sqlite");
        } catch {
          continue;
        }
      }
      const ro = new SqliteStore(path, { readonly: true, driver });
      expect(ro.readOnly).toBe(true);
      const page = await ro.list({ tenant: ["acme"] });
      expect(page.items).toHaveLength(1);
      const a = page.items[0] as NonNullable<(typeof page.items)[0]>;
      const receipts = ro.receipts;
      const first: number[] = [];
      for await (const r of receipts.read({ chain: "acme", limit: 1 })) first.push(r.seq);
      expect(first).toEqual([1]);
      expect(await receipts.chains?.()).toEqual(["acme", "beta"]);
      const writes: (() => Promise<unknown>)[] = [
        () => ro.createOrGet(a),
        () => ro.update({ ...a, version: a.version + 1 }, a.version),
        () => ro.reserve({ key: "k", amount: 1, max: 5, windowMs: 1000, ttlMs: 1000, now: 0 }),
        () => ro.commit("x"),
        () => ro.release("x"),
        () => ro.putGrant({} as never),
        () => ro.revokeGrant("g", "now"),
        () => ro.putExecution({ key: "k" } as never),
        () => ro.settleExecution("k", { ok: true, settled_at: "now" }),
        () => ro.deleteExecution("k"),
        () => ro.appendHistory({} as never, { now: 0, retentionMs: null, maxEntries: 1 }),
        () => receipts.append({ seq: 9, tenant: "acme" } as never, null),
      ];
      for (const w of writes) await expect(w()).rejects.toMatchObject({ code: "hitl.read_only" });
      // A gate on a read-only store fails closed.
      const g = new Gate(POLICIES.acme as Record<string, unknown>, { store: ro, channels: [inbox()] });
      expect((await g.authorize(refund("acme", 900, "c9"), { wait: false })).code).toBe("hitl.store_unavailable");
      await ro.close();
    }
    await expect(
      new SqliteStore(join(dir, "missing.sqlite"), { readonly: true, driver: SQLITE_DRIVER }).get("x"),
    ).rejects.toMatchObject({
      code: "hitl.store_unavailable",
    });
  });

  it.skipIf(!dsn)(
    "postgres: reads work, writes raise hitl.read_only, tenant chains do not block each other",
    async () => {
      const prefix = `hitl_ro${process.pid}_`;
      const rw = new PostgresStore(dsn as string, { prefix });
      try {
        const { gate } = setup({}, rw);
        await gate.authorize(refund("acme", 900), { wait: false });
        const ro = new PostgresStore(dsn as string, { prefix, readonly: true });
        expect((await ro.list({ tenant: "acme" })).items).toHaveLength(1);
        await expect(ro.commit("x")).rejects.toMatchObject({ code: "hitl.read_only" });
        await expect(ro.receipts.append({ seq: 1, tenant: "acme" } as never, null)).rejects.toMatchObject({
          code: "hitl.read_only",
        });
        // The session itself is read-only too.
        const pool = await (ro as unknown as { pool(): Promise<{ query(s: string): Promise<unknown> }> }).pool();
        await expect(pool.query(`DELETE FROM ${prefix}approvals`)).rejects.toThrow(/read-only/);
        await ro.close();

        // Hold acme's chain lock in another transaction: beta still appends.
        const { default: pg } = (await import("pg")) as unknown as {
          default: {
            Client: new (
              o: unknown,
            ) => { connect(): Promise<void>; query(s: string, p?: unknown[]): Promise<unknown>; end(): Promise<void> };
          };
        };
        const holder = new pg.Client({ connectionString: dsn });
        await holder.connect();
        await holder.query("BEGIN");
        await holder.query("SELECT pg_advisory_xact_lock(hashtext($1))", [
          `viewport_hitl_receipts:${prefix}receipts:t:acme`,
        ]);
        const acme = gate.authorize(refund("acme", 5, "c2"));
        expect((await gate.authorize(refund("beta", 5, "c3"))).status).toBe("denied");
        let acmeDone = false;
        void acme.then(() => {
          acmeDone = true;
        });
        await new Promise((r) => setTimeout(r, 50));
        expect(acmeDone).toBe(false);
        await holder.query("COMMIT");
        await holder.end();
        expect((await acme).status).toBe("allowed");
      } finally {
        await rw.dropTables();
        await rw.close();
      }
    },
  );
});

describe("viewport-hitl receipts verify --chain", () => {
  const io = () => {
    const out: string[] = [];
    const err: string[] = [];
    return { out, err, io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l) } };
  };

  it("verifies one tenant's chain in a file or a store", async () => {
    const file = join(dir, "r.jsonl");
    const { gate } = setup({ receipts: file });
    await gate.authorize(refund("acme", 5));
    await gate.authorize(refund("beta", 5));
    await gate.authorize(refund("we/ird..", 5));
    expect(await new FileReceipts(file).chains()).toEqual(["acme", "beta", "we/ird.."]);
    const a = io();
    expect(await receiptsVerify(file, { chain: "acme" }, a.io)).toBe(0);
    expect(a.out[0]).toMatch(/^ok \(chain acme\): 1 receipts/);
    const none = io();
    expect(await receiptsVerify(file, { chain: "nobody" }, none.io)).toBe(1);
    expect(none.err[0]).toMatch(/no receipts on chain nobody/);
    const path = join(dir, "v.sqlite");
    const store = new SqliteStore(path, { driver: SQLITE_DRIVER });
    await setup({}, store).gate.authorize(refund("beta", 5));
    await store.close();
    const b = io();
    expect(await receiptsVerify(path, { chain: "beta" }, b.io)).toBe(0);
    expect(b.out[0]).toMatch(/^ok \(chain beta\): 1 receipts/);
  });
});
