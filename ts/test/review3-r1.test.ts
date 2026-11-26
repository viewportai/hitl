import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256Hex } from "@viewportai/core";
import { afterAll, describe, expect, it, vi } from "vitest";
import { approve } from "../src/approvers/index.js";
import { Gate } from "../src/gate.js";
import { hmacSha256Hex } from "../src/redact.js";
import { SqliteStore } from "../src/sqlite/index.js";
import { MemoryStore } from "../src/store/memory.js";
import { inbox } from "./helpers.js";

const dir = mkdtempSync(join(tmpdir(), "hitl-r1-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const policy = { rules: { r: { ask: "call" } } };

async function marker(gate: Gate, value: string, tenant?: string, call = "c1"): Promise<string> {
  const p = await gate.authorize(
    { tool: "call", args: { password: value }, call_id: call, ...(tenant ? { tenant } : {}) },
    { wait: false },
  );
  return ((p.approval as NonNullable<typeof p.approval>).action.args as { password: string }).password;
}

describe("R1: redaction markers are keyed (HMAC), not a crackable hash", () => {
  it("HMAC matches RFC 4231 test case 2", () => {
    expect(hmacSha256Hex("Jefe", "what do ya want for nothing?")).toBe(
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    );
  });

  it("a PIN and a short password do not reveal their plain SHA-256 prefix", async () => {
    const gate = new Gate(policy, { store: new MemoryStore(), channels: [inbox()], defaultChannel: "inbox" });
    for (const [i, v] of ["482913", "hunter2"].entries()) {
      const m = await marker(gate, v, undefined, `c${i}`);
      expect(m).toMatch(/^\[redacted hmac:[0-9a-f]{12}\]$/);
      expect(m).not.toContain(sha256Hex(v).slice(0, 12));
    }
  });

  it("two gates over one sqlite file share the stored key; tenants differ; a fresh gate still settles", async () => {
    const path = join(dir, "r1.sqlite");
    const mk = () =>
      new Gate(policy, {
        store: new SqliteStore(path, { driver: "better-sqlite3" }),
        channels: [inbox()],
        defaultChannel: "inbox",
      });
    const a = mk();
    const b = mk();
    const ma = await marker(a, "hunter2", "acme", "c1");
    const mb = await marker(b, "hunter2", "acme", "c2");
    expect(ma).toBe(mb);
    expect(await marker(b, "hunter2", "beta", "c3")).not.toBe(ma);
    const p = await a.authorize({ tool: "call", args: { password: "x" }, call_id: "c4" }, { wait: false });
    await a.respond(p.approval?.id as string, approve({ by: "inbox:dana" }));
    const fresh = mk();
    const run = await fresh.authorize({ tool: "call", args: { password: "x" }, call_id: "c4" }, { wait: false });
    expect(run.status).toBe("approved");
    await run.succeeded();
  });

  it("an explicit key wins; rotation is explicit; without secret support each gate has its own key", async () => {
    const store = new MemoryStore();
    const k = "0123456789abcdef-production";
    const explicit = await marker(
      new Gate(policy, { store, channels: [inbox()], defaultChannel: "inbox", redactKey: k }),
      "v",
    );
    expect(explicit).toBe(`[redacted hmac:${hmacSha256Hex(k, "v").slice(0, 12)}]`);
    expect(() => new Gate(policy, { redactKey: "short" })).toThrow(/16 bytes/);
    const g = new Gate(policy, { store, channels: [inbox()], defaultChannel: "inbox" });
    const before = await marker(g, "v", undefined, "r1");
    await g.rotateRedactKey();
    expect(await marker(g, "v", undefined, "r2")).not.toBe(before);
    await expect(new Gate(policy, { redactKey: k }).rotateRedactKey()).rejects.toMatchObject({
      code: "hitl.redact_key",
    });
    const bare = Object.assign(Object.create(new MemoryStore()), {
      getSecret: undefined,
      putSecretIfAbsent: undefined,
    });
    const warn = vi.fn();
    const x = new Gate(policy, { store: bare, channels: [inbox()], defaultChannel: "inbox", logger: { warn } });
    const y = new Gate(policy, { store: bare, channels: [inbox()], defaultChannel: "inbox" });
    expect(await marker(x, "v", undefined, "x1")).not.toBe(await marker(y, "v", undefined, "y1"));
    expect(warn.mock.calls.join()).toMatch(/redactKey/);
  });
});
