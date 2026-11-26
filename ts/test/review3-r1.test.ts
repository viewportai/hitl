import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256Hex } from "@viewportai/core";
import { afterAll, describe, expect, it, vi } from "vitest";
import { approve } from "../src/approvers/index.js";
import { Gate } from "../src/gate.js";
import { deriveRedactKey, hmacSha256Hex, redactionMarker } from "../src/redact.js";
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

  it("an explicit master key gives identical markers across gates, per tenant, with nothing stored (F2)", async () => {
    const path = join(dir, "r1.sqlite");
    const store = () => new SqliteStore(path, { driver: "better-sqlite3" });
    const master = "production-master-key-0001-at-least-32b";
    const mk = () =>
      new Gate(policy, { store: store(), channels: [inbox()], defaultChannel: "inbox", redactKey: master });
    const a = mk();
    const b = mk();
    const ma = await marker(a, "hunter2", "acme", "c1");
    expect(await marker(b, "hunter2", "acme", "c2")).toBe(ma);
    expect(ma).toBe(redactionMarker("hunter2", deriveRedactKey(master, "acme")));
    expect(await marker(b, "hunter2", "beta", "c3")).not.toBe(ma);
    // null and "" never share a key.
    expect(deriveRedactKey(master, null)).not.toEqual(deriveRedactKey(master, ""));
    const p = await a.authorize({ tool: "call", args: { password: "x" }, call_id: "c4" }, { wait: false });
    await a.respond(p.approval?.id as string, approve({ by: "inbox:dana" }));
    const run = await mk().authorize({ tool: "call", args: { password: "x" }, call_id: "c4" }, { wait: false });
    expect(run.status).toBe("approved");
    await run.succeeded();
    expect(await store().getSecret("redact:t:acme")).toBeNull();
  });

  it("a shared store without a key is a configuration error unless redactKey: store opts in (F2)", async () => {
    vi.stubEnv("VIEWPORT_HITL_REDACT_KEY", "");
    try {
      const path = join(dir, "r1b.sqlite");
      expect(() => new Gate(policy, { store: new SqliteStore(path, { driver: "better-sqlite3" }) })).toThrow(
        expect.objectContaining({
          code: "hitl.config_invalid",
          message: expect.stringMatching(/VIEWPORT_HITL_REDACT_KEY/),
        }),
      );
      expect(
        () => new Gate(policy, { store: new SqliteStore(path, { driver: "better-sqlite3" }), redact: false }),
      ).not.toThrow();
      const warn = vi.fn();
      const mk = () =>
        new Gate(policy, {
          store: new SqliteStore(path, { driver: "better-sqlite3" }),
          channels: [inbox()],
          defaultChannel: "inbox",
          redactKey: "store",
          logger: { warn },
        });
      const a = mk();
      expect(warn.mock.calls.join()).toMatch(/store readers can brute-force/);
      const ma = await marker(a, "v", "acme", "s1");
      expect(await marker(mk(), "v", "acme", "s2")).toBe(ma);
      await a.rotateRedactKey("acme");
      expect(await marker(a, "v", "acme", "s3")).not.toBe(ma);
      const ro = new SqliteStore(path, { readonly: true, driver: "better-sqlite3" });
      await expect(ro.getSecret("redact:t:acme")).rejects.toMatchObject({ code: "hitl.read_only" });
      await ro.close();
      // A memory store keeps a random key per gate: single process, no error.
      const x = new Gate(policy, { channels: [inbox()], defaultChannel: "inbox" });
      const y = new Gate(policy, { channels: [inbox()], defaultChannel: "inbox" });
      expect(await marker(x, "v", undefined, "x1")).not.toBe(await marker(y, "v", undefined, "y1"));
      await expect(x.rotateRedactKey()).rejects.toMatchObject({ code: "hitl.redact_key" });
      expect(() => new Gate(policy, { redactKey: "short" })).toThrow(
        expect.objectContaining({ code: "hitl.config_invalid" }),
      );
      expect(() => new Gate(policy, { redactKey: `hex:${"ab".repeat(31)}` })).toThrow(/32 bytes/);
      expect(() => new Gate(policy, { redactKey: `hex:${"ab".repeat(32)}` })).not.toThrow();
      expect(() => new Gate(policy, { redactKey: `base64:${btoa("x".repeat(32))}` })).not.toThrow();
      expect(() => new Gate(policy, { redactKey: "hex:zz" })).toThrow(
        expect.objectContaining({ code: "hitl.config_invalid" }),
      );
      for (const bad of [
        `hex:0g${"ab".repeat(31)}`,
        `hex:${"ab".repeat(32)}a`,
        `hex:${"ab".repeat(16)} ${"ab".repeat(16)}`,
        `base64:${btoa("x".repeat(32)).replace(/=+$/, "")}`,
        `base64:${btoa("x".repeat(32))}\n`,
        `base64:${btoa("x".repeat(32)).slice(0, -2)}x=`,
      ])
        expect(() => new Gate(policy, { redactKey: bad })).toThrow(
          expect.objectContaining({ code: "hitl.config_invalid" }),
        );
      vi.stubEnv("VIEWPORT_HITL_REDACT_KEY", "store");
      expect(() => new Gate(policy, {})).toThrow(/chosen in code/);
      vi.stubEnv("VIEWPORT_HITL_REDACT_KEY", "");
    } finally {
      vi.unstubAllEnvs();
    }
  });
});
