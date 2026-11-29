/** SQLite first open under contention: concurrent processes on a fresh file, and a failed setup never sticks. */
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { SqliteStore } from "../src/sqlite/index.js";
import { openRaw, SQLITE_DRIVER } from "./sqlite-driver.js";

const dir = mkdtempSync(join(tmpdir(), "hitl-sqlite-open-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const src = join(import.meta.dirname, "../src");

describe("SQLite first open", () => {
  it("eight processes opening one fresh file at the same instant all succeed", async () => {
    writeFileSync(
      join(dir, "hooks.mjs"),
      `export async function resolve(spec, ctx, next) {
  try { return await next(spec, ctx); } catch (e) {
    if (spec.endsWith(".js") && ctx.parentURL?.endsWith(".ts")) return next(spec.slice(0, -3) + ".ts", ctx);
    throw e;
  }
}`,
    );
    writeFileSync(
      join(dir, "register.mjs"),
      `import { register } from "node:module"; register(${JSON.stringify(pathToFileURL(join(dir, "hooks.mjs")).href)});`,
    );
    const db = join(dir, "fresh.sqlite");
    const start = Date.now() + 1500;
    writeFileSync(
      join(dir, "open.mjs"),
      `import { SqliteStore } from ${JSON.stringify(pathToFileURL(join(src, "sqlite/index.ts")).href)};
while (Date.now() < ${start}) await new Promise((r) => setTimeout(r, 1));
const store = new SqliteStore(${JSON.stringify(db)}, { driver: ${JSON.stringify(SQLITE_DRIVER)} });
try { await store.putSecretIfAbsent("k" + process.pid, "v"); await store.list({}); console.log("OK"); }
catch (e) { console.log("FAIL " + (e?.cause?.message ?? e?.message)); }
await store.close();`,
    );
    const runs = Array.from({ length: 8 }, () => {
      const child = spawn(
        process.execPath,
        ["--experimental-strip-types", "--no-warnings", "--import", join(dir, "register.mjs"), join(dir, "open.mjs")],
        { stdio: ["ignore", "pipe", "pipe"] },
      );
      let out = "";
      child.stdout.on("data", (d) => {
        out += String(d);
      });
      return new Promise<string>((resolve) => {
        const timer = setTimeout(() => child.kill(), 30_000);
        child.on("exit", () => {
          clearTimeout(timer);
          resolve(out.trim());
        });
      });
    });
    expect(await Promise.all(runs)).toEqual(Array(8).fill("OK"));
  }, 60_000);

  it("a failed setup is not cached: the next call opens again", async () => {
    const real = openRaw(":memory:");
    let failures = 1;
    const flaky = {
      exec: (sql: string) => {
        if (sql.includes("CREATE TABLE") && failures-- > 0) throw new Error("disk I/O error");
        return real.exec(sql);
      },
      prepare: (sql: string) => real.prepare(sql),
      close: () => real.close(),
    };
    const store = new SqliteStore(":memory:", { database: flaky as never });
    await expect(store.list({})).rejects.toMatchObject({ code: "hitl.store_unavailable" });
    expect((await store.list({})).items).toEqual([]);
  });
});
