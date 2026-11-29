import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Gate } from "../src/gate.js";
import { PostgresStore } from "../src/postgres/index.js";
import { SqliteStore } from "../src/sqlite/index.js";
import { MemoryStore } from "../src/store/memory.js";
import { durableContract } from "../src/testing/durable-contract.js";
import { storeContract } from "../src/testing/store-contract.js";
import { SQLITE_DRIVER } from "./sqlite-driver.js";

storeContract("memory", () => new MemoryStore());

const dir = mkdtempSync(join(tmpdir(), "hitl-sqlite-"));
let n = 0;
storeContract(
  `sqlite (${SQLITE_DRIVER})`,
  () => new SqliteStore(join(dir, `s${++n}.sqlite`), { driver: SQLITE_DRIVER }),
  {
    cleanup: async (s) => {
      await s.close?.();
    },
  },
);
storeContract("sqlite (:memory:)", () => new SqliteStore(":memory:", { driver: SQLITE_DRIVER }), {
  cleanup: async (s) => s.close?.(),
});
process.on("exit", () => rmSync(dir, { recursive: true, force: true }));

const dsn = process.env.VIEWPORT_HITL_TEST_POSTGRES_DSN;
let p = 0;
storeContract("postgres", () => new PostgresStore(dsn as string, { prefix: `hitl_t${process.pid}_${++p}_` }), {
  skip: dsn ? false : "set VIEWPORT_HITL_TEST_POSTGRES_DSN to run against a real PostgreSQL",
  cleanup: async (s) => {
    await (s as PostgresStore).dropTables();
    await s.close?.();
  },
});

let nodeSqlite = false;
try {
  await import("node:sqlite");
  nodeSqlite = true;
} catch {
  nodeSqlite = false;
}
storeContract("sqlite (node:sqlite)", () => new SqliteStore(join(dir, `n${++n}.sqlite`), { driver: "node:sqlite" }), {
  skip: nodeSqlite ? false : "node:sqlite needs Node >= 22.13 (or --experimental-sqlite)",
  cleanup: async (s) => s.close?.(),
});

durableContract("memory", (o) => new Gate(o), { makeStore: () => new MemoryStore() });
durableContract("sqlite", (o) => new Gate(o), {
  makeStore: () => new SqliteStore(join(dir, `d${++n}.sqlite`), { driver: SQLITE_DRIVER }),
  cleanup: async (s) => s.close?.(),
});
durableContract("postgres", (o) => new Gate(o), {
  makeStore: () => new PostgresStore(dsn as string, { prefix: `hitl_d${process.pid}_${++p}_` }),
  skip: dsn ? false : "set VIEWPORT_HITL_TEST_POSTGRES_DSN",
  cleanup: async (s) => {
    await (s as PostgresStore).dropTables();
    await s.close?.();
  },
});
