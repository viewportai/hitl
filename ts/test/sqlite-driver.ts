/**
 * The SQLite driver the tests use: `better-sqlite3` when it is installed and loads (an optional dependency of the dev
 * workspace, so a failed native install never fails setup), else Node's built-in `node:sqlite`.
 */
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

export const HAS_BETTER_SQLITE3 = (() => {
  try {
    require("better-sqlite3");
    return true;
  } catch {
    return false;
  }
})();

export const SQLITE_DRIVER: "better-sqlite3" | "node:sqlite" = HAS_BETTER_SQLITE3 ? "better-sqlite3" : "node:sqlite";

/** A raw database from the test driver (`exec`, `prepare`, `close`), for tests that wrap one. */
export function openRaw(path: string): { exec(sql: string): unknown; prepare(sql: string): unknown; close(): unknown } {
  if (HAS_BETTER_SQLITE3) {
    const Database = require("better-sqlite3") as new (p: string) => ReturnType<typeof openRaw>;
    return new Database(path);
  }
  const { DatabaseSync } = require("node:sqlite") as { DatabaseSync: new (p: string) => ReturnType<typeof openRaw> };
  return new DatabaseSync(path);
}
