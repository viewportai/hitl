/**
 * Host capabilities the edge-safe main entry cannot import statically. The `node` export condition
 * (`src/node.ts`) installs Node's `fs` and the terminal channel factory; elsewhere `process.getBuiltinModule` is
 * tried (Node >= 22.3, Bun, Deno) and edge runtimes get a clear error asking for inline policies.
 */

import type { Channel } from "./channel/types.js";
import { HitlError } from "./errors.js";

/** The subset of `node:fs` the package uses. */
export interface FileSystem {
  readFileSync(path: string, enc: "utf8"): string;
  readdirSync(path: string): string[];
  statSync(path: string): { isDirectory(): boolean; size: number; mtimeMs: number };
  existsSync(path: string): boolean;
  appendFileSync(path: string, data: string): void;
  writeFileSync(path: string, data: string): void;
  openSync(path: string, flags: string): number;
  closeSync(fd: number): void;
  readSync(fd: number, buf: Uint8Array, off: number, len: number, pos: number): number;
  fsyncSync(fd: number): void;
  unlinkSync(path: string): void;
  mkdirSync(path: string, o: { recursive: boolean }): void;
}

interface Runtime {
  fs?: FileSystem;
  /** Builds the zero-config terminal channel when stdin is a TTY, else returns null. */
  terminal?: () => Channel | null;
}

const KEY = Symbol.for("viewportai.hitl.runtime");

function state(): Runtime {
  const g = globalThis as { [KEY]?: Runtime };
  g[KEY] ??= {};
  return g[KEY];
}

/** @internal Called by the node entry. */
export function installRuntime(r: Runtime): void {
  Object.assign(state(), r);
}

/** Node's fs, or a `hitl.filesystem_unavailable` error naming what to do instead. */
export function fileSystem(what = "Loading policy files"): FileSystem {
  const s = state();
  if (s.fs) return s.fs;
  const proc = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process;
  const fs = proc?.getBuiltinModule?.("node:fs") as FileSystem | undefined;
  if (fs) return fs;
  throw new HitlError(
    "hitl.filesystem_unavailable",
    `${what} needs a filesystem (Node >= 22). On edge runtimes pass the policy inline or use Policy.parse(text)`,
  );
}

/** The zero-config terminal channel, when the node entry is in use and stdin is a TTY. */
export const terminalChannel = (): Channel | null => state().terminal?.() ?? null;
