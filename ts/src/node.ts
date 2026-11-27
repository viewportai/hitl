/**
 * The `node` export condition of `@viewportai/hitl`: the same API as the edge-safe entry, plus Node's filesystem
 * for `new Gate()` / `Policy.load()` / file receipts, and the terminal as the zero-config channel when stdin is a TTY.
 * Listed in `sideEffects` so bundlers keep the installation below.
 */

import * as fs from "node:fs";
import { installRuntime } from "./runtime.js";
import { terminal } from "./terminal/index.js";

installRuntime({ fs, terminal: () => (process.stdin.isTTY && process.stdout.isTTY ? terminal() : null) });

export * from "./index.js";
