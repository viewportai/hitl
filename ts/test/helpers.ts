import { FakeClock, SequentialIds } from "@viewportai/core/testing";
import type { ApprovalRequest, Channel } from "../src/channel/types.js";
import { Gate, type GateOptions } from "../src/gate.js";
import { MemoryStore } from "../src/store/memory.js";

/** A channel that records deliveries and never answers (answers arrive through gate.respond). */
export function inbox(name = "inbox"): Channel & { requests: ApprovalRequest[]; updates: string[] } {
  const requests: ApprovalRequest[] = [];
  const updates: string[] = [];
  return {
    name,
    requests,
    updates,
    async deliver(r) {
      requests.push(r);
      return { ref: `${name}-${requests.length}` };
    },
    async update(a) {
      updates.push(`${a.id}:${a.status}`);
    },
  };
}

export function testGate(policy: Record<string, unknown>, options: Omit<GateOptions, "policy"> = {}) {
  const clock = new FakeClock();
  const store = new MemoryStore();
  const gate = new Gate(policy, { store, clock, ids: new SequentialIds(), pollMs: { min: 1, max: 5 }, ...options });
  return { gate, clock, store };
}

/**
 * Wait on a real condition with a generous real-time deadline (default 10 s), then fail loudly. Never a fixed number of
 * loop turns: those pass on a fast machine and flake under CI load.
 */
export async function waitFor(cond: () => boolean, what: string, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error(`timed out after ${timeoutMs} ms waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 2));
  }
}
