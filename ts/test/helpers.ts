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
