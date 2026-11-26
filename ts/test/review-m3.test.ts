import { describe, expect, it } from "vitest";
import { inbox, testGate } from "./helpers.js";

const policy = { rules: { r: { ask: "call_api", edits: true } } };
const action = { tool: "call_api", args: { url: "https://x", api_key: "sk-live", body: { n: 1 } }, call_id: "c1" };

describe("M3: secrets are masked by default", () => {
  it("in deliveries and persisted args; the digest covers the real args", async () => {
    const ch = inbox();
    const { gate } = testGate(policy, { channels: [ch] });
    const p = await gate.authorize(action, { wait: false });
    expect(ch.requests[0]?.args).toEqual({ url: "https://x", api_key: "[redacted]", body: { n: 1 } });
    expect(ch.requests[0]?.redacted).toBe(true);
    expect(p.approval?.action.args).toEqual({ url: "https://x", api_key: "[redacted]", body: { n: 1 } });
    const other = testGate(policy, { channels: [inbox()], redact: false });
    const q = await other.gate.authorize(action, { wait: false });
    expect(q.approval?.action.args).toEqual(action.args);
    expect(q.approval?.args_digest).toBe(p.approval?.args_digest);
  });

  it("nothing to mask is not redacted; a custom function replaces the default", async () => {
    const ch = inbox();
    const { gate } = testGate(policy, { channels: [ch] });
    await gate.authorize({ tool: "call_api", args: { url: "https://x" }, call_id: "c2" }, { wait: false });
    expect(ch.requests[0]?.redacted).toBe(false);
    const custom = testGate(policy, { channels: [inbox()], redact: (a) => ({ ...(a as object), url: "[hidden]" }) });
    const r = await custom.gate.authorize(action, { wait: false });
    expect(r.approval?.action.args).toEqual({ url: "[hidden]", api_key: "sk-live", body: { n: 1 } });
  });
});
