import { context, trace } from "@opentelemetry/api";
import { describe, expect, it } from "vitest";
import { approve } from "../src/approvers/index.js";
import { initOtel } from "../src/otel.js";
import { inbox, testGate } from "./helpers.js";

interface Recorded {
  name: string;
  attributes: Record<string, unknown>;
  parent?: string;
  id: string;
  links: unknown[];
  status?: { code: number };
  ended: boolean;
}

/** A minimal tracer provider that records spans (no SDK needed). */
function install(): Recorded[] {
  const spans: Recorded[] = [];
  let n = 0;
  const provider = {
    getTracer: () => ({
      startSpan(name: string, options: { attributes?: Record<string, unknown> } = {}, ctx?: unknown) {
        const parent = trace.getSpan((ctx as never) ?? context.active());
        const id = (++n).toString(16).padStart(16, "0");
        const rec: Recorded = {
          name,
          attributes: { ...options.attributes },
          id,
          links: [],
          ended: false,
          ...(parent ? { parent: parent.spanContext().spanId } : {}),
        };
        spans.push(rec);
        const span = {
          spanContext: () => ({ traceId: "a".repeat(32), spanId: id, traceFlags: 1 }),
          setAttribute: (k: string, v: unknown) => {
            rec.attributes[k] = v;
            return span;
          },
          setAttributes: () => span,
          addEvent: () => span,
          addLink: (l: unknown) => {
            rec.links.push(l);
            return span;
          },
          setStatus: (s: { code: number }) => {
            rec.status = s;
            return span;
          },
          updateName: () => span,
          end: () => {
            rec.ended = true;
          },
          isRecording: () => true,
          recordException: () => {},
        };
        return span;
      },
      startActiveSpan: () => undefined,
    }),
  };
  trace.setGlobalTracerProvider(provider as never);
  return spans;
}

describe("otel", () => {
  it("records gate spans with attributes, never args; wait spans are children; resumes link", async () => {
    const { AsyncLocalStorageContextManager } = await import("./als-context.js");
    context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable());
    const spans = install();
    await initOtel();
    const { gate } = testGate({ rules: { r: { ask: "t" } } }, { channels: [inbox("inbox")], defaultChannel: "inbox" });
    const p = await gate.authorize({ tool: "t", args: { secret: "s3cret" }, call_id: "c1" }, { wait: false });
    expect(p.approval?.trace?.traceparent).toMatch(/^00-a{32}-/);
    await gate.respond(p.approval?.id as string, approve({ by: "inbox:x" }));
    await gate.authorize({ tool: "t", args: { secret: "s3cret" }, call_id: "c1" }, { wait: false });
    const gates = spans.filter((s) => s.name === "viewport.hitl.gate");
    expect(gates).toHaveLength(2);
    expect(gates[0]?.attributes).toMatchObject({
      "gen_ai.tool.name": "t",
      "gen_ai.tool.call.id": "c1",
      "viewport.hitl.status": "pending",
      "viewport.hitl.effect": "ask",
    });
    expect(JSON.stringify(spans)).not.toContain("s3cret");
    expect(gates[1]?.links).toHaveLength(1);
    const { gate: waiting } = testGate(
      { rules: { r: { ask: "t" } } },
      { channels: [inbox("inbox")], defaultChannel: "inbox" },
    );
    const pending = waiting.authorize({ tool: "t", call_id: "w" });
    setTimeout(async () => {
      for await (const a of waiting.pending()) await waiting.respond(a.id, approve({ by: "inbox:x" }));
    }, 10);
    await pending;
    const wait = spans.find((s) => s.name === "viewport.hitl.approval.wait");
    const parent = spans.filter((s) => s.name === "viewport.hitl.gate").at(-1);
    expect(wait?.parent).toBe(parent?.id);
    expect(spans.every((s) => s.ended)).toBe(true);
    const denied = await waiting.authorize({ tool: "nope" });
    expect(denied.status).toBe("denied");
  });
});
