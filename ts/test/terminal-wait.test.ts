/**
 * The terminal channel while a wait-mode authorize is open: the prompt ends when the approval expires or is decided
 * elsewhere, and input typed while no request is on screen is never applied to any request.
 */
import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { approve, deny } from "../src/approvers/index.js";
import type { Gate } from "../src/gate.js";
import { terminal } from "../src/terminal/index.js";
import { testGate, waitFor } from "./helpers.js";

const policy = {
  approvers: { ops: { channel: "terminal", timeout: "10s" } },
  rules: { review: { ask: "send", approver: "ops" } },
};

type Kind = "pausable stream" | "unref-able stream (like process.stdin)";

/** A fake TTY. The unref-able kind stands in for process.stdin (it has ref/unref, which the channel must never call). */
function tty(kind: Kind) {
  const input = new PassThrough() as PassThrough & { isTTY: boolean; ref?: () => void; unref?: () => void };
  input.isTTY = true;
  const refs: string[] = [];
  if (kind !== "pausable stream") {
    input.ref = () => void refs.push("ref");
    input.unref = () => void refs.push("unref");
  }
  const output = new PassThrough();
  let text = "";
  output.on("data", (d) => {
    text += String(d);
  });
  const prompts = () => text.split("[a]pprove").length - 1;
  return { input, output, text: () => text, prompts, refs, type: (s: string) => void input.write(s) };
}

/** Let streams and timers already due run, without advancing the fake clock. */
async function settle(turns = 20): Promise<void> {
  for (let i = 0; i < turns; i++) await new Promise((r) => setImmediate(r));
}

function setup(kind: Kind) {
  const t = tty(kind);
  const { gate, clock, store } = testGate(policy, {
    channels: [terminal({ input: t.input, output: t.output, identity: "terminal:dana@host" })],
  });
  return { t, gate, clock, store };
}

/** Start a wait-mode authorize and wait until its prompt is on screen. */
async function prompted(t: ReturnType<typeof tty>, gate: Gate, callId: string, n: number) {
  let done = false;
  const p = gate.authorize({ tool: "send", args: { to: callId }, call_id: callId }).finally(() => {
    done = true;
  });
  await waitFor(() => t.prompts() === n && t.text().endsWith(": "), `prompt ${n}`);
  return { p, done: () => done };
}

for (const kind of ["pausable stream", "unref-able stream (like process.stdin)"] as Kind[]) {
  describe(`terminal prompt lifetime (${kind})`, () => {
    it("a stale line typed after expiry never approves the next request; its first fresh answer is used", async () => {
      const { t, gate, clock } = setup(kind);
      const first = await prompted(t, gate, "first", 1);
      clock.advance(11_000);
      expect((await first.p).status).toBe("expired");
      expect(t.text()).toContain("no longer pending");
      t.type("a\n\n"); // typed at the dead prompt
      await settle();
      const next = await prompted(t, gate, "next", 2);
      await settle();
      expect(next.done()).toBe(false);
      t.type("d\nnot this one\n");
      const r = await next.p;
      expect(r.status).toBe("denied");
      expect(r.approval?.message).toBe("not this one");
    });

    it("a stale line typed after a decision elsewhere never answers the next request", async () => {
      const { t, gate, clock, store } = setup(kind);
      const first = await prompted(t, gate, "first", 1);
      const [pending] = (await store.list({ status: "pending" })).items;
      await gate.respond(pending?.id as string, approve({ by: "terminal:ed@elsewhere" }));
      clock.advance(1_000);
      expect((await first.p).status).toBe("approved");
      t.type("d\nthis was for the first request\n");
      await settle();
      const next = await prompted(t, gate, "next", 2);
      await settle();
      expect(next.done()).toBe(false);
      t.type("a\n\n");
      expect((await next.p).status).toBe("approved");
    });

    it("many stale lines, in several writes, are all dropped", async () => {
      const { t, gate, clock } = setup(kind);
      const first = await prompted(t, gate, "first", 1);
      clock.advance(11_000);
      expect((await first.p).status).toBe("expired");
      for (const line of ["a\n", "approve\n", "\n", "a", "\nd\n"]) {
        t.type(line);
        await settle(2);
      }
      const next = await prompted(t, gate, "next", 2);
      await settle();
      expect(next.done()).toBe(false);
      t.type("a\nfresh\n");
      const r = await next.p;
      expect(r.status).toBe("approved");
      expect(r.approval?.reviews.at(-1)?.reason).toBe("fresh");
    });

    it("type-ahead within one request (the answer, then its reason) is kept", async () => {
      const { t, gate } = setup(kind);
      const one = await prompted(t, gate, "one", 1);
      t.type("x\na\nlooks fine\n");
      const r = await one.p;
      expect(r.status).toBe("approved");
      expect(r.approval?.reviews.at(-1)?.reason).toBe("looks fine");
      expect(t.text()).toContain("Please answer");
    });
  });
}

describe("terminal input between prompts", () => {
  it("never refs or unrefs stdin; a stream it resumed is paused again between prompts", async () => {
    const { t, gate } = setup("unref-able stream (like process.stdin)");
    const one = await prompted(t, gate, "one", 1);
    expect(t.input.isPaused()).toBe(false);
    t.type("a\n\n");
    expect((await one.p).status).toBe("approved");
    expect(t.refs).toEqual([]);
    expect(t.input.isPaused()).toBe(true);
  });

  it("leaves a stream the host had flowing as it was", async () => {
    const { t, gate } = setup("unref-able stream (like process.stdin)");
    t.input.on("data", () => {}); // the host reads stdin (flowing)
    const one = await prompted(t, gate, "one", 1);
    t.type("a\n\n");
    expect((await one.p).status).toBe("approved");
    expect(t.input.isPaused()).toBe(false);
    expect(t.refs).toEqual([]);
  });
});

describe("closing stdin (EOF) ends the prompt, not the approval", () => {
  it("with no other path, the approval ends expired at its timeout", async () => {
    const { t, gate, clock, store } = setup("pausable stream");
    const one = await prompted(t, gate, "one", 1);
    t.input.end();
    await settle();
    expect(one.done()).toBe(false);
    expect((await store.list({ status: "pending" })).items).toHaveLength(1);
    clock.advance(11_000);
    expect((await one.p).status).toBe("expired");
  });

  it("a decision from elsewhere after EOF ends the wait with that decision", async () => {
    const { t, gate, clock, store } = setup("unref-able stream (like process.stdin)");
    const one = await prompted(t, gate, "one", 1);
    t.input.end();
    await settle();
    const [pending] = (await store.list({ status: "pending" })).items;
    await gate.respond(pending?.id as string, approve({ by: "terminal:ed@elsewhere" }));
    clock.advance(1_000);
    expect((await one.p).status).toBe("approved");
  });
});

describe("an answer read at the moment the approval is decided elsewhere or expires", () => {
  /** A prompt-style channel that answers at once; the store runs `during` inside the answer's write. */
  function racing(during: (gate: Gate, id: string, clock: { advance(ms: number): void }) => Promise<void>) {
    let hooked = false;
    const answering = {
      name: "terminal",
      prompt: async (r: { digest: string }) => approve({ by: "terminal:dana@host", digest: r.digest }),
    };
    const t = testGate(policy, { channels: [answering as never] });
    const update = t.store.update.bind(t.store);
    t.store.update = async (next, expected) => {
      if (!hooked && next.reviews.some((r) => r.by === "terminal:dana@host")) {
        hooked = true;
        await during(t.gate, next.id, t.clock);
      }
      return update(next, expected);
    };
    return t;
  }

  it("a decision elsewhere during the recording: the answer is cleanly not applied, never half-applied", async () => {
    const { gate, store } = racing(async (g, id) => {
      expect((await g.respond(id, deny({ by: "terminal:ed@elsewhere", message: "no" }))).status).toBe("accepted");
    });
    const r = await gate.authorize({ tool: "send", call_id: "c1" });
    expect(r.status).toBe("denied");
    const [stored] = (await store.list({})).items;
    expect(stored?.status).toBe("denied");
    expect(stored?.reviews.map((x) => x.by)).toEqual(["terminal:ed@elsewhere"]);
    await gate.idle();
  });

  it("expiry during the recording: the recording completes and the outcome is consistent", async () => {
    const { gate, store } = racing(async (_g, _id, clock) => {
      clock.advance(11_000);
    });
    const r = await gate.authorize({ tool: "send", call_id: "c1" });
    const [stored] = (await store.list({})).items;
    expect(["approved", "expired"]).toContain(r.status);
    expect(stored?.status).toBe(r.status);
    if (r.status === "approved") expect(stored?.reviews.map((x) => x.by)).toEqual(["terminal:dana@host"]);
    else expect(stored?.reviews).toEqual([]);
    await gate.idle();
  });
});

describe("EOF ends the current prompt only", () => {
  it("a later prompt on a stdin at permanent EOF ends at once (channel closed) and its approval waits for expiry", async () => {
    const { t, gate, clock } = setup("pausable stream");
    const one = await prompted(t, gate, "one", 1);
    t.input.end();
    clock.advance(11_000);
    expect((await one.p).status).toBe("expired");
    let done = false;
    const two = gate.authorize({ tool: "send", args: { to: "two" }, call_id: "two" }).finally(() => {
      done = true;
    });
    await waitFor(() => t.prompts() === 2, "prompt 2");
    await settle();
    expect(done).toBe(false);
    clock.advance(11_000);
    expect((await two).status).toBe("expired");
  });
});

describe("stdin shared with the host", () => {
  it("is never unref'd when the host reads it too", async () => {
    const t = tty("unref-able stream (like process.stdin)");
    // The host reads stdin itself (a REPL's readline): it owns the reference.
    t.input.on("data", () => {});
    const { gate } = testGate(policy, {
      channels: [terminal({ input: t.input, output: t.output, identity: "terminal:dana@host" })],
    });
    const one = await prompted(t, gate, "one", 1);
    t.type("a\n\n");
    expect((await one.p).status).toBe("approved");
    expect(t.refs).toEqual([]);
  });
});

describe("stale input the terminal delivers late", () => {
  it("is still dropped when it arrives well after the prompt starts, and a line typed after the prompt counts", async () => {
    const t = tty("pausable stream");
    // Keystrokes typed at a dead prompt, delivered 40 ms after the next prompt resumes the stream (a loaded machine).
    t.input.once("resume", () => {
      setTimeout(() => t.input.write("a\n\n"), 40);
    });
    const { gate } = testGate(policy, {
      channels: [terminal({ input: t.input, output: t.output, identity: "terminal:dana@host" })],
    });
    const one = await prompted(t, gate, "one", 1);
    await settle();
    expect(one.done()).toBe(false);
    expect(t.text()).toContain("Input typed before this request appeared was discarded.");
    t.type("d\nlate keys were not mine\n");
    const r = await one.p;
    expect(r.status).toBe("denied");
  });
});

describe("one stream, one prompt", () => {
  it("two terminal channels on one stream show one prompt at a time; one line answers one request", async () => {
    const t = tty("pausable stream");
    const make = () => terminal({ input: t.input, output: t.output, identity: "terminal:dana@host" });
    const a = testGate(policy, { channels: [make()] });
    const b = testGate(policy, { channels: [make()] });
    let doneA = false;
    let doneB = false;
    const pa = a.gate.authorize({ tool: "send", call_id: "a" }).finally(() => {
      doneA = true;
    });
    const pb = b.gate.authorize({ tool: "send", call_id: "b" }).finally(() => {
      doneB = true;
    });
    await waitFor(() => t.prompts() === 1 && t.text().endsWith(": "), "the first prompt");
    await settle();
    expect(t.prompts()).toBe(1);
    t.type("a\n\n");
    await waitFor(() => doneA || doneB, "one answer");
    await settle();
    expect(doneA !== doneB).toBe(true);
    await waitFor(() => t.prompts() === 2 && t.text().endsWith(": "), "the second prompt");
    t.type("d\n\n");
    const [ra, rb] = await Promise.all([pa, pb]);
    expect([ra.status, rb.status].sort()).toEqual(["approved", "denied"]);
  });
});

describe("EOF details", () => {
  it("an unfinished line before EOF never answers (an e with no newline on an editable request)", async () => {
    const t = tty("pausable stream");
    const { gate, clock } = testGate(
      {
        approvers: { ops: { channel: "terminal", timeout: "10s" } },
        rules: { review: { ask: "send", approver: "ops", edits: true } },
      },
      {
        channels: [terminal({ input: t.input, output: t.output, identity: "terminal:dana@host", editor: () => "{}" })],
      },
    );
    const one = await prompted(t, gate, "one", 1);
    t.input.end("e");
    await settle();
    expect(one.done()).toBe(false);
    clock.advance(11_000);
    expect((await one.p).status).toBe("expired");
  });

  it("a stream nobody had read is left unread after a prompt, so a later data listener receives input", async () => {
    const { t, gate } = setup("pausable stream");
    const one = await prompted(t, gate, "one", 1);
    t.type("a\n\n");
    expect((await one.p).status).toBe("approved");
    expect(t.input.readableFlowing).toBe(null);
    const got: string[] = [];
    t.input.on("data", (d) => got.push(String(d)));
    t.type("host line\n");
    await settle();
    expect(got.join("")).toContain("host line");
  });
});
