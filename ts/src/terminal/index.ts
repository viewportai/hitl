/**
 * `@viewportai/hitl/terminal`: the terminal as an approval channel. Prints the full request (args and digest), then asks
 * approve / deny / edit with a reason. Local TTY only: it refuses when stdin is not a terminal, so a piped or
 * backgrounded agent can never be approved by whatever happens to be on stdin.
 */

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import type { Readable, Writable } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import { EDIT_TOUCHES_REDACTED, escapeInvisible, hasRedactionMarker, hiddenLine } from "../channel/hidden.js";
import { BAD_REVIEWER, reviewerNamed } from "../channel/identity.js";
import type { ApprovalRequest, Channel } from "../channel/types.js";
import { shortDigest } from "../digest.js";
import { HitlError } from "../errors.js";
import type { ReviewInput } from "../types.js";

export interface TerminalChannelOptions {
  /** Default `process.stdin` / `process.stdout`. */
  input?: Readable & { isTTY?: boolean };
  output?: Writable;
  /** Override TTY detection (tests). */
  tty?: boolean;
  /** Reviewer identity. Default `terminal:$USER@host`. */
  identity?: string;
  /** Opens `$EDITOR` on the args JSON and returns the edited text. Injectable for tests. */
  editor?: (json: string) => string;
}

/**
 * Neutralize model-written text so args cannot repaint the prompt or disguise themselves: control sequences become
 * `?`, and bidi overrides and invisible characters (U+202A-202E, U+2066-2069, U+200B-200F, U+061C, U+FEFF) are shown
 * as `\\uXXXX`.
 */
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point
const clean = (s: string): string => escapeInvisible(s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "?"));

function defaultIdentity(): string {
  let user = "unknown";
  try {
    user = userInfo().username;
  } catch {
    user = process.env.USER ?? "unknown";
  }
  return `terminal:${user}@${hostname()}`;
}

/**
 * The editor command: `VISUAL`, else `EDITOR` (an empty or blank value counts as unset), else `vi`, split into words
 * the way a POSIX shell does (single quotes literal, double quotes with backslash escapes, backslash outside quotes),
 * so `EDITOR="code --wait"` runs `code` with `--wait`. Never run through a shell.
 */
export function editorCommand(env: Record<string, string | undefined>): string[] {
  for (const v of [env.VISUAL, env.EDITOR]) {
    if (v === undefined || v.trim() === "") continue;
    const words = shellWords(v);
    if (words.length > 0) return words;
  }
  return ["vi"];
}

export function shellWords(s: string): string[] {
  const out: string[] = [];
  let cur = "";
  let started = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i] as string;
    if (c === "'") {
      const end = s.indexOf("'", i + 1);
      if (end < 0) throw new Error("unterminated single quote in the editor command");
      cur += s.slice(i + 1, end);
      i = end;
      started = true;
    } else if (c === '"') {
      i++;
      for (; i < s.length && s[i] !== '"'; i++) {
        if (s[i] === "\\" && i + 1 < s.length && '"\\$`\n'.includes(s[i + 1] as string)) i++;
        cur += s[i];
      }
      if (i >= s.length) throw new Error("unterminated double quote in the editor command");
      started = true;
    } else if (c === "\\") {
      if (i + 1 < s.length) cur += s[++i];
      started = true;
    } else if (/\s/.test(c)) {
      if (started) out.push(cur);
      cur = "";
      started = false;
    } else {
      cur += c;
      started = true;
    }
  }
  if (started) out.push(cur);
  return out;
}

function openEditor(json: string): string {
  const dir = mkdtempSync(join(tmpdir(), "viewport-hitl-"));
  const file = join(dir, "args.json");
  try {
    writeFileSync(file, json);
    const [command, ...args] = editorCommand(process.env);
    const r = spawnSync(command as string, [...args, file], { stdio: "inherit", shell: false });
    if (r.status !== 0) throw new Error(`${command} exited with ${r.status}`);
    return readFileSync(file, "utf8");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Render the boxed summary a person sees before answering. */
export function renderRequest(r: ApprovalRequest): string {
  const lines = [
    `Approval needed: ${clean(r.tool)}  (${r.approval_id})`,
    `Why: ${clean(r.reason)}`,
    ...(hiddenLine(r.hidden) ? [`!! ${clean(hiddenLine(r.hidden) as string)}`] : []),
    `Rules: ${r.rules.join(", ") || "-"}   Risk: ${r.risk}   Expires: ${r.expires_at}`,
    ...(r.requester ? [`Requested for: ${clean(r.requester)}`] : []),
    `Digest: ${shortDigest(r.digest)}`,
    "Args:",
    ...clean(JSON.stringify(r.args, null, 2))
      .split("\n")
      .map((l) => `  ${l}`),
  ];
  const width = Math.min(100, Math.max(...lines.map((l) => l.length)) + 2);
  const bar = "-".repeat(width);
  return [`+${bar}+`, ...lines.map((l) => `| ${l}`), `+${bar}+`].join("\n");
}

/**
 * When a prompt starts, input typed before the request appeared is dropped until the terminal has been quiet this
 * long (a slow, loaded machine can deliver buffered keystrokes late), and for at most `STALE_MAX_MS`.
 */
const STALE_QUIET_MS = 50;
const STALE_MAX_MS = 1_000;

/**
 * The terminal channel. Answers in process (`prompt`), so it works in wait mode.
 *
 * Input belongs to the request on screen. A line typed while no request is shown (after a prompt was cancelled by
 * expiry or a decision elsewhere, or between prompts) is never applied to any request: what the stream buffered while
 * no request was shown is dropped when the next prompt starts, before the request appears: everything the stream holds,
 * then whatever the terminal delivers until it has been quiet for 50 ms (at most 1 s), with a note when anything was
 * dropped. Residual: keystrokes a machine under extreme load delivers more than that later still count as typed for
 * the request on screen, which by then is shown. Between prompts a stream
 * the channel resumed is paused, so an open stdin never keeps the process alive; the channel never changes the
 * stream's ref state. Type-ahead within one request (an answer, then its reason) is kept.
 *
 * stdin may be shared with the host: the channel leaves a stream the host had flowing as it was, and never refs or
 * unrefs it, so a host that creates readline before or after a prompt keeps working. While a request is on screen
 * every line goes to the prompt, so a host must not read stdin at the same time (pass a dedicated `input` if it must).
 *
 * Closing stdin (EOF) ends the prompt only and is not a decision (`hitl.channel_closed`): the approval stays pending
 * and the wait ends on the store's outcome, a decision from elsewhere or, with no other path, expiry. An unfinished
 * line before EOF is never an answer. In TypeScript a closed stream stays closed (Node cannot read it again), so a
 * later prompt on it ends at once the same way; Python reads again at the next prompt.
 */
/**
 * The prompt state of one input stream, shared by every terminal channel reading it (zero-config makes one channel
 * per Gate): one queue, one request on screen, one listener, so only one prompt per stream is ever shown and one
 * line answers one request.
 */
class StreamPrompts {
  /** Prompts run one at a time on a stream: parallel tool calls and several channels queue instead of interleaving. */
  queue: Promise<unknown> = Promise.resolve();
  // The request on screen: 0 when none. Every line is bound to the request that was on screen when it arrived.
  private generation = 0;
  private shown = 0;
  private readonly lines: string[] = [];
  private waiter: ((line: string | null) => void) | undefined;
  private partial = "";
  private ended = false;
  private attached = false;
  // The flowing state found when this prompt started, restored when it ends (a stream the host had flowing stays
  // flowing; one nobody had read is left unread, not explicitly paused).
  private found: boolean | null = null;
  // Lines dropped since the last prompt started, and when data last arrived (for the until-quiet drain).
  private dropped = 0;
  private lastData = 0;
  private readonly decoder = new StringDecoder("utf8");

  private readonly input: Readable;

  // A plain field, not a parameter property: this module also runs under Node's type stripping.
  constructor(input: Readable) {
    this.input = input;
  }

  private deliver(line: string): void {
    if (this.shown === 0) {
      this.dropped++; // typed while no request was on screen: never applied to any request
      return;
    }
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = undefined;
      w(line);
    } else this.lines.push(line);
  }

  private attach(): void {
    if (this.attached) return;
    this.attached = true;
    this.input.on("data", (chunk: Buffer | string) => {
      this.lastData = Date.now();
      this.partial += typeof chunk === "string" ? chunk : this.decoder.write(chunk);
      for (let i = this.partial.indexOf("\n"); i >= 0; i = this.partial.indexOf("\n")) {
        const line = this.partial.slice(0, i).replace(/\r$/, "");
        this.partial = this.partial.slice(i + 1);
        this.deliver(line);
      }
    });
    this.input.on("end", () => {
      this.ended = true;
      // An unfinished line (no newline before EOF) is never an answer.
      this.partial = "";
      const w = this.waiter;
      this.waiter = undefined;
      w?.(null);
    });
  }

  /** Show a new request: whatever was typed before it is dropped, then input is bound to this request. */
  async begin(output: Writable): Promise<void> {
    this.found = this.input.readableFlowing;
    this.attach();
    this.dropped = 0;
    // Discard what was buffered while no request was on screen: what the stream holds now, then whatever the terminal
    // delivers until it has been quiet. read() hands each chunk to the data listener, which drops it.
    while (this.input.read() !== null) {
      // dropped: no request on screen
    }
    this.input.resume();
    const start = Date.now();
    for (;;) {
      await new Promise((r) => setTimeout(r, 10));
      const now = Date.now();
      if (now - Math.max(start, this.lastData) >= STALE_QUIET_MS || now - start >= STALE_MAX_MS) break;
    }
    if (this.partial !== "") this.dropped++;
    if (this.dropped > 0) output.write("\n(Input typed before this request appeared was discarded.)\n");
    this.dropped = 0;
    this.partial = "";
    this.lines.length = 0;
    this.shown = ++this.generation;
  }

  /**
   * No request on screen: drop input from now on. The channel never changes the stream's ref state; it restores the
   * flowing state it found (pausing a stream it resumed, so an open stdin never keeps the process alive).
   */
  idle(): void {
    this.shown = 0;
    this.lines.length = 0;
    this.partial = "";
    if (this.found === true) return;
    this.input.pause();
    if (this.found === null) {
      // Nobody had read this stream: leave it as unread (a host's later data listener starts it), not paused.
      // Node internal (no public API resets it): a no-op if the field is missing. Pinned by the test "a stream nobody
      // had read is left unread after a prompt", which CI runs on Node 22 and 24.
      const state = (this.input as { _readableState?: { flowing?: boolean | null } })._readableState;
      if (state && "flowing" in state) state.flowing = null;
    }
  }

  async question(output: Writable, text: string, signal: AbortSignal): Promise<string> {
    output.write(text);
    if (signal.aborted) throw signal.reason;
    const queued = this.lines.shift();
    if (queued !== undefined) return queued;
    if (this.ended) throw new HitlError("hitl.channel_closed", "The terminal closed before an answer was given");
    let onAbort: (() => void) | undefined;
    try {
      const line = await new Promise<string | null>((resolve, reject) => {
        this.waiter = resolve;
        onAbort = () => {
          this.waiter = undefined;
          reject(signal.reason);
        };
        signal.addEventListener("abort", onAbort, { once: true });
      });
      if (line === null) throw new HitlError("hitl.channel_closed", "The terminal closed before an answer was given");
      return line;
    } finally {
      if (onAbort) signal.removeEventListener("abort", onAbort);
    }
  }
}

const streams = new WeakMap<Readable, StreamPrompts>();
const promptsFor = (input: Readable): StreamPrompts => {
  let p = streams.get(input);
  if (!p) {
    p = new StreamPrompts(input);
    streams.set(input, p);
  }
  return p;
};

export function terminal(options: TerminalChannelOptions = {}): Channel {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const identity = options.identity ?? defaultIdentity();
  if (!reviewerNamed(identity)) throw new HitlError(BAD_REVIEWER.code, `${BAD_REVIEWER.message} (terminal identity)`);
  const editor = options.editor ?? openEditor;
  const question = (text: string, signal: AbortSignal) => promptsFor(input).question(output, text, signal);

  return {
    name: "terminal",
    async prompt(request, signal) {
      const tty = options.tty ?? Boolean(input.isTTY);
      if (!tty)
        throw new HitlError(
          "hitl.channel_failed",
          "The terminal channel needs an interactive terminal (stdin is not a TTY)",
        );
      // One prompt at a time per input stream, across every channel that reads it.
      const shared = promptsFor(input);
      const run = shared.queue.then(async () => {
        if (signal.aborted) throw signal.reason;
        await shared.begin(output);
        try {
          return await ask(request, signal);
        } catch (e) {
          if (signal.aborted) output.write("\n(This request is no longer pending; the prompt is closed.)\n");
          throw e;
        } finally {
          shared.idle();
        }
      });
      shared.queue = run.catch(() => undefined);
      return run;
    },
  };

  async function ask(request: ApprovalRequest, signal: AbortSignal): Promise<ReviewInput | null> {
    output.write(`\n${renderRequest(request)}\n`);
    const choices = request.edits ? "[a]pprove / [d]eny / [e]dit" : "[a]pprove / [d]eny";
    for (;;) {
      const answer = (await question(`${choices}: `, signal)).trim().toLowerCase();
      if (answer === "a" || answer === "approve") {
        const reason = (await question("Reason (optional): ", signal)).trim();
        return {
          answer: "approve",
          by: identity,
          digest: request.digest,
          decided_via: "channel",
          ...(reason ? { reason } : {}),
        };
      }
      if (answer === "d" || answer === "deny") {
        const message = (await question("Reason, shown to the agent (optional): ", signal)).trim();
        return {
          answer: "deny",
          by: identity,
          digest: request.digest,
          decided_via: "channel",
          ...(message ? { message, reason: message } : {}),
        };
      }
      if ((answer === "e" || answer === "edit") && request.edits) {
        let edited: unknown;
        try {
          edited = JSON.parse(editor(JSON.stringify(request.args, null, 2)));
        } catch (e) {
          output.write(`Could not use the edit: ${(e as Error).message}\n`);
          continue;
        }
        // The gate refuses an edit that still carries a redaction marker; say so here and ask again.
        if (hasRedactionMarker(edited)) {
          output.write(`${EDIT_TOUCHES_REDACTED.message}.\n`);
          continue;
        }
        return {
          answer: "approve",
          by: identity,
          digest: request.digest,
          decided_via: "channel",
          edited_args: edited,
          reason: "edited in the terminal",
        };
      }
      output.write(`Please answer ${request.edits ? "a, d or e" : "a or d"}.\n`);
    }
  }
}
