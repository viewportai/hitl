/**
 * `@viewportai/hitl/cli`: the terminal as an approval channel. Prints the full request (args and digest), then asks
 * approve / deny / edit with a reason. Local TTY only: it refuses when stdin is not a terminal, so a piped or
 * backgrounded agent can never be approved by whatever happens to be on stdin.
 */

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import type { Readable, Writable } from "node:stream";
import type { ApprovalRequest, Channel } from "../channel/types.js";
import { shortDigest } from "../digest.js";
import { HitlError } from "../errors.js";
import type { ReviewInput } from "../types.js";

export interface CliChannelOptions {
  /** Default `process.stdin` / `process.stdout`. */
  input?: Readable & { isTTY?: boolean };
  output?: Writable;
  /** Override TTY detection (tests). */
  tty?: boolean;
  /** Reviewer identity. Default `cli:$USER@host`. */
  identity?: string;
  /** Opens `$EDITOR` on the args JSON and returns the edited text. Injectable for tests. */
  editor?: (json: string) => string;
}

/** Strip terminal control sequences from model-written text so args cannot repaint the prompt. */
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point
const clean = (s: string): string => s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "?");

function defaultIdentity(): string {
  let user = "unknown";
  try {
    user = userInfo().username;
  } catch {
    user = process.env.USER ?? "unknown";
  }
  return `cli:${user}@${hostname()}`;
}

function openEditor(json: string): string {
  const dir = mkdtempSync(join(tmpdir(), "viewport-hitl-"));
  const file = join(dir, "args.json");
  try {
    writeFileSync(file, json);
    const editor = process.env.VISUAL ?? process.env.EDITOR ?? "vi";
    const r = spawnSync(editor, [file], { stdio: "inherit", shell: false });
    if (r.status !== 0) throw new Error(`${editor} exited with ${r.status}`);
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

/** The terminal channel. Answers in process (`prompt`), so it works in wait mode. */
export function cli(options: CliChannelOptions = {}): Channel {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const identity = options.identity ?? defaultIdentity();
  const editor = options.editor ?? openEditor;
  let queue: Promise<unknown> = Promise.resolve();
  // One reader per channel: lines typed ahead are buffered, never dropped between questions.
  let lines: AsyncIterator<string> | undefined;
  return {
    name: "cli",
    async prompt(request, signal) {
      const tty = options.tty ?? Boolean(input.isTTY);
      if (!tty)
        throw new HitlError(
          "hitl.channel_failed",
          "The cli channel needs an interactive terminal (stdin is not a TTY)",
        );
      // One prompt at a time: parallel tool calls queue instead of interleaving on one terminal.
      const run = queue.then(() => ask(request, signal));
      queue = run.catch(() => undefined);
      return run;
    },
  };

  function reader(): AsyncIterator<string> {
    lines ??= createInterface({ input, terminal: false })[Symbol.asyncIterator]();
    return lines;
  }

  async function question(text: string, signal: AbortSignal): Promise<string> {
    output.write(text);
    if (signal.aborted) throw signal.reason;
    let onAbort: (() => void) | undefined;
    const aborted = new Promise<never>((_, reject) => {
      onAbort = () => reject(signal.reason);
      signal.addEventListener("abort", onAbort, { once: true });
    });
    try {
      const r = await Promise.race([reader().next(), aborted]);
      if (r.done) throw new HitlError("hitl.channel_failed", "The terminal closed before an answer was given");
      return r.value;
    } finally {
      if (onAbort) signal.removeEventListener("abort", onAbort);
    }
  }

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
          decided_via: "cli",
          ...(reason ? { reason } : {}),
        };
      }
      if (answer === "d" || answer === "deny") {
        const message = (await question("Reason, shown to the agent (optional): ", signal)).trim();
        return {
          answer: "deny",
          by: identity,
          digest: request.digest,
          decided_via: "cli",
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
        return {
          answer: "approve",
          by: identity,
          digest: request.digest,
          decided_via: "cli",
          edited_args: edited,
          reason: "edited in the terminal",
        };
      }
      output.write(`Please answer ${request.edits ? "a, d or e" : "a or d"}.\n`);
    }
  }
}
