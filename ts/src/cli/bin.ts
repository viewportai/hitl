#!/usr/bin/env node
/** `viewport-hitl`: check, explain, test, receipts verify, pending, approve, deny, init. */

import { parseArgs } from "node:util";
import { answer, check, consoleIo, explain, init, pending, receiptsVerify, test } from "./commands.js";

const HELP = `viewport-hitl <command>

  check [paths] [--tools tools.json] [--channels slack,terminal]   schema plus lint
  explain [paths] --tool NAME [--args JSON] [--context k=v]... [--actor ID] [--tenant T] [--usage rule=N]... [--schema input-schema.json]
  test [paths]                                               run tests: blocks and *.test.yaml
  receipts verify <file.jsonl|store.sqlite|postgres://...> [--chain TENANT] [--anchor sha256:...]
  pending --store <path|dsn> [paths]
  approve <approval_id> --store <path|dsn> [--by ID] [--reason TEXT] [paths...]
  deny <approval_id> --store <path|dsn> [--by ID] [--message TEXT] [paths...]
  init --tools tools.json [--out policies/starter.yaml] [--force]

Paths default to policies/.`;

async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  const { values, positionals } = parseArgs({
    args: rest,
    allowPositionals: true,
    options: {
      tools: { type: "string" },
      channels: { type: "string" },
      tool: { type: "string" },
      args: { type: "string" },
      context: { type: "string", multiple: true },
      usage: { type: "string", multiple: true },
      actor: { type: "string" },
      tenant: { type: "string" },
      schema: { type: "string" },
      anchor: { type: "string" },
      chain: { type: "string" },
      store: { type: "string" },
      by: { type: "string" },
      reason: { type: "string" },
      message: { type: "string" },
      out: { type: "string" },
      force: { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });
  const need = (v: string | undefined, flag: string): string => {
    if (!v) throw new Error(`${command} needs ${flag}`);
    return v;
  };
  switch (command) {
    case "check":
      return check(positionals, {
        ...(values.tools ? { tools: values.tools } : {}),
        ...(values.channels ? { channels: values.channels.split(",") } : {}),
      });
    case "explain":
      return explain(positionals, {
        tool: need(values.tool, "--tool"),
        ...(values.args ? { args: values.args } : {}),
        ...(values.context ? { context: values.context } : {}),
        ...(values.actor ? { actor: values.actor } : {}),
        ...(values.tenant ? { tenant: values.tenant } : {}),
        ...(values.usage ? { usage: values.usage } : {}),
        ...(values.schema ? { schema: values.schema } : {}),
      });
    case "test":
      return test(positionals);
    case "receipts":
      if (positionals[0] !== "verify" || !positionals[1]) throw new Error("usage: receipts verify <file|store>");
      return receiptsVerify(positionals[1], {
        ...(values.anchor ? { anchor: values.anchor } : {}),
        ...(values.chain !== undefined ? { chain: values.chain } : {}),
      });
    case "pending":
      return pending(need(values.store, "--store"), positionals);
    case "approve":
    case "deny": {
      const [id, ...paths] = positionals;
      return answer(command, need(id, "an approval id"), {
        store: need(values.store, "--store"),
        paths,
        ...(values.by ? { by: values.by } : {}),
        ...(values.reason ? { reason: values.reason } : {}),
        ...(values.message ? { message: values.message } : {}),
      });
    }
    case "init":
      return init({
        tools: need(values.tools, "--tools"),
        ...(values.out ? { out: values.out } : {}),
        ...(values.force ? { force: true } : {}),
      });
    case undefined:
    case "help":
    case "--help":
    case "-h":
      consoleIo.out(HELP);
      return 0;
    default:
      consoleIo.err(`unknown command ${command}\n\n${HELP}`);
      return 2;
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (e: unknown) => {
    consoleIo.err(`viewport-hitl: ${(e as Error)?.message ?? String(e)}`);
    process.exitCode = 2;
  },
);
