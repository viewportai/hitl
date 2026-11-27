"""``viewport-hitl``: check, explain, test, receipts verify, pending, approve, deny, init. The same command set as the
TypeScript binary. Each command is a function returning an exit code and writing through ``Io`` (testable without a
process); ``main`` only parses argv."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import math
import re
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, cast

from viewportai.core import did_you_mean, format_issue
from viewportai.core.yaml import load_yaml

from ._errors import HitlError, PolicyError
from ._gate import Gate
from .approvers import approve, deny
from .policy import Policy, PolicyTest, ToolSpec, lint_policy, normalize_document, run_policy_tests
from .receipts import FileReceipts, Receipt, verify_receipts

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Callable, Sequence

    from .store import HitlStore

HELP = """viewport-hitl <command>

  check [paths] [--tools tools.json] [--channels slack,cli]   schema plus lint
  explain [paths] --tool NAME [--args JSON] [--context k=v]... [--actor ID] [--tenant T] [--usage rule=N]... [--schema input-schema.json]
  test [paths]                                               run tests: blocks and *.test.yaml
  receipts verify <file.jsonl|store.sqlite|postgres://...> [--chain TENANT] [--anchor sha256:...]
  pending --store <path|dsn> [paths]
  approve <approval_id> --store <path|dsn> [--by ID] [--reason TEXT] [paths...]
  deny <approval_id> --store <path|dsn> [--by ID] [--message TEXT] [paths...]
  init --tools tools.json [--out policies/starter.yaml] [--force]

Paths default to policies/."""  # noqa: E501 - the help text matches the TypeScript CLI line for line


@dataclass(frozen=True, slots=True)
class Io:
    out: Callable[[str], None]
    err: Callable[[str], None]


CONSOLE = Io(out=print, err=lambda s: print(s, file=sys.stderr))


def _paths(paths: Sequence[str]) -> list[str]:
    return list(paths) if paths else ["policies"]


def _load(paths: Sequence[str], io: Io) -> Policy | None:
    try:
        return Policy.load(_paths(paths))
    except PolicyError as e:
        for i in e.issues:
            io.err(format_issue(i))
        return None


def _read_tools(file: str) -> list[ToolSpec]:
    raw: object = json.loads(Path(file).read_text("utf-8"))
    items: object = cast("dict[str, Any]", raw).get("tools") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise ValueError(f'{file}: expected a JSON array of tools or {{ "tools": [...] }}')
    out: list[ToolSpec] = []
    for t in cast("list[object]", items):
        if isinstance(t, str):
            out.append(ToolSpec(t))
        else:
            d = cast("dict[str, Any]", t)
            out.append(ToolSpec(str(d["name"]), d.get("input_schema")))
    return out


def check(
    paths: Sequence[str], *, tools: str | None = None, channels: Sequence[str] | None = None, io: Io = CONSOLE
) -> int:
    """Schema plus lint. Exit 1 on errors."""
    policy = _load(paths, io)
    if policy is None:
        return 1
    findings = lint_policy(policy, tools=_read_tools(tools) if tools else None, channels=channels)
    for f in findings:
        where = f"{f.file}{f':{f.line}:{f.column or 1}' if f.line else ''} " if f.file else ""
        (io.err if f.level == "error" else io.out)(f"{where}{f.level} {f.code} {f.path}: {f.message}")
    errors = sum(1 for f in findings if f.level == "error")
    io.out(
        f"{len(policy.rules)} rules, {len(policy.approvers)} approvers, digest {policy.digest}: "
        f"{errors} errors, {len(findings) - errors} warnings"
    )
    return 1 if errors else 0


def explain(
    paths: Sequence[str],
    *,
    tool: str,
    args: str | None = None,
    context: Sequence[str] = (),
    actor: str | None = None,
    tenant: str | None = None,
    usage: Sequence[str] = (),
    schema: str | None = None,
    io: Io = CONSOLE,
) -> int:
    """Print the decision trace for one action. Limit rules without ``--usage`` start from zero usage, so they are
    decidable offline. Values the gate would mask never appear (the policy's ``secrets:``, the default secret rules
    and, with ``--schema``, the tool schema's declared secrets)."""
    policy = _load(paths, io)
    if policy is None:
        return 1
    ctx: dict[str, Any] = {}
    for kv in context:
        k, sep, raw = kv.partition("=")
        if not sep or not k:
            io.err(f"--context expects key=value, got {kv}")
            return 2
        try:
            ctx[k] = json.loads(raw)
        except ValueError:
            ctx[k] = raw
    action: dict[str, Any] = {"tool": tool, "args": json.loads(args) if args else {}}
    if actor:
        action["actor"] = {"id": actor}
    if tenant:
        action["tenant"] = tenant
    if ctx:
        action["context"] = ctx
    used: dict[str, float] = {}
    limited = [r.id for r in policy.rules if r.limit is not None]
    for kv in usage:
        rule, sep, raw_n = kv.rpartition("=")
        try:
            n = float(raw_n) if raw_n.strip() else 0.0  # Number("") is 0, as in the TypeScript CLI
        except ValueError:
            n = math.nan
        if not sep or not rule or not math.isfinite(n):
            io.err(f"--usage expects <rule>=<number>, got {kv}")
            return 2
        if rule not in limited:
            hint = did_you_mean(rule, limited)
            more = (
                f'. Did you mean "{hint}"?'
                if hint
                else f" (limit rules: {', '.join(limited)})"
                if limited
                else " (the policy has no limit rules)"
            )
            io.err(f'--usage {rule}: no limit rule named "{rule}"{more}')
            return 2
        used[rule] = int(n) if n.is_integer() else n
    for r in policy.rules:
        if r.limit is not None and r.id not in used:
            used[r.id] = 0
    input_schema: dict[str, Any] | None = None
    if schema:
        try:
            parsed = json.loads(Path(schema).read_text("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("not a JSON object")
            input_schema = cast("dict[str, Any]", parsed)
        except (OSError, ValueError) as e:
            io.err(f"--schema {schema}: {e}")
            return 2
    io.out(policy.evaluate(action, {"usage": used, "grants": []}, input_schema=input_schema).explain())
    return 0


def _is_test_file(p: str) -> bool:
    return bool(re.search(r"\.test\.ya?ml$", p))


def _test_files(paths: Sequence[str]) -> list[Path]:
    out: list[Path] = []
    for p in _paths(paths):
        path = Path(p)
        if path.is_dir():
            out.extend(sorted(f for f in path.iterdir() if _is_test_file(f.name)))
        elif path.exists() and _is_test_file(p):
            out.append(path)
    return out


def test(paths: Sequence[str], *, io: Io = CONSOLE) -> int:  # noqa: PT028 - a CLI command, not a pytest test
    """Run ``tests:`` blocks and ``*.test.yaml`` files. Exit 1 when any fails."""
    policy = _load([p for p in paths if not _is_test_file(p)], io)
    if policy is None:
        return 1
    tests: list[PolicyTest] = list(policy.tests)
    for f in _test_files(paths):
        try:
            doc = load_yaml(f.read_text("utf-8"), file=str(f))
            value: Any = doc.value
            raw: object = {"tests": cast("object", value)} if isinstance(value, list) else cast("object", value)
            tests.extend(normalize_document(raw, file=str(f)).tests)
        except PolicyError as e:
            for i in e.issues:
                io.err(format_issue(i))
            return 1
    results = run_policy_tests(policy, tests)
    for r in results:
        where = f" ({r.file}{f':{r.line}' if r.line else ''})" if r.file else ""
        if r.passed:
            io.out(f"pass {r.name}")
        else:
            io.err(f"FAIL {r.name}{where}\n  " + "\n  ".join(r.failures))
    if not results:
        io.err("no policy tests found: add tests: to a policy or a *.test.yaml file")
        return 1
    failed = sum(1 for r in results if not r.passed)
    io.out(f"{len(results) - failed} passed, {failed} failed")
    return 1 if failed else 0


def open_store(spec: str, *, readonly: bool = False) -> HitlStore:
    """A ``.sqlite`` / ``.db`` path, or a ``postgres://`` DSN."""
    if re.match(r"postgres(ql)?://", spec):
        from ._postgres import postgres

        return postgres(spec, readonly=readonly)
    from ._sqlite import sqlite

    return sqlite(spec, readonly=readonly)


async def receipts_verify(source: str, *, anchor: str | None = None, chain: str | None = None, io: Io = CONSOLE) -> int:
    """Recompute every digest; exit 1 with the first bad seq. Each tenant has its own chain: ``chain`` verifies
    one; without it the default (tenant-less) chain is verified. Stores open read-only."""
    store: HitlStore | None = None
    receipts: AsyncIterator[Receipt]
    if re.search(r"\.jsonl?$", source):
        if chain is None and not await asyncio.to_thread(Path(source).exists):
            io.err(f"no receipts at {source}")
            return 1
        receipts = FileReceipts(source).read(chain=chain)
    else:
        store = open_store(source, readonly=True)
        if store.receipts is None:  # pragma: no cover - every built-in store has receipts
            await store.close()
            io.err(f"{source} has no receipts")
            return 1
        receipts = store.receipts.read(chain=chain)
    label = "" if chain is None else f" (chain {chain})"
    try:
        r = await verify_receipts(receipts, anchor=anchor)
        if not r.ok:
            io.err(f"BROKEN{label} at seq {r.error.seq if r.error else '?'}: {r.error.reason if r.error else ''}")
            return 1
        if chain is not None and r.count == 0:
            io.err(f"no receipts on chain {chain}")
            return 1
        io.out(
            f"ok{label}: {r.count} receipts, head seq {r.head.seq if r.head else 0} "
            f"{r.head.digest if r.head else '(empty)'}"
        )
        return 0
    except (ValueError, KeyError, HitlError) as e:
        io.err(f"BROKEN{label}: {e}")
        return 1
    finally:
        if store is not None:
            await store.close()


async def pending(store_spec: str, paths: Sequence[str], *, io: Io = CONSOLE) -> int:
    store = open_store(store_spec)
    try:
        # The CLI never creates approvals, so it never redacts: no redaction key needed.
        gate = Gate(_paths(paths), store=store, redact=False)
        n = 0
        async for a in gate.pending():
            n += 1
            needs = ",".join(r.approver for r in a.requirements if not r.satisfied)
            io.out(
                f"{a.id}  {a.action.tool}  rules={','.join(a.decision.rules)}  expires={a.expires_at}  needs={needs}"
            )
        io.out(f"{n} pending")
        return 0
    finally:
        await store.close()


def cli_identity() -> str:
    try:
        user = getpass.getuser()
    except Exception:
        user = "unknown"
    return f"terminal:{user}@{socket.gethostname()}"


async def answer(
    kind: Literal["approve", "deny"],
    approval_id: str,
    *,
    store: str,
    by: str | None = None,
    reason: str | None = None,
    message: str | None = None,
    paths: Sequence[str] = (),
    io: Io = CONSOLE,
) -> int:
    """``approve <id>`` / ``deny <id>`` against a shared store. Store access is trusted; membership still applies."""
    s = open_store(store)
    try:
        gate = Gate(_paths(paths), store=s, redact=False)
        who = by or cli_identity()
        review = approve(by=who, reason=reason) if kind == "approve" else deny(by=who, message=message, reason=message)
        r = await gate.respond(approval_id, review, via="cli")
        if r.status == "not_found":
            io.err(f"no approval {approval_id}")
            return 1
        if r.status in ("accepted", "duplicate") and r.approval is not None:
            io.out(f"{r.status}: {approval_id} is {r.approval.status}")
            return 0
        io.err(f"{r.status}: {r.message}")
        return 1
    finally:
        await s.close()


_READ = re.compile(r"(get|list|search|read|lookup|find|fetch|query|describe|show|view|count|check)([_A-Z-]|$)", re.I)


def init(*, tools: str, out: str | None = None, force: bool = False, io: Io = CONSOLE) -> int:
    """Write a starter policy: reads allowed, everything else asks, every tool named."""
    specs = _read_tools(tools)
    reads = [t for t in specs if _READ.match(re.sub(r"^mcp__[^_]+__", "", t.name))]
    writes = [t for t in specs if t not in reads]
    lines = [
        "# yaml-language-server: $schema=https://getviewport.com/schemas/hitl/policy/v1.json",
        "# Starter policy written by `viewport-hitl init`. Review it: reads run alone, everything else asks a human.",
        "version: 1",
        "default: deny",
        "rules:",
    ]
    if reads:
        lines += ["  reads:", f"    allow: [{', '.join(json.dumps(t.name) for t in reads)}]"]
    if writes:
        lines += [
            "  writes:",
            f"    ask: [{', '.join(json.dumps(t.name) for t in writes)}]",
            "    reason: Side effects need a human until you narrow this rule",
        ]
    text = "\n".join(lines) + "\n"
    Policy.parse(text)  # validate what we wrote with the real loader
    if out is None:
        io.out(text.rstrip())
        return 0
    if Path(out).exists() and not force:
        io.err(f"{out} exists; pass --force to overwrite")
        return 1
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(text, "utf-8")
    io.out(f"wrote {out}: {len(reads)} read tools allowed, {len(writes)} tools ask")
    return 0


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="viewport-hitl", add_help=False)
    p.add_argument("command", nargs="?")
    p.add_argument("positionals", nargs="*")
    for flag in (
        "--tools",
        "--channels",
        "--tool",
        "--args",
        "--actor",
        "--tenant",
        "--anchor",
        "--chain",
        "--store",
        "--by",
        "--reason",
        "--message",
        "--out",
        "--schema",
    ):
        p.add_argument(flag)
    p.add_argument("--context", action="append", default=[])
    p.add_argument("--usage", action="append", default=[])
    p.add_argument("--force", action="store_true")
    p.add_argument("-h", "--help", action="store_true")
    return p


def run(argv: Sequence[str], io: Io = CONSOLE) -> int:
    ns = _parser().parse_intermixed_args(list(argv))
    cmd: str | None = ns.command
    pos: list[str] = ns.positionals

    def need(v: str | None, what: str) -> str:
        if not v:
            raise ValueError(f"{cmd} needs {what}")
        return v

    if cmd in (None, "help") or ns.help:
        io.out(HELP)
        return 0
    if cmd == "check":
        return check(pos, tools=ns.tools, channels=ns.channels.split(",") if ns.channels else None, io=io)
    if cmd == "explain":
        return explain(
            pos,
            tool=need(ns.tool, "--tool"),
            args=ns.args,
            context=ns.context,
            actor=ns.actor,
            tenant=ns.tenant,
            usage=ns.usage,
            schema=ns.schema,
            io=io,
        )
    if cmd == "test":
        return test(pos, io=io)
    if cmd == "receipts":
        if len(pos) < 2 or pos[0] != "verify":
            raise ValueError("usage: receipts verify <file|store>")
        return asyncio.run(receipts_verify(pos[1], anchor=ns.anchor, chain=ns.chain, io=io))
    if cmd == "pending":
        return asyncio.run(pending(need(ns.store, "--store"), pos, io=io))
    if cmd in ("approve", "deny"):
        aid = need(pos[0] if pos else None, "an approval id")
        kind: Literal["approve", "deny"] = "approve" if cmd == "approve" else "deny"
        return asyncio.run(
            answer(
                kind,
                aid,
                store=need(ns.store, "--store"),
                by=ns.by,
                reason=ns.reason,
                message=ns.message,
                paths=pos[1:],
                io=io,
            )
        )
    if cmd == "init":
        return init(tools=need(ns.tools, "--tools"), out=ns.out, force=ns.force, io=io)
    io.err(f"unknown command {cmd}\n\n{HELP}")
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    """The ``viewport-hitl`` entry point."""
    try:
        code = run(sys.argv[1:] if argv is None else argv)
    except Exception as e:
        CONSOLE.err(f"viewport-hitl: {e}")
        code = 2
    if argv is None:
        sys.exit(code)
    return code


__all__ = [
    "HELP",
    "Io",
    "answer",
    "check",
    "explain",
    "init",
    "main",
    "open_store",
    "pending",
    "receipts_verify",
    "run",
    "test",
]
