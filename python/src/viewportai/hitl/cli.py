"""``hitl.cli()``: the terminal as an approval channel (DESIGN 6). Prints the full request (args and digest), then asks
approve / deny / edit with a reason. Local TTY only: it refuses when stdin is not a terminal, so a piped or
backgrounded agent can never be approved by whatever happens to be on stdin."""

from __future__ import annotations

import asyncio
import getpass
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

from ._digest import short_digest
from ._errors import HitlError
from ._types import ReviewInput

if TYPE_CHECKING:
    from collections.abc import Callable

    from .approval import ApprovalRequest

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _clean(s: str) -> str:
    """Strip terminal control sequences from model-written text so args cannot repaint the prompt."""
    return _CONTROL.sub("?", s)


def _default_identity() -> str:
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USER", "unknown")
    return f"cli:{user}@{socket.gethostname()}"


def _open_editor(text: str) -> str:
    with tempfile.TemporaryDirectory(prefix="viewport-hitl-") as d:
        f = Path(d) / "args.json"
        f.write_text(text, "utf-8")
        editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
        r = subprocess.run([*shlex.split(editor), str(f)], check=False)  # noqa: S603 - the user's own editor
        if r.returncode != 0:
            raise RuntimeError(f"{editor} exited with {r.returncode}")
        return f.read_text("utf-8")


def render_request(r: ApprovalRequest) -> str:
    """The boxed summary a person sees before answering."""
    lines = [
        f"Approval needed: {_clean(r.tool)}  ({r.approval_id})",
        f"Why: {_clean(r.reason)}",
        f"Rules: {', '.join(r.rules) or '-'}   Risk: {r.risk}   Expires: {r.expires_at}",
        *([f"Requested for: {_clean(r.requester)}"] if r.requester else []),
        f"Digest: {short_digest(r.digest)}",
        "Args:",
        *(f"  {ln}" for ln in _clean(json.dumps(r.args, indent=2, ensure_ascii=False)).split("\n")),
    ]
    width = min(100, max(len(ln) for ln in lines) + 2)
    bar = "-" * width
    return "\n".join([f"+{bar}+", *(f"| {ln}" for ln in lines), f"+{bar}+"])


class CliChannel:
    """The terminal channel. Answers in process (``prompt``), so it works in wait mode."""

    def __init__(
        self,
        *,
        input: TextIO | None = None,
        output: TextIO | None = None,
        tty: bool | None = None,
        identity: str | None = None,
        editor: Callable[[str], str] | None = None,
        name: str = "cli",
    ) -> None:
        self._input = input or sys.stdin
        self._output = output or sys.stdout
        self._tty = tty
        self._identity = identity or _default_identity()
        self._editor = editor or _open_editor
        self._name = name
        self._lock = asyncio.Lock()

    @property
    def name(self) -> str:
        return self._name

    async def prompt(self, request: ApprovalRequest) -> ReviewInput | None:
        tty = self._tty if self._tty is not None else self._input.isatty()
        if not tty:
            raise HitlError("hitl.channel_failed", "The cli channel needs an interactive terminal (stdin is not a TTY)")
        # One prompt at a time: parallel tool calls queue instead of interleaving on one terminal.
        async with self._lock:
            return await asyncio.to_thread(self._ask, request)

    def _question(self, text: str) -> str:
        self._output.write(text)
        self._output.flush()
        line = self._input.readline()
        if line == "":
            raise HitlError("hitl.channel_failed", "The terminal closed before an answer was given")
        return line.rstrip("\n")

    def _ask(self, request: ApprovalRequest) -> ReviewInput:
        self._output.write(f"\n{render_request(request)}\n")
        choices = "[a]pprove / [d]eny / [e]dit" if request.edits else "[a]pprove / [d]eny"
        while True:
            answer = self._question(f"{choices}: ").strip().lower()
            if answer in ("a", "approve"):
                reason = self._question("Reason (optional): ").strip()
                return ReviewInput(
                    answer="approve", by=self._identity, digest=request.digest, decided_via="cli", reason=reason or None
                )
            if answer in ("d", "deny"):
                message = self._question("Reason, shown to the agent (optional): ").strip()
                return ReviewInput(
                    answer="deny",
                    by=self._identity,
                    digest=request.digest,
                    decided_via="cli",
                    message=message or None,
                    reason=message or None,
                )
            if answer in ("e", "edit") and request.edits:
                try:
                    edited: object = json.loads(self._editor(json.dumps(request.args, indent=2, ensure_ascii=False)))
                except (ValueError, RuntimeError, OSError) as e:
                    self._output.write(f"Could not use the edit: {e}\n")
                    continue
                return ReviewInput(
                    answer="approve",
                    by=self._identity,
                    digest=request.digest,
                    decided_via="cli",
                    edited_args=edited,
                    reason="edited in the terminal",
                )
            self._output.write(f"Please answer {'a, d or e' if request.edits else 'a or d'}.\n")


def cli(
    *,
    input: TextIO | None = None,
    output: TextIO | None = None,
    tty: bool | None = None,
    identity: str | None = None,
    editor: Callable[[str], str] | None = None,
) -> CliChannel:
    """``hitl.cli()``: approve in the terminal. Identity ``cli:$USER@host``."""
    return CliChannel(input=input, output=output, tty=tty, identity=identity, editor=editor)


__all__ = ["CliChannel", "cli", "render_request"]

from ._modules import callable_module  # noqa: E402

callable_module(__name__, cli)
