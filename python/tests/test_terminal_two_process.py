"""Two real processes: one waits on a terminal prompt (stdin an open pipe, a SQLite store), the other answers with the
real ``viewport-hitl approve`` CLI. The prompt ends and the action runs. With no answer, the prompt ends when the
approval expires. Input typed into the agent while no request is on screen never answers its next request."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import sysconfig
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

AGENT = """
import asyncio
import os
from viewportai import hitl

async def main() -> None:
    store = hitl.sqlite({db!r})
    gate = hitl.Gate({policies!r}, store=store, channels=[hitl.terminal(tty=True)])
    r = await gate.authorize({{"tool": "send", "args": {{"to": "ops@example.com"}}, "call_id": "c1"}})
    print("STATUS " + r.status, flush=True)
    if r.granted:
        print("RAN", flush=True)
        await r.succeeded()
    if {go!r}:
        print("BETWEEN", flush=True)  # no request on screen until the go file appears
        while not os.path.exists({go!r}):
            await asyncio.sleep(0.02)
        r2 = await gate.authorize({{"tool": "send", "args": {{"to": "ops@example.com"}}, "call_id": "c2"}})
        print("STATUS2 " + r2.status, flush=True)
    await gate.idle()
    await store.close()

asyncio.run(main())
"""
ENV = {**os.environ, "VIEWPORT_REDACT_KEY": "two-process-redaction-key-0123456789abcdef"}


class Proc:
    """A child process whose stdout is collected as it arrives; stdin stays an open pipe."""

    def __init__(self, args: list[str]) -> None:
        self.p = subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=ENV
        )
        self.out = ""
        self._reader = threading.Thread(target=self._collect, daemon=True)
        self._reader.start()

    def _collect(self) -> None:
        assert self.p.stdout is not None
        for line in self.p.stdout:
            self.out += line

    def exited(self, seconds: float) -> int | None:
        try:
            code = self.p.wait(seconds)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
            return None
        self._reader.join(5)
        return code

    def err(self) -> str:
        assert self.p.stderr is not None
        return self.p.stderr.read() if self.p.poll() is not None and not self.p.stderr.closed else ""

    def write(self, text: str) -> None:
        assert self.p.stdin is not None
        self.p.stdin.write(text)
        self.p.stdin.flush()

    def close(self) -> None:
        """Stop the process if it still runs and close every pipe to it."""
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait()
        self._reader.join(5)
        for pipe in (self.p.stdin, self.p.stdout, self.p.stderr):
            if pipe is not None:
                pipe.close()


def _until(cond: Callable[[], bool], what: str, seconds: float = 30) -> None:
    deadline = time.monotonic() + seconds
    while not cond():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.02)


def _workspace(tmp_path: Path, timeout: str, go: str = "") -> tuple[Path, Path, Path]:
    policies = tmp_path / "policies"
    policies.mkdir()
    (policies / "send.yaml").write_text(
        f"approvers:\n  ops: {{ channel: terminal, timeout: {timeout} }}\n"
        "rules:\n  review: { ask: send, approver: ops }\n"
    )
    db = tmp_path / "hitl.sqlite"
    agent = tmp_path / "agent.py"
    agent.write_text(AGENT.format(db=str(db), policies=str(policies), go=go))
    return policies, db, agent


def _cli() -> list[str]:
    script = Path(sysconfig.get_path("scripts")) / "viewport-hitl"
    if script.exists():
        return [str(script)]
    return [sys.executable, "-c", "import sys; from viewportai.hitl._cli import main; sys.exit(main(sys.argv[1:]))"]


def test_viewport_hitl_approve_from_another_shell_ends_the_prompt_and_the_action_runs(tmp_path: Path) -> None:
    policies, db, agent_py = _workspace(tmp_path, "5m")
    agent = Proc([sys.executable, str(agent_py)])
    try:
        _until(lambda: re.search(r"\((apr_\w+)\)", agent.out) is not None, "the terminal prompt")
        found = re.search(r"\((apr_\w+)\)", agent.out)
        assert found is not None
        cli = Proc([*_cli(), "approve", found.group(1), "--store", str(db), str(policies)])
        try:
            assert cli.exited(30) == 0, cli.err()
        finally:
            cli.close()
        assert agent.exited(30) == 0, agent.err()
        assert "STATUS approved" in agent.out
        assert "RAN" in agent.out
        assert "no longer pending" in agent.out
    finally:
        agent.close()


def test_with_no_answer_the_prompt_ends_when_the_approval_expires(tmp_path: Path) -> None:
    _, _, agent_py = _workspace(tmp_path, "2s")
    agent = Proc([sys.executable, str(agent_py)])
    try:
        _until(lambda: "Approval needed: send" in agent.out, "the terminal prompt")
        assert agent.exited(30) == 0, agent.err()
        assert "STATUS expired" in agent.out
        assert "RAN" not in agent.out
    finally:
        agent.close()


def test_input_typed_while_no_request_is_on_screen_never_answers_the_next_request(tmp_path: Path) -> None:
    go = tmp_path / "go"
    _, _, agent_py = _workspace(tmp_path, "3s", go=str(go))
    agent = Proc([sys.executable, str(agent_py)])
    try:
        _until(lambda: "Approval needed: send" in agent.out, "the first prompt")
        agent.write("a\n\n")  # answers the first request
        _until(lambda: "BETWEEN" in agent.out, "the first request answered")
        assert "STATUS approved" in agent.out
        agent.write("a\n\n")  # typed while no request is on screen
        time.sleep(0.5)  # the agent reads it (and drops it) before the next request appears
        go.touch()
        assert agent.exited(30) == 0, agent.err()
        assert "STATUS2 expired" in agent.out  # never approved by the stale input
    finally:
        agent.close()
