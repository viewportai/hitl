"""The terminal channel in a real process whose stdin the host also reads (the twin of
ts/test/terminal-host-stdin.test.ts): ``input()`` per question across approvals, ``input()`` after an approval, and a
plain CLI. Between prompts the channel leaves stdin to the host, and the process exits on its own when the work is
done (stdin stays an open pipe throughout)."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

HEADER = """
import asyncio
from viewportai import hitl

gate = hitl.Gate(
    {"rules": {"r": {"ask": "send"}}},
    store=hitl.MemoryStore(),
    channels=[hitl.terminal(tty=True, identity="terminal:me@host")],
)

async def send(n: int) -> None:
    r = await gate.authorize({"tool": "send", "call_id": f"c{n}"})
    print(f"AUTH {n} {r.status}", flush=True)

"""


def _host(tmp_path: Path, name: str, body: str, seconds: float = 30) -> tuple[int | None, str, str]:
    """Run a host script; answer "you> " with a message and every approval prompt with "a". stdin is never closed."""
    script = tmp_path / f"{name}.py"
    script.write_text(HEADER + body)
    p = subprocess.Popen(
        [sys.executable, "-u", str(script)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
    assert p.stdin is not None and p.stdout is not None and p.stderr is not None
    out = bytearray()
    stdin = p.stdin

    def collect() -> None:
        answered = replied = 0
        fd = p.stdout.fileno()  # type: ignore[union-attr]
        while chunk := os.read(fd, 4096):
            out.extend(chunk)
            text = out.decode(errors="replace")
            while answered < text.count("[a]pprove"):
                answered += 1
                stdin.write(b"a\n\n")
                stdin.flush()
            while replied < text.count("you> "):
                replied += 1
                time.sleep(0.3)  # a person takes a moment to type
                stdin.write(f"message {replied}\n".encode())
                stdin.flush()

    reader = threading.Thread(target=collect, daemon=True)
    reader.start()
    try:
        code: int | None = p.wait(seconds)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        code = None
    reader.join(5)
    err = p.stderr.read().decode(errors="replace")
    for pipe in (p.stdin, p.stdout, p.stderr):
        pipe.close()
    return code, out.decode(errors="replace"), err


def test_input_per_question_keeps_working_across_approvals(tmp_path: Path) -> None:
    code, out, err = _host(
        tmp_path,
        "per_question",
        """
async def main() -> None:
    for n in (1, 2, 3):
        print(f"TURN {n} " + input("you> "), flush=True)
        await send(n)
    print("DONE", flush=True)

asyncio.run(main())
""",
    )
    assert "DONE" in out, err
    assert "TURN 3 message 3" in out
    assert "AUTH 3 approved" in out
    assert code == 0, err


def test_input_after_an_approval_reads_stdin_normally(tmp_path: Path) -> None:
    code, out, err = _host(
        tmp_path,
        "authorize_then_input",
        """
async def main() -> None:
    await send(1)
    print("GOT " + input("you> "), flush=True)
    print("GOT " + input("you> "), flush=True)
    print("DONE", flush=True)

asyncio.run(main())
""",
    )
    assert "AUTH 1 approved" in out, err
    assert "GOT message 2" in out
    assert "DONE" in out
    assert code == 0, err


def test_a_plain_cli_exits_on_its_own_after_its_approvals(tmp_path: Path) -> None:
    code, out, err = _host(
        tmp_path,
        "plain",
        """
async def main() -> None:
    await send(1)
    await send(2)
    print("DONE", flush=True)

asyncio.run(main())
""",
    )
    assert "AUTH 2 approved" in out, err
    assert code == 0, err
