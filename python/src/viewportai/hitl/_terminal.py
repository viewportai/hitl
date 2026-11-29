"""``hitl.terminal()``: the terminal as an approval channel. Prints the full request (args and digest), then asks
approve / deny / edit with a reason. Local TTY only: it refuses when stdin is not a terminal, so a piped or
backgrounded agent can never be approved by whatever happens to be on stdin."""

from __future__ import annotations

import asyncio
import codecs
import collections
import contextlib
import functools
import getpass
import io
import json
import os
import re
import select
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, TextIO

from ._digest import short_digest
from ._errors import HitlError
from ._types import ReviewInput
from .approval._lifecycle import reviewer_named
from .approval._request import EDIT_TOUCHES_REDACTED, contains_marker, escape_invisible, hidden_line

if TYPE_CHECKING:
    from collections.abc import Callable

    from .approval import ApprovalRequest

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _clean(s: str) -> str:
    """Neutralize model-written text so args cannot repaint the prompt or disguise themselves: control sequences become
    ``?``, and bidi overrides and invisible characters (U+202A-202E, U+2066-2069, U+200B-200F, U+061C, U+FEFF, U+00AD,
    U+034F, U+180E, U+2060-2064, and the tag characters U+E0000-E007F) are shown as ``\\uXXXX``, or ``\\u{XXXXX}``
    above U+FFFF."""
    return escape_invisible(_CONTROL.sub("?", s))


def _default_identity() -> str:
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USER", "unknown")
    return f"terminal:{user}@{socket.gethostname()}"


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
        *([f"!! {_clean(hidden)}"] if (hidden := hidden_line(r.hidden)) else []),
        f"Rules: {', '.join(r.rules) or '-'}   Risk: {r.risk}   Expires: {r.expires_at}",
        *([f"Requested for: {_clean(r.requester)}"] if r.requester else []),
        f"Digest: {short_digest(r.digest)}",
        "Args:",
        *(f"  {ln}" for ln in _clean(json.dumps(r.args, indent=2, ensure_ascii=False)).split("\n")),
    ]
    width = min(100, max(len(ln) for ln in lines) + 2)
    bar = "-" * width
    return "\n".join([f"+{bar}+", *(f"| {ln}" for ln in lines), f"+{bar}+"])


_CLOSED = "The terminal closed before an answer was given"


_QUIET_S = 0.05
"""A prompt starts once stdin has been quiet this long: keys typed before the request appeared are dropped."""
_DRAIN_CAP_S = 1.0
"""At most this long draining, so a stream that never pauses cannot hold a prompt back."""


def _drain_until_quiet(fd: int) -> tuple[bool, int]:
    """Read and drop what is waiting on ``fd`` until nothing arrives for ``_QUIET_S`` (at most ``_DRAIN_CAP_S``).
    Returns (end of input, lines dropped; a trailing fragment counts as one)."""
    deadline = time.monotonic() + _DRAIN_CAP_S
    data = b""
    end = False
    while time.monotonic() < deadline:
        if not select.select([fd], [], [], _QUIET_S)[0]:
            break
        chunk = os.read(fd, 65536)
        if not chunk:
            end = True
            break
        data += chunk
    return end, data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)


class _holding:
    """Hold a thread lock from any event loop: polled without blocking the loop, and cancellable while waiting (a
    lock taken by a worker thread could be left held by a cancelled waiter)."""

    def __init__(self, lock: threading.Lock) -> None:
        self._lock = lock

    async def __aenter__(self) -> None:
        while not self._lock.acquire(blocking=False):  # noqa: ASYNC110 - an asyncio.Event cannot cross loops
            await asyncio.sleep(0.01)

    async def __aexit__(self, *_: object) -> None:
        self._lock.release()


def _resolve(f: asyncio.Future[None]) -> None:
    if not f.done():
        f.set_result(None)


class _StreamState:
    """What belongs to one input stream rather than to one channel: its reader, the request on screen and the lines
    read for it. Each chunk of input is bound to the request on screen when it arrived (0: none) and only ever answers
    that request."""

    def __init__(self, fd: int | None) -> None:
        self.fd = fd
        self.lock = threading.Lock()  # one prompt per stream, whatever event loop (or thread) a channel runs in
        self.prompts = 0
        self.showing = 0
        self.loop: asyncio.AbstractEventLoop | None = None
        self.waiter: asyncio.Future[str | None] | None = None
        self.ahead: collections.deque[str | None] = collections.deque()  # None: end of input
        self.closed_now = False  # stdin was at end of input when this prompt started
        self.state = threading.Lock()
        self.reader: threading.Thread | None = None
        self.sync: asyncio.Future[None] | None = None
        self.drained = 0  # lines the last prompt-start drain dropped
        self.wake: tuple[int, int] | None = None
        self.dropped = 0
        self.closing = False


_STREAMS: dict[object, tuple[object, _StreamState]] = {}
_STREAMS_LOCK = threading.Lock()


def _stream_state(stream: TextIO) -> _StreamState:
    """The shared state of an input stream: by file descriptor and the file it refers to when it can be waited on with
    select (a TTY or a pipe), else by the stream object (kept alive with its entry)."""
    fd: int | None
    try:
        probe = stream.fileno()
        select.select([probe], [], [], 0)
        fd = probe
    except (OSError, ValueError, AttributeError, io.UnsupportedOperation):
        fd = None
    if fd is not None:
        st = os.fstat(fd)
        key: object = ("fd", fd, st.st_dev, st.st_ino)  # a reused descriptor number is another stream
    else:
        key = ("stream", id(stream))
    with _STREAMS_LOCK:
        entry = _STREAMS.get(key)
        if entry is None or getattr(entry[0], "closed", False):  # a closed stream's number reused: a new stream
            entry = (stream, _StreamState(fd))
            _STREAMS[key] = entry
        return entry[1]


class TerminalChannel:
    """The terminal channel. Answers in process (``prompt``), so it works in wait mode.

    Input belongs to the request on screen. On a real stdin (a TTY or a pipe) the channel reads only while a request is
    shown, so a host that reads stdin itself between approvals gets its lines. When a prompt starts, what was typed
    before the request appeared is dropped, until stdin has been quiet for 50 ms (at most 1 s), with a note when
    anything was dropped. Residual: keystrokes a machine under extreme load delivers more than that later count for
    the request on screen, which by then is shown. An input without a file descriptor cannot be drained, so it is read
    for the channel's lifetime and lines read while no request is shown are dropped (such a stdin is not shared with
    the host)."""

    def __init__(
        self,
        *,
        input: TextIO | None = None,
        output: TextIO | None = None,
        tty: bool | None = None,
        identity: str | None = None,
        editor: Callable[[str], str] | None = None,
        name: str = "terminal",
    ) -> None:
        self._input = input or sys.stdin
        self._output = output or sys.stdout
        self._tty = tty
        self._identity = identity if identity is not None else _default_identity()
        if not reviewer_named(self._identity):
            raise HitlError("hitl.bad_request", "by must name the reviewer (terminal identity)")
        self._editor = editor or _open_editor
        self._name = name
        # One state per input stream: several channels on one stdin share the reader and the request on screen, so
        # only one prompt per stream is shown at a time and one line answers one request.
        self._s = _stream_state(self._input)

    @property
    def dropped(self) -> int:
        """Lines typed while no request was on screen (or for one that had ended), never applied to any request."""
        return self._s.dropped

    @property
    def name(self) -> str:
        return self._name

    async def prompt(self, request: ApprovalRequest) -> ReviewInput | None:
        tty = self._tty if self._tty is not None else self._input.isatty()
        if not tty:
            raise HitlError(
                "hitl.channel_failed", "The terminal channel needs an interactive terminal (stdin is not a TTY)"
            )
        # One prompt at a time: parallel tool calls queue instead of interleaving on one terminal.
        async with _holding(self._s.lock):
            await self._begin()
            try:
                return await self._ask(request)
            except asyncio.CancelledError:
                # Expired or decided elsewhere: say so, so nobody answers a prompt that is gone.
                self._output.write("\n(This request is no longer pending; the prompt is closed.)\n")
                self._output.flush()
                raise
            finally:
                # No request on screen: stdin goes back to the host, and type-ahead not yet used is dropped.
                self._s.showing = 0
                self._s.ahead.clear()
                self._s.closed_now = False
                if self._s.wake is not None:
                    os.write(self._s.wake[1], b"x")  # the reader stops watching stdin

    def close(self) -> None:
        """Stop the reader of a real stdin (it otherwise waits, idle, for the next prompt). Prompts after this read
        again."""
        with self._s.state:
            self._s.closing = self._s.reader is not None
        if self._s.wake is not None:
            os.write(self._s.wake[1], b"x")

    async def _begin(self) -> None:
        """Show a new request: whatever was typed before it is dropped, then input is bound to this request."""
        self._s.loop = asyncio.get_running_loop()
        fd = self._descriptor()
        if fd is not None:
            self._ensure_reader()
            discarded = await self._drain()
            if self._tty is not False and self._input.isatty():
                with contextlib.suppress(Exception):
                    import termios

                    termios.tcflush(fd, termios.TCIFLUSH)  # keystrokes that arrived after the drain went quiet
            self._s.dropped += discarded
            if discarded:
                self._output.write("\n(Input typed before this request appeared was discarded.)\n")
        self._s.ahead.clear()
        self._s.prompts += 1
        self._s.showing = self._s.prompts
        if self._s.wake is not None:
            os.write(self._s.wake[1], b"x")  # the reader starts watching stdin for this request

    def _descriptor(self) -> int | None:
        """The input's file descriptor when it can be waited on with select (a TTY or a pipe); None otherwise."""
        return self._s.fd

    async def _drain(self) -> int:
        """Have the reader drop what was typed before the request is shown, until stdin is quiet. Lines dropped."""
        loop = asyncio.get_running_loop()
        done: asyncio.Future[None] = loop.create_future()
        with self._s.state:
            alive = self._s.reader is not None
            if alive:
                self._s.drained = 0
                self._s.sync = done
        if not alive or self._s.wake is None:
            return 0
        os.write(self._s.wake[1], b"x")
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(asyncio.shield(done), _DRAIN_CAP_S + 1)
        return self._s.drained

    def _ensure_reader(self) -> None:
        with self._s.state:
            if self._s.reader is not None:
                return
            fd = self._descriptor()
            if fd is not None:
                if self._s.wake is None:
                    self._s.wake = os.pipe()
                run: Callable[[], None] = functools.partial(self._read_descriptor, fd, self._s.wake[0])
            else:
                run = self._read_lines
            # A daemon thread: a read blocked on stdin never keeps the process alive.
            self._s.reader = threading.Thread(
                target=self._run_reader, args=(run,), name="viewport-hitl-terminal", daemon=True
            )
            self._s.reader.start()

    def _run_reader(self, run: Callable[[], None]) -> None:
        try:
            run()
        finally:
            # A drain asked for while the reader was ending must not wait for a reader that is gone.
            with self._s.state:
                self._s.reader = None
            self._sync_done(self._take_sync())

    def _post(self, tag: int, lines: list[str], end: bool, error: BaseException | None, sync: bool) -> None:
        loop = self._s.loop
        if loop is None:
            return
        with contextlib.suppress(RuntimeError):  # that event loop has closed: nothing waits on it
            loop.call_soon_threadsafe(self._arrived, tag, lines, end, error, sync)

    def _take_sync(self) -> asyncio.Future[None] | None:
        with self._s.state:
            sync, self._s.sync = self._s.sync, None
            return sync

    def _sync_done(self, sync: asyncio.Future[None] | None) -> None:
        if sync is None:
            return
        loop = self._s.loop
        if loop is not None:
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(_resolve, sync)

    def _read_descriptor(self, fd: int, wake: int) -> None:
        """Reads stdin only while a request is on screen, binding each chunk to that request the moment it arrived;
        between prompts it waits on its wake-up pipe and leaves stdin to the host. At a prompt start it drains what
        was typed before the request appeared, until input goes quiet."""
        encoding = getattr(self._input, "encoding", None) or "utf-8"
        decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
        partial = ""
        while True:
            watch = [fd, wake] if self._s.showing else [wake]
            try:
                ready = select.select(watch, [], [])[0]
            except OSError as e:
                self._post(self._s.showing, [], True, e, False)
                return
            if wake in ready:
                os.read(wake, 64)
            if self._s.closing and not self._s.showing and self._s.sync is None:
                self._s.closing = False
                return
            sync = self._take_sync()
            if sync is not None:
                try:
                    end, self._s.drained = _drain_until_quiet(fd)
                except OSError as e:
                    self._post(0, [], True, e, True)
                    self._sync_done(sync)
                    return
                partial = ""
                decoder.reset()
                if end:
                    self._post(0, [], True, None, True)
                self._sync_done(sync)
                if end:
                    return
                continue
            tag = self._s.showing  # what is on screen as this input arrives; none: stdin belongs to the host
            if not tag or fd not in ready:
                partial = ""
                continue
            try:
                chunk = os.read(fd, 65536)
            except OSError as e:
                self._post(tag, [], True, e, False)
                return
            end = not chunk
            text = partial + decoder.decode(chunk, final=end)
            *lines, partial = text.split("\n")
            if end:
                partial = ""  # an unfinished line at end of input was never entered: it never answers
            if lines or end:
                self._post(tag, lines, end, None, False)
            if end:
                return  # the next prompt reads again (a TTY reads past ^D; a closed pipe ends at once)

    def _read_lines(self) -> None:
        """For an input without a descriptor: there is no way to wait for input apart from reading it, so a line is
        bound to the request on screen when its read returns (a blocked read returns as the line arrives). A line
        returned while no request is shown is dropped. Only a descriptor (a TTY or a pipe) binds input by arrival
        exactly; this path cannot tell a fresh answer from a line a descheduled reader held across a prompt start."""
        while True:
            try:
                line, error = self._input.readline(), None
            except Exception as e:
                line, error = "", e
            tag = self._s.showing
            # A line without its newline is what was typed when input ended: never entered, it never answers.
            end = not line.endswith("\n") or error is not None
            self._post(tag, [line.removesuffix("\n")] if not end else [], end, error, False)
            if end:
                return

    def _arrived(self, tag: int, lines: list[str], end: bool, error: BaseException | None, sync: bool) -> None:
        for raw in lines:
            line = raw.removesuffix("\r")
            if tag == 0 or tag != self._s.showing:
                self._s.dropped += 1  # typed while no request was on screen: never applied to any request
                continue
            if self._s.waiter is not None and not self._s.waiter.done():
                self._s.waiter.set_result(line)
            else:
                self._s.ahead.append(line)  # type-ahead for the request on screen
        if error is not None:
            if self._s.waiter is not None and not self._s.waiter.done():
                self._s.waiter.set_exception(error)
            return
        if end:
            if sync:
                self._s.closed_now = True  # stdin is at end of input as this prompt starts
            elif self._s.showing:
                # End of input ends the prompt on screen only; the next prompt reads again.
                if self._s.waiter is not None and not self._s.waiter.done():
                    self._s.waiter.set_result(None)
                else:
                    self._s.ahead.append(None)

    async def _question(self, text: str) -> str:
        self._output.write(text)
        self._output.flush()
        if self._s.ahead:
            line = self._s.ahead.popleft()
        elif self._s.closed_now:
            line = None
        else:
            waiter: asyncio.Future[str | None] = asyncio.get_running_loop().create_future()
            self._s.waiter = waiter
            self._ensure_reader()
            try:
                line = await waiter
            finally:
                self._s.waiter = None
        if line is None:
            raise HitlError("hitl.channel_closed", _CLOSED)
        return line

    async def _ask(self, request: ApprovalRequest) -> ReviewInput:
        self._output.write(f"\n{render_request(request)}\n")
        choices = "[a]pprove / [d]eny / [e]dit" if request.edits else "[a]pprove / [d]eny"
        while True:
            answer = (await self._question(f"{choices}: ")).strip().lower()
            if answer in ("a", "approve"):
                reason = (await self._question("Reason (optional): ")).strip()
                return ReviewInput(answer="approve", by=self._identity, digest=request.digest, reason=reason or None)
            if answer in ("d", "deny"):
                message = (await self._question("Reason, shown to the agent (optional): ")).strip()
                return ReviewInput(
                    answer="deny",
                    by=self._identity,
                    digest=request.digest,
                    message=message or None,
                    reason=message or None,
                )
            if answer in ("e", "edit") and request.edits:
                try:
                    edited: object = json.loads(self._editor(json.dumps(request.args, indent=2, ensure_ascii=False)))
                except (ValueError, RuntimeError, OSError) as e:
                    self._output.write(f"Could not use the edit: {e}\n")
                    continue
                if contains_marker(edited):
                    self._output.write(f"{EDIT_TOUCHES_REDACTED}.\n")
                    continue
                return ReviewInput(
                    answer="approve",
                    by=self._identity,
                    digest=request.digest,
                    edited_args=edited,
                    reason="edited in the terminal",
                )
            self._output.write(f"Please answer {'a, d or e' if request.edits else 'a or d'}.\n")


def terminal(
    *,
    input: TextIO | None = None,
    output: TextIO | None = None,
    tty: bool | None = None,
    identity: str | None = None,
    editor: Callable[[str], str] | None = None,
) -> TerminalChannel:
    """``hitl.terminal()``: approve in the terminal. Identity ``terminal:$USER@host``."""
    return TerminalChannel(input=input, output=output, tty=tty, identity=identity, editor=editor)


__all__ = ["TerminalChannel", "render_request", "terminal"]
