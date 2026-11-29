"""The terminal channel while an approval can end without it, and input typed while no request is on screen.

Input belongs to the request on screen: a line typed at a prompt that has ended (expiry, a decision elsewhere) or
between two prompts never answers a later request. Most tests type into a real pipe, the path real stdin takes (input
is bound to the request on screen when it arrives); a fake clock keeps them deterministic. Inputs without a file
descriptor are read line by line and have their own tests at the end."""

from __future__ import annotations

import asyncio
import io
import os
import queue
import select
import threading
import time
from typing import TYPE_CHECKING, Any, TextIO, cast

import pytest
from viewportai.core.testing import FakeClock

from viewportai import hitl

from .helpers import T0, until

if TYPE_CHECKING:
    from collections.abc import AsyncIterator
    from pathlib import Path

POLICY = """
approvers:
  ops: {channel: terminal, timeout: 10s}
rules:
  review: {ask: send, approver: ops}
"""
TEN_SECONDS_AND_A_BIT = 10_001


class Keyboard:
    """A pipe standing in for stdin: what the test types arrives as the user's keystrokes would."""

    def __init__(self) -> None:
        r, self._w = os.pipe()
        self.file = os.fdopen(r, "r")
        self._open = True

    def type(self, text: str) -> None:
        os.write(self._w, text.encode())

    def read_by_reader(self) -> bool:
        """Everything typed so far has been read off the pipe."""
        return not select.select([self.file.fileno()], [], [], 0)[0]

    def close_input(self) -> None:
        if self._open:
            self._open = False
            os.close(self._w)  # end of input

    def close(self) -> None:
        self.close_input()
        self.file.close()


class World:
    def __init__(self, keyboard: Any = None) -> None:
        self.clock = FakeClock(T0)
        self.keyboard = keyboard if keyboard is not None else Keyboard()
        stdin = self.keyboard.file if isinstance(self.keyboard, Keyboard) else self.keyboard
        self.out = io.StringIO()
        self.channel = hitl.terminal(
            input=cast("TextIO", stdin), output=self.out, tty=True, identity="terminal:dana@host"
        )
        self.gate = hitl.Gate(hitl.Policy.parse(POLICY), channels=[self.channel], clock=self.clock)

    def prompts(self) -> int:
        return self.out.getvalue().count("[a]pprove")

    def notes(self) -> int:
        return self.out.getvalue().count(DISCARDED)

    async def ask(self, call_id: str) -> asyncio.Task[hitl.Authorization]:
        shown = self.prompts()
        task = asyncio.create_task(self.gate.authorize({"tool": "send", "args": {"n": call_id}, "call_id": call_id}))
        await until(lambda: self.prompts() == shown + 1, f"prompt for {call_id}")
        return task

    async def pending_id(self) -> str:
        pending = [a async for a in self.gate.pending()]
        assert len(pending) == 1
        return pending[0].id

    async def expire(self, task: asyncio.Task[hitl.Authorization]) -> hitl.Authorization:
        self.clock.advance(TEN_SECONDS_AND_A_BIT)
        return await asyncio.wait_for(task, 5)

    def reading(self) -> bool:
        return self.channel._s.reader is not None  # pyright: ignore[reportPrivateUsage]


DISCARDED = "(Input typed before this request appeared was discarded.)"


def _readers() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "viewport-hitl-terminal" and t.is_alive()]


@pytest.fixture
async def world() -> AsyncIterator[World]:
    w = World()
    yield w
    w.channel.close()
    w.keyboard.close()
    await until(lambda: not w.reading(), "the reader ended")


async def _still_waiting(task: asyncio.Task[hitl.Authorization]) -> None:
    for _ in range(50):
        await asyncio.sleep(0)
    await asyncio.sleep(0.05)  # a stale line, had it been applied, would have answered by now
    assert not task.done(), task.result() if task.done() else None


# ---------------------------------------------------------------- a prompt that has ended


async def test_a_line_typed_after_expiry_never_answers_the_next_request(world: World) -> None:
    first = await world.ask("c1")
    assert (await world.expire(first)).status == "expired"
    world.keyboard.type("a\n")  # at the dead prompt

    second = await world.ask("c2")
    assert (world.channel.dropped, world.notes()) == (1, 1)
    await _still_waiting(second)
    world.keyboard.type("d\n\n")
    assert (await asyncio.wait_for(second, 5)).status == "denied"


async def test_a_line_typed_after_a_decision_elsewhere_never_answers_the_next_request(world: World) -> None:
    first = await world.ask("c1")
    r = await world.gate.respond(await world.pending_id(), hitl.approve(by="terminal:omar@laptop"))
    assert r.status == "accepted"
    assert (await asyncio.wait_for(first, 5)).status == "approved"
    world.keyboard.type("d\n")  # at the prompt that just ended

    second = await world.ask("c2")
    assert world.channel.dropped == 1
    await _still_waiting(second)
    world.keyboard.type("a\n\n")
    assert (await asyncio.wait_for(second, 5)).status == "approved"


async def test_several_stale_lines_are_all_dropped(world: World) -> None:
    first = await world.ask("c1")
    assert (await world.expire(first)).status == "expired"
    world.keyboard.type("a\napprove\na\n\n")

    second = await world.ask("c2")
    assert (world.channel.dropped, world.notes()) == (4, 1)
    await _still_waiting(second)
    world.keyboard.type("d\nno\n")
    auth = await asyncio.wait_for(second, 5)
    assert auth.status == "denied"
    assert auth.approval is not None and auth.approval.decided_by == "terminal:dana@host"


async def test_the_first_answer_after_an_expired_prompt_is_not_lost(world: World) -> None:
    first = await world.ask("c1")
    assert (await world.expire(first)).status == "expired"
    second = await world.ask("c2")
    assert world.notes() == 0  # nothing was typed in between
    world.keyboard.type("a\n\n")
    assert (await asyncio.wait_for(second, 5)).status == "approved"


async def test_input_arriving_while_the_prompt_starts_is_dropped_until_stdin_is_quiet(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    import viewportai.hitl._terminal as terminal_mod

    monkeypatch.setattr(terminal_mod, "_QUIET_S", 0.5)  # roomy, so a loaded machine keeps the timing
    task = asyncio.create_task(world.gate.authorize({"tool": "send", "args": {"n": "c1"}, "call_id": "c1"}))
    world.keyboard.type("a\n")  # before the request appears
    await asyncio.sleep(0.1)
    world.keyboard.type("\n")  # still arriving while the prompt starts: dropped too
    await until(lambda: world.prompts() == 1, "the prompt")
    assert (world.channel.dropped, world.notes()) == (2, 1)
    await _still_waiting(task)
    world.keyboard.type("d\n\n")  # a fresh answer counts
    assert (await asyncio.wait_for(task, 5)).status == "denied"


# ---------------------------------------------------------------- between two answered prompts


async def test_lines_typed_between_two_answered_prompts_never_answer_the_next(world: World) -> None:
    first = await world.ask("c1")
    world.keyboard.type("d\n\n")
    assert (await asyncio.wait_for(first, 5)).status == "denied"
    world.keyboard.type("a\n\n")  # no request on screen

    second = await world.ask("c2")
    assert (world.channel.dropped, world.notes()) == (2, 1)
    await _still_waiting(second)
    assert (await world.expire(second)).status == "expired"


async def test_extra_lines_in_one_chunk_with_an_answer_never_answer_the_next_request(world: World) -> None:
    first = await world.ask("c1")
    world.keyboard.type("a\n\nd\nstale\n")  # one write: the answer, its reason, then two extra lines
    assert (await asyncio.wait_for(first, 5)).status == "approved"
    await until(world.keyboard.read_by_reader, "the chunk was read")

    second = await world.ask("c2")
    await _still_waiting(second)
    world.keyboard.type("d\n\n")
    assert (await asyncio.wait_for(second, 5)).status == "denied"


async def test_stdin_is_left_to_the_host_while_no_request_is_on_screen(world: World) -> None:
    first = await world.ask("c1")
    world.keyboard.type("a\n\n")
    assert (await asyncio.wait_for(first, 5)).status == "approved"
    world.keyboard.type("for the host\n")
    await asyncio.sleep(0.2)
    assert not world.keyboard.read_by_reader()  # the channel did not read it
    assert world.keyboard.file.readline() == "for the host\n"


async def test_type_ahead_within_one_request_still_answers_it(world: World) -> None:
    task = await world.ask("c1")
    world.keyboard.type("a\nlooks right\n")  # the answer and the reason, typed before the reason is asked
    auth = await asyncio.wait_for(task, 5)
    assert auth.status == "approved"
    assert auth.approval is not None
    review = next(r for r in auth.approval.reviews if r.by == "terminal:dana@host")
    assert review.reason == "looks right"


async def test_the_reader_left_between_prompts_is_a_daemon_thread(world: World) -> None:
    task = await world.ask("c1")
    world.keyboard.type("a\n\n")
    assert (await asyncio.wait_for(task, 5)).status == "approved"
    assert world.reading()
    assert all(t.daemon for t in _readers())  # it never keeps the process alive


async def test_two_channels_on_one_stdin_show_one_prompt_at_a_time_and_one_line_answers_one_request() -> None:
    keyboard = Keyboard()
    same_fd = os.fdopen(keyboard.file.fileno(), closefd=False)  # another object on the same descriptor
    clock = FakeClock(T0)
    outs = [io.StringIO(), io.StringIO()]
    channels = [
        hitl.terminal(input=cast("TextIO", stdin), output=out, tty=True, identity=f"terminal:dana{i}@host")
        for i, (stdin, out) in enumerate(zip((keyboard.file, same_fd), outs, strict=True))
    ]
    gates = [hitl.Gate(hitl.Policy.parse(POLICY), channels=[ch], clock=clock) for ch in channels]

    def shown() -> int:
        return sum(o.getvalue().count("[a]pprove") for o in outs)

    try:
        tasks = [
            asyncio.create_task(g.authorize({"tool": "send", "args": {"n": i}, "call_id": f"c{i}"}))
            for i, g in enumerate(gates)
        ]
        await until(lambda: shown() == 1, "one prompt on screen")
        await _still_waiting(tasks[0] if outs[1].getvalue() else tasks[1])  # the other waits its turn, unshown
        assert shown() == 1
        keyboard.type("a\n\n")
        await until(lambda: sum(t.done() for t in tasks) == 1, "one request answered")
        await until(lambda: shown() == 2, "the next prompt")
        keyboard.type("d\n\n")
        statuses = sorted([(await asyncio.wait_for(t, 5)).status for t in tasks])
        assert statuses == ["approved", "denied"]
    finally:
        channels[0].close()
        same_fd.close()
        keyboard.close()


def test_two_channels_on_one_stdin_in_two_event_loops_take_turns() -> None:
    keyboard = Keyboard()
    same_fd = os.fdopen(keyboard.file.fileno(), closefd=False)  # another object on the same descriptor
    outs = [io.StringIO(), io.StringIO()]
    channels: list[hitl.TerminalChannel] = []
    results: dict[int, str] = {}
    errors: list[BaseException] = []

    def run(i: int, stdin: object) -> None:
        async def main() -> None:
            ch = hitl.terminal(input=cast("TextIO", stdin), output=outs[i], tty=True, identity=f"terminal:d{i}@host")
            channels.append(ch)
            gate = hitl.Gate(hitl.Policy.parse(POLICY), channels=[ch], clock=FakeClock(T0))
            r = await asyncio.wait_for(gate.authorize({"tool": "send", "args": {"n": i}, "call_id": f"c{i}"}), 20)
            results[i] = r.status

        try:
            asyncio.run(main())  # each thread its own event loop, as gate.sync and worker threads do
        except BaseException as e:
            errors.append(e)

    def shown() -> int:
        return sum(o.getvalue().count("[a]pprove") for o in outs)

    def wait_for(cond: Any, what: str) -> None:
        deadline = time.monotonic() + 10
        while not cond():
            assert time.monotonic() < deadline, f"timed out waiting for {what}"
            time.sleep(0.01)

    threads = [threading.Thread(target=run, args=(i, s)) for i, s in enumerate((keyboard.file, same_fd))]
    try:
        for t in threads:
            t.start()
        wait_for(lambda: shown() == 1, "one prompt on screen")
        time.sleep(0.2)
        assert shown() == 1  # the other loop's request waits its turn
        keyboard.type("a\n\n")
        wait_for(lambda: len(results) == 1 and shown() == 2, "one answered and the next prompt")
        keyboard.type("d\n\n")
        for t in threads:
            t.join(10)
        assert errors == []
        assert sorted(results.values()) == ["approved", "denied"]
    finally:
        for ch in channels:
            ch.close()
        same_fd.close()
        keyboard.close()


# ---------------------------------------------------------------- end of input


async def test_with_no_other_path_after_eof_the_approval_ends_expired_at_its_timeout(world: World) -> None:
    task = await world.ask("c1")
    world.keyboard.close_input()  # EOF ends the prompt, not the approval
    await until(lambda: not world.reading(), "reader saw EOF")
    await _still_waiting(task)
    assert len([a async for a in world.gate.pending()]) == 1
    assert (await world.expire(task)).status == "expired"


async def test_a_decision_from_elsewhere_after_eof_ends_the_wait_with_that_decision(world: World) -> None:
    task = await world.ask("c1")
    world.keyboard.close_input()
    await until(lambda: not world.reading(), "reader saw EOF")
    await _still_waiting(task)
    r = await world.gate.respond(await world.pending_id(), hitl.approve(by="terminal:ed@elsewhere"))
    assert r.status == "accepted"
    world.clock.advance(1_000)
    assert (await asyncio.wait_for(task, 5)).status == "approved"


async def test_at_permanent_eof_the_next_prompt_closes_at_once_and_the_request_expires(world: World) -> None:
    first = await world.ask("c1")
    assert (await world.expire(first)).status == "expired"
    world.keyboard.close_input()

    second = await world.ask("c2")
    await _still_waiting(second)
    assert (await world.expire(second)).status == "expired"


EDITABLE = """
approvers:
  ops: {channel: terminal, timeout: 10s}
rules:
  review: {ask: send, approver: ops, edits: true}
"""


@pytest.mark.parametrize("descriptor", [True, False])
async def test_an_unfinished_line_at_end_of_input_never_answers(descriptor: bool) -> None:
    edits: list[str] = []
    keyboard: Any = Keyboard() if descriptor else LineStub()
    stdin = keyboard.file if descriptor else keyboard
    clock = FakeClock(T0)
    out = io.StringIO()
    channel = hitl.terminal(input=cast("TextIO", stdin), output=out, tty=True, editor=lambda s: edits.append(s) or s)
    gate = hitl.Gate(hitl.Policy.parse(EDITABLE), channels=[channel], clock=clock)
    try:
        task = asyncio.create_task(gate.authorize({"tool": "send", "args": {"to": "a"}, "call_id": "c1"}))
        await until(lambda: "[a]pprove / [d]eny / [e]dit" in out.getvalue(), "the prompt")
        if descriptor:
            keyboard.type("e")  # typed, never entered
            keyboard.close_input()
        else:
            keyboard.type("e", "")
        await _still_waiting(task)
        assert edits == []  # the editor never opened
        clock.advance(TEN_SECONDS_AND_A_BIT)
        assert (await asyncio.wait_for(task, 5)).status == "expired"
    finally:
        channel.close()
        keyboard.close()


# ---------------------------------------------------------------- the answer and the outcome racing


class _Answering:
    """A prompt-style channel that answers at once."""

    name = "terminal"

    async def prompt(self, request: hitl.ApprovalRequest) -> hitl.ReviewInput:
        return hitl.approve(by="terminal:dana@host", digest=request.digest)


def _racing(during: Any) -> tuple[hitl.Gate, hitl.MemoryStore, FakeClock]:
    """The store runs ``during`` inside the write that records the answer."""
    clock = FakeClock(T0)
    hooked: list[bool] = []

    class Racing(hitl.MemoryStore):
        async def update(self, approval: hitl.Approval, expected_version: int) -> Any:
            if not hooked and any(r.by == "terminal:dana@host" for r in approval.reviews):
                hooked.append(True)
                await during(gate, approval.id, clock)
            return await super().update(approval, expected_version)

    store = Racing()
    gate = hitl.Gate(hitl.Policy.parse(POLICY), channels=[_Answering()], store=store, clock=clock)
    return gate, store, clock


async def test_a_decision_elsewhere_during_the_recording_is_never_half_applied() -> None:
    async def deny_elsewhere(g: hitl.Gate, approval_id: str, _clock: FakeClock) -> None:
        r = await g.respond(approval_id, hitl.deny(by="terminal:ed@elsewhere", message="no"))
        assert r.status == "accepted"

    gate, store, _ = _racing(deny_elsewhere)
    auth = await gate.authorize({"tool": "send", "call_id": "c1"})
    assert auth.status == "denied"
    stored = (await store.list()).items
    assert [a.status for a in stored] == ["denied"]
    assert [r.by for r in stored[0].reviews] == ["terminal:ed@elsewhere"]
    await gate.idle()


async def test_expiry_during_the_recording_completes_it_with_a_consistent_outcome() -> None:
    async def expire(_g: hitl.Gate, _id: str, clock: FakeClock) -> None:
        clock.advance(TEN_SECONDS_AND_A_BIT)

    gate, store, _ = _racing(expire)
    auth = await gate.authorize({"tool": "send", "call_id": "c1"})
    stored = (await store.list()).items
    assert auth.status in ("approved", "expired")
    assert stored[0].status == auth.status
    if auth.status == "approved":
        assert [r.by for r in stored[0].reviews] == ["terminal:dana@host"]
    else:
        assert stored[0].reviews == ()
    await gate.idle()


@pytest.mark.parametrize("answer", ["approve", "deny"])
async def test_a_decision_recorded_by_another_gate_on_the_same_store_ends_the_prompt(
    tmp_path: Path, answer: str
) -> None:
    keyboard = Keyboard()
    out = io.StringIO()
    db = tmp_path / "approvals.sqlite"
    key = "test-terminal-redaction-key-0123456789"
    gate = hitl.Gate(
        hitl.Policy.parse(POLICY),
        store=hitl.sqlite(db),
        redact_key=key,
        channels=[hitl.terminal(input=cast("TextIO", keyboard.file), output=out, tty=True)],
        poll_ms=(1, 5),
    )
    other = hitl.Gate(hitl.Policy.parse(POLICY), store=hitl.sqlite(db), redact_key=key)
    try:
        task = asyncio.create_task(gate.authorize({"tool": "send", "call_id": "external"}))
        await until(lambda: "[a]pprove" in out.getvalue(), "terminal prompt")
        pending = [a async for a in other.pending()]
        by = "terminal:omar@laptop"  # viewport-hitl approve from another shell answers as a terminal reviewer
        review = hitl.approve(by=by) if answer == "approve" else hitl.deny(by=by)
        assert (await other.respond(pending[0].id, review)).status == "accepted"
        assert (await asyncio.wait_for(task, 5)).status == ("approved" if answer == "approve" else "denied")
    finally:
        keyboard.close()


# ---------------------------------------------------------------- inputs without a file descriptor


class LineStub(io.TextIOBase):
    """A stdin without a file descriptor, read line by line."""

    def __init__(self) -> None:
        self._lines: queue.Queue[str] = queue.Queue()

    def type(self, *lines: str) -> None:
        for line in lines:
            self._lines.put(line)

    def readline(self, size: int | None = -1) -> str:
        return self._lines.get()

    def isatty(self) -> bool:
        return True

    def close(self) -> None:
        self._lines.put("")


async def test_without_a_descriptor_lines_typed_between_prompts_never_answer_the_next() -> None:
    stub = LineStub()
    w = World(stub)
    try:
        first = await w.ask("c1")
        stub.type("d\n", "\n")
        assert (await asyncio.wait_for(first, 5)).status == "denied"
        stub.type("a\n", "\n")  # no request on screen
        await until(lambda: w.channel.dropped == 2, "2 stale lines dropped")
        second = await w.ask("c2")
        await _still_waiting(second)
        assert (await w.expire(second)).status == "expired"
    finally:
        stub.close()
        await until(lambda: not w.reading(), "the reader ended")


async def test_without_a_descriptor_the_first_line_at_the_second_prompt_answers_it_after_an_answer() -> None:
    stub = LineStub()
    w = World(stub)
    try:
        first = await w.ask("c1")
        stub.type("a\n", "\n")
        assert (await asyncio.wait_for(first, 5)).status == "approved"
        second = await w.ask("c2")
        stub.type("a\n", "\n")
        assert (await asyncio.wait_for(second, 5)).status == "approved"
    finally:
        stub.close()
        await until(lambda: not w.reading(), "the reader ended")


async def test_without_a_descriptor_the_first_line_at_the_second_prompt_answers_it_after_an_expiry() -> None:
    stub = LineStub()
    w = World(stub)
    try:
        first = await w.ask("c1")
        assert (await w.expire(first)).status == "expired"
        second = await w.ask("c2")
        stub.type("d\n", "\n")
        assert (await asyncio.wait_for(second, 5)).status == "denied"
    finally:
        stub.close()
        await until(lambda: not w.reading(), "the reader ended")


async def test_without_a_descriptor_eof_ends_the_prompt_and_the_next_prompt_reads_again() -> None:
    stub = LineStub()
    w = World(stub)
    try:
        first = await w.ask("c1")
        stub.type("")  # ^D on a terminal: ends this prompt only
        await until(lambda: not w.reading(), "reader saw EOF")
        assert (await w.expire(first)).status == "expired"
        second = await w.ask("c2")
        stub.type("a\n", "\n")
        assert (await asyncio.wait_for(second, 5)).status == "approved"
    finally:
        stub.close()
        await until(lambda: not w.reading(), "the reader ended")
