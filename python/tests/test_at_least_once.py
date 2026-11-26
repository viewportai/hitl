"""At-least-once on_decided hooks and idempotent receipt appends (FOUNDATIONS 12.1)."""

from __future__ import annotations

import asyncio
import time
from typing import TYPE_CHECKING, Any

import pytest
from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl
from viewportai.hitl import ReceiptLog, verify_receipts

from .helpers import T0, Inbox

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from viewportai.hitl.receipts import ChainHead, Receipt

POLICY: dict[str, Any] = {
    "rules": {"large": {"ask": "issue_refund", "when": {"args": {"amount": {"gt": 50}}}}},
    "default": "allow",
}


def refund(amount: int, call: str = "c1") -> dict[str, Any]:
    return {"tool": "issue_refund", "args": {"amount": amount}, "call_id": call}


async def settle_tasks() -> None:
    for _ in range(20):
        await asyncio.sleep(0)


# ---------------------------------------------------------------- on_decided


async def test_a_failing_hook_is_retried_on_the_clock_until_it_succeeds() -> None:
    clock = FakeClock(T0)
    calls: list[str] = []
    failures = [2]

    def hook(a: hitl.Approval) -> None:
        calls.append(a.id)
        if failures[0] > 0:
            failures[0] -= 1
            raise RuntimeError("webhook down")

    gate = hitl.Gate(POLICY, clock=clock, ids=SequentialIds(), channels=[Inbox()], on_decided=hook)
    p = await gate.authorize(refund(900), wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    assert len(calls) == 1
    await settle_tasks()
    clock.advance(999)
    await settle_tasks()
    assert len(calls) == 1
    clock.advance(1)
    await settle_tasks()
    assert len(calls) == 2
    clock.advance(2000)
    await settle_tasks()
    await gate.idle()
    assert calls == ["apr_1", "apr_1", "apr_1"]


async def test_hooks_give_up_after_bounded_attempts_and_report_hook_failed() -> None:
    clock = FakeClock(T0)
    errors: list[hitl.HitlError] = []
    counts = {"bad": 0, "good": 0}
    gate = hitl.Gate(
        POLICY,
        clock=clock,
        ids=SequentialIds(),
        channels=[Inbox()],
        hook_retry=hitl.HookRetry(attempts=3, backoff="10s"),
        on_error=errors.append,
    )

    def bad(_: hitl.Approval) -> None:
        counts["bad"] += 1
        raise RuntimeError("always")

    def good(_: hitl.Approval) -> None:
        counts["good"] += 1

    gate.on_decided(bad)
    gate.on_decided(good)
    p = await gate.authorize(refund(900), wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    for _ in range(5):
        await settle_tasks()
        clock.advance(60_000)
    await gate.idle()
    assert counts == {"bad": 3, "good": 1}
    assert [e.code for e in errors] == ["hitl.hook_failed"]
    assert errors[0].details == {"approval_id": "apr_1", "attempts": 3}


def test_a_sync_respond_returns_after_the_first_attempt_and_retries_in_the_background() -> None:
    clock = FakeClock(T0)
    calls: list[str] = []
    failures = [2]

    def hook(a: hitl.Approval) -> None:
        calls.append(a.id)
        if failures[0] > 0:
            failures[0] -= 1
            raise RuntimeError("webhook down")

    gate = hitl.Gate(POLICY, clock=clock, ids=SequentialIds(), channels=[Inbox()], on_decided=hook)
    try:
        p = gate.sync.authorize(refund(900), wait=False)
        assert p.approval is not None
        gate.sync.respond(p.approval.id, hitl.approve(by="inbox:dana"))
        assert calls == ["apr_1"], "the first attempt is inline; the call does not wait for retries"
        assert gate.sync.idle(timeout=0.05) is False, "the retry sleeps on the fake clock"
        for step in (1000, 2000):
            seen = len(calls)
            while clock.pending == 0:
                time.sleep(0.001)
            clock.advance(step)
            deadline = time.monotonic() + 5
            while len(calls) == seen and time.monotonic() < deadline:
                gate.sync.idle(timeout=0.01)
        assert gate.sync.idle(timeout=5) is True
        assert calls == ["apr_1", "apr_1", "apr_1"]
    finally:
        gate.sync.close()


def test_sync_retries_report_hook_failed_and_close_stops_the_loop() -> None:
    clock = FakeClock(T0)
    errors: list[hitl.HitlError] = []

    def bad(_: hitl.Approval) -> None:
        raise RuntimeError("always")

    gate = hitl.Gate(
        POLICY,
        clock=clock,
        ids=SequentialIds(),
        channels=[Inbox()],
        on_decided=bad,
        hook_retry=hitl.HookRetry(attempts=2, backoff="1s"),
        on_error=errors.append,
    )
    p = gate.sync.authorize(refund(900), wait=False)
    assert p.approval is not None
    gate.sync.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    while clock.pending == 0:
        time.sleep(0.001)
    clock.advance(1000)
    assert gate.sync.idle(timeout=5) is True
    assert [e.code for e in errors] == ["hitl.hook_failed"]
    # A retry still waiting is cancelled by close(); a later sync call starts a fresh loop.
    q = gate.sync.authorize(refund(900, "c2"), wait=False)
    assert q.approval is not None
    gate.sync.respond(q.approval.id, hitl.approve(by="inbox:dana"))
    gate.sync.close()
    assert gate.sync.idle(timeout=1) is True
    assert gate.sync.close() is None


def test_hook_retry_backoff_is_validated() -> None:
    with pytest.raises(Exception, match="duration"):
        hitl.Gate(POLICY, hook_retry=hitl.HookRetry(backoff="soon"))


# ---------------------------------------------------------------- receipts


class LostAcks:
    """A receipt store whose append writes, then loses the acknowledgement (raises) ``lose`` times."""

    def __init__(self, inner: Any, lose: int, fail_before_write: int = 0) -> None:
        self.inner = inner
        self.lose = lose
        self.fail_before_write = fail_before_write
        self.appends = 0

    async def append(self, receipt: Receipt, expected_head: str | None) -> Any:
        self.appends += 1
        if self.fail_before_write > 0:
            self.fail_before_write -= 1
            raise ConnectionError("connection refused")
        out = await self.inner.append(receipt, expected_head)
        if self.lose > 0:
            self.lose -= 1
            raise ConnectionError("connection reset after write")
        return out

    async def head(self, chain: str | None = None) -> ChainHead | None:
        return await self.inner.head(chain)

    def read(self, from_seq: int = 1, *, chain: str | None = None, limit: int | None = None) -> AsyncIterator[Receipt]:
        return self.inner.read(from_seq, chain=chain, limit=limit)


async def entries(store: Any) -> list[Receipt]:
    return [r async for r in store.read()]


async def no_sleep(_: float) -> None:
    return None


async def test_a_retry_after_a_lost_ack_finds_the_landed_entry() -> None:
    inner = hitl.MemoryStore().receipts
    flaky = LostAcks(inner, 1)
    n = iter(range(1, 100))
    log = ReceiptLog(flaky, lambda: f"rcp_{next(n)}", lambda: T0, sleep=no_sleep)
    r = await log.append({"kind": "checkpoint"}, attempts=3)
    assert r["id"] == "rcp_1"
    assert flaky.appends == 1
    got = await entries(inner)
    assert [e["id"] for e in got] == ["rcp_1"]
    assert (await verify_receipts(got)).ok


async def test_a_single_attempt_whose_ack_was_lost_still_succeeds() -> None:
    inner = hitl.MemoryStore().receipts
    log = ReceiptLog(LostAcks(inner, 1))
    r = await log.append({"kind": "checkpoint"})
    assert r["id"].startswith("rcp_")
    assert [e["id"] for e in await entries(inner)] == [r["id"]]


async def test_a_write_that_never_landed_is_retried_with_the_same_id() -> None:
    inner = hitl.MemoryStore().receipts
    log = ReceiptLog(LostAcks(inner, 0, 1), sleep=no_sleep)
    r = await log.append({"kind": "checkpoint"}, attempts=2)
    assert [e["id"] for e in await entries(inner)] == [r["id"]]
    down = ReceiptLog(LostAcks(inner, 0, 5), sleep=no_sleep)
    with pytest.raises(ConnectionError, match="connection refused"):
        await down.append({"kind": "checkpoint"}, attempts=2)


async def test_contention_is_not_retried_as_a_store_error() -> None:
    from viewportai.hitl import Conflict

    class Busy(LostAcks):
        async def append(self, receipt: Receipt, expected_head: str | None) -> Any:
            self.appends += 1
            return Conflict(None)

    busy = Busy(hitl.MemoryStore().receipts, 0)
    with pytest.raises(hitl.HitlError) as e:
        await ReceiptLog(busy, sleep=no_sleep).append({"kind": "checkpoint"}, attempts=3)
    assert e.value.code == "hitl.receipt_contention"
    assert busy.appends == 25


async def test_the_gate_writes_one_executed_receipt_when_acks_are_lost() -> None:
    clock = FakeClock(T0)
    store = hitl.MemoryStore()
    inner = store.receipts
    state = {"armed": False, "lost": 0}

    class Flaky(LostAcks):
        async def append(self, receipt: Receipt, expected_head: str | None) -> Any:
            out = await self.inner.append(receipt, expected_head)
            if state["armed"] and receipt["kind"] == "executed" and state["lost"] < 2:
                state["lost"] += 1
                raise ConnectionError("ack lost")
            return out

    errors: list[hitl.HitlError] = []
    gate = hitl.Gate(POLICY, clock=clock, store=store, receipts=Flaky(inner, 0), on_error=errors.append)
    auth = await gate.authorize(refund(5))
    state["armed"] = True
    await auth.succeeded()
    got = await entries(inner)
    assert len([e for e in got if e["kind"] == "executed"]) == 1
    assert (await verify_receipts(got)).ok
    assert errors == []
