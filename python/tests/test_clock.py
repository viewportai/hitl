"""Every timed wait goes through the injected clock: a fake clock fires a 4h approval expiry without real waiting."""

from __future__ import annotations

import asyncio
import time

from viewportai.core.testing import FakeClock

from viewportai import hitl
from viewportai.hitl._clock import ClockTimeout, sleep_on, within

from .helpers import REFUNDS, T0, Inbox

ACTION = {"tool": "issue_refund", "args": {"order_id": "A-1", "amount": 900}, "call_id": "toolu_1"}


class SleepyClock(FakeClock):
    """Core's FakeClock: ``sleep`` resolves when ``advance`` reaches its due time."""

    def __init__(self, start: str = T0) -> None:
        super().__init__(start)


class WallClock:
    """A minimal clock without ``sleep``: waits fall back to real time."""

    def now(self) -> float:
        return time.time() * 1000


async def _until_waiting(clock: SleepyClock) -> None:
    for _ in range(1000):
        if clock.pending:
            return
        await asyncio.sleep(0)
    raise AssertionError("nobody is waiting on the clock")


async def test_four_hour_expiry_fires_on_a_fake_clock_without_real_waiting() -> None:
    policy = {**REFUNDS, "approvers": {"finance": {"channel": "inbox", "timeout": "4h"}}}
    clock = SleepyClock()
    gate = hitl.Gate(policy, clock=clock, channels=[Inbox()])
    started = time.monotonic()
    task = asyncio.ensure_future(gate.authorize(ACTION))
    await _until_waiting(clock)
    clock.advance(4 * 3_600_000)
    auth = await asyncio.wait_for(task, 2)
    assert auth.status == "expired" and not auth.granted
    assert time.monotonic() - started < 1, "no real waiting"


async def test_scorer_timeout_runs_on_the_clock() -> None:
    clock = SleepyClock()
    never = asyncio.Event()

    async def hangs(action: hitl.Action) -> int:
        await never.wait()
        return 0

    gate = hitl.Gate(
        {"risk": ["slow"], "rules": {"all": {"allow": "*"}, "risky": {"deny": "*", "when": {"risk": {"gte": 80}}}}},
        clock=clock,
        scorers={"slow": hangs},
        scorer_timeout_ms=60_000,
    )
    task = asyncio.ensure_future(gate.authorize({"tool": "x"}))
    await _until_waiting(clock)
    clock.advance(60_000)
    auth = await asyncio.wait_for(task, 2)
    assert auth.status == "denied" and auth.decision.risk == 100


async def test_a_hanging_approver_never_outlives_the_approval() -> None:
    clock = SleepyClock()
    never = asyncio.Event()

    async def stuck(request: hitl.ApprovalRequest) -> hitl.ReviewInput:
        await never.wait()
        return hitl.approve()

    gate = hitl.Gate(
        {"rules": {"x": {"ask": "x", "approver": "slow", "timeout": "4h"}}},
        clock=clock,
        approvers=[hitl.auto("slow", stuck)],
    )
    task = asyncio.ensure_future(gate.authorize({"tool": "x"}))
    await _until_waiting(clock)
    clock.advance(4 * 3_600_000)
    auth = await asyncio.wait_for(task, 2)
    assert auth.status == "expired"


async def test_clock_helpers_fall_back_to_real_time() -> None:
    await sleep_on(WallClock(), 1)
    assert await within(WallClock(), 1000, asyncio.sleep(0, result=7)) == 7
    try:
        await within(WallClock(), 1, asyncio.sleep(1))
    except ClockTimeout:
        pass
    else:
        raise AssertionError("expected ClockTimeout")
