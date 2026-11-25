"""Every timed wait goes through the injected clock (core's v1 ``Clock.sleep``), so a FakeClock fires approval expiry,
polling backoff, receipt retries and scorer timeouts without real waiting. Clocks without ``sleep`` (core before v1
lands it, or a minimal custom clock) fall back to a real ``asyncio.sleep``."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
from typing import TYPE_CHECKING, Any, Protocol, TypeVar, cast

if TYPE_CHECKING:
    from collections.abc import Awaitable

T = TypeVar("T")


class Clock(Protocol):
    """Anything with ``now()`` in epoch ms. Core's ``Clock`` adds ``sleep``; without it waits use real time."""

    def now(self) -> float: ...


async def sleep_on(clock: Clock, ms: float) -> None:
    """Wait ``ms`` milliseconds on ``clock``."""
    sleep: Any = getattr(clock, "sleep", None)
    if callable(sleep):
        out = sleep(max(0.0, ms))
        if inspect.isawaitable(out):
            await cast("Awaitable[object]", out)
        return
    await asyncio.sleep(max(0.0, ms) / 1000)


class ClockTimeout(Exception):
    """A wait on the clock ran out."""


async def within(clock: Clock, ms: float, work: Awaitable[T]) -> T:
    """``work``, or ``ClockTimeout`` once ``ms`` pass on ``clock``. The loser is cancelled."""
    task = asyncio.ensure_future(work)
    timer = asyncio.ensure_future(sleep_on(clock, ms))
    try:
        done, _ = await asyncio.wait({task, timer}, return_when=asyncio.FIRST_COMPLETED)
    except BaseException:
        await _drop(task, timer)
        raise
    if task in done:
        await _drop(timer)
        return task.result()
    await _drop(task)
    raise ClockTimeout


async def _drop(*futures: asyncio.Future[Any]) -> None:
    """Cancel and wait, so a fake clock's sleeper list is clean when this returns."""
    for f in futures:
        f.cancel()
    for f in futures:
        with contextlib.suppress(BaseException):
            await f


__all__ = ["ClockTimeout", "sleep_on", "within"]
