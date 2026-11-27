"""Invariant history appends are retried with backoff on the clock; a final failure is reported as lost."""

from __future__ import annotations

import asyncio
from typing import Any

from viewportai.core.testing import FakeClock

from viewportai import hitl

from .helpers import T0


async def test_history_append_is_retried_then_reported_lost() -> None:
    clock = FakeClock(T0)
    failures = [10]

    class Flaky(hitl.MemoryStore):
        async def append_history(self, entry: Any, **o: Any) -> None:
            if failures[0] > 0:
                failures[0] -= 1
                raise OSError("disk full")
            await super().append_history(entry, **o)

    errors: list[hitl.HitlError] = []
    events: list[Any] = []
    gate = hitl.Gate(
        {
            "rules": {"sends": {"allow": "send"}},
            "invariants": [
                {"name": "once", "each": {"tool": "send"}, "not_after": {"tool": "send"}, "same": "$.args.to"}
            ],
        },
        store=Flaky(),
        clock=clock,
        context={"thread_id": "t"},
        on_error=errors.append,
        sink=events.append,
    )

    async def drive(n: int, step: float) -> None:
        for _ in range(n):
            for _ in range(20):
                await asyncio.sleep(0)
            clock.advance(step)

    a = await gate.authorize({"tool": "send", "args": {"to": "x"}, "call_id": "c1"})
    await a.succeeded()
    await drive(10, 1000)
    await gate.idle()
    assert "hitl.history_lost" in [e.code for e in errors]
    lost = next(e for e in errors if e.code == "hitl.history_lost")
    assert lost.details is not None and lost.details["tool"] == "send"
    types = [e.type if hasattr(e, "type") else e.get("type") for e in events]
    assert "hitl.history_lost" in types

    failures[0] = 1
    errors.clear()
    b = await gate.authorize({"tool": "send", "args": {"to": "y"}, "call_id": "c2"})
    await b.succeeded()
    await drive(1, 100)
    await gate.idle()
    assert errors == []
