"""Review round 2, N9: sweep never records a running (renewed) execution as unsettled."""

from __future__ import annotations

from viewportai.core.testing import FakeClock

from viewportai import hitl

from .helpers import T0


async def test_a_derived_key_that_keeps_renewing_is_not_swept_and_is_once_its_lease_lapses() -> None:
    clock = FakeClock(T0)
    store = hitl.MemoryStore()
    gate = hitl.Gate({"send": "allow"}, store=store, clock=clock)
    auth = await gate.authorize({"tool": "send", "args": {}, "call_id": "c1"}, adapter="x")
    for _ in range(6):
        clock.advance(4 * 60_000)
        assert await auth.renew() is True
    # 24 minutes after consume, past the 15 minute reservation TTL, but the lease is live.
    assert await gate.sweep() == 0
    clock.advance(6 * 60_000)
    assert await gate.sweep() == 1
    assert auth.execution_key is not None
    got = await store.get_execution(auth.execution_key)
    assert got is not None and got.error_type == "hitl.unsettled"
