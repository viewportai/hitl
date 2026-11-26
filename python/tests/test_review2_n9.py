"""Review round 2, N9: sweep never records a running (renewed) execution as unsettled."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from viewportai.core.testing import FakeClock

from viewportai import hitl

from .helpers import T0

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable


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


async def test_a_takeover_between_sweeps_select_and_settle_is_not_recorded_unsettled() -> None:
    """R7: sweep's settle re-checks the lease."""
    clock = FakeClock(T0)
    gate_store = _RacingStore()
    gate = hitl.Gate({"send": "allow"}, store=gate_store, clock=clock)
    action: dict[str, Any] = {"tool": "send", "args": {}, "call_id": "c1"}
    await gate.authorize(action, adapter="x")
    clock.advance(20 * 60_000)

    async def take_over() -> None:
        gate_store.winner = await gate.authorize(action, adapter="x")

    gate_store.on_due = take_over
    assert await gate.sweep() == 0
    winner = gate_store.winner
    assert winner is not None and winner.granted
    await winner.succeeded()
    assert winner.execution_key is not None
    got = await gate_store.get_execution(winner.execution_key)
    assert got is not None and got.ok is True


class _RacingStore(hitl.MemoryStore):
    """Runs a takeover right after sweep selects the due executions."""

    on_due: Callable[[], Awaitable[None]] | None = None
    winner: hitl.Authorization | None = None

    async def due_executions(self, before_iso: str, limit: int, *, now: float | None = None) -> list[hitl.Execution]:
        rows = await super().due_executions(before_iso, limit, now=now)
        if self.on_due is not None:
            hook, self.on_due = self.on_due, None
            await hook()
        return rows
