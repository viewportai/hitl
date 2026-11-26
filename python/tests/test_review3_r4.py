"""Review round 3, R4: lost invariant history fails closed (hitl.history_unavailable) until an operator clears it
(repro c6)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from viewportai.core.testing import FakeClock

from viewportai import hitl
from viewportai.hitl.sqlite import SqliteStore

from .helpers import T0

if TYPE_CHECKING:
    from pathlib import Path

POLICY: dict[str, Any] = {
    "rules": {"sends": {"allow": "send"}},
    "invariants": [
        {"name": "once per customer", "each": {"tool": "send"}, "not_after": {"tool": "send"}, "same": "$.args.to"}
    ],
}


class Broken(SqliteStore):
    broken = True

    async def append_history(self, entry: Any, *, now: float, retention_ms: float | None, max_entries: int) -> None:
        if self.broken:
            raise OSError("disk full")
        await super().append_history(entry, now=now, retention_ms=retention_ms, max_entries=max_entries)


def _send(to: str, call: str, thread: str = "t1", tenant: str = "acme") -> dict[str, Any]:
    return {"tool": "send", "args": {"to": to}, "call_id": call, "tenant": tenant, "context": {"thread_id": thread}}


async def test_a_tainted_scope_denies_in_this_and_other_processes_until_an_operator_clears_it(tmp_path: Path) -> None:
    clock = FakeClock(T0)
    store = Broken(tmp_path / "r4.sqlite")
    errors: list[hitl.HitlError] = []
    gate = hitl.Gate(POLICY, store=store, clock=clock, receipts=True, on_error=errors.append)
    a = await gate.authorize(_send("x", "c1"))
    await a.succeeded()
    for _ in range(10):
        for _ in range(20):
            await asyncio.sleep(0)
        clock.advance(1000)
    await gate.idle()
    store.broken = False
    assert "hitl.history_lost" in [e.code for e in errors]
    # Without the lost event, "x" would look like a first send: it must not be allowed.
    again = await gate.authorize(_send("x", "c2"))
    assert (again.status, again.code) == ("denied", "hitl.history_unavailable")
    # Another process on the same store sees the taint too; another thread is unaffected.
    other = hitl.Gate(POLICY, store=hitl.sqlite(tmp_path / "r4.sqlite"), clock=clock)
    assert (await other.authorize(_send("y", "c3"))).code == "hitl.history_unavailable"
    assert (await other.authorize(_send("x", "c4", "t2"))).status == "allowed"
    await gate.clear_history_taint("acme|thread:t1", by="ops:dana")
    assert (await other.authorize(_send("z", "c5"))).status == "allowed"
    chain = [r async for r in store.receipts.read(chain="acme")]
    ops = [r for r in chain if r["kind"] == "operator_action"]
    assert ops and {k: ops[0][k] for k in ("action", "target", "by")} == {
        "action": "history.clear_taint",
        "target": "acme|thread:t1",
        "by": "ops:dana",
    }
    await store.close()
