"""Review round 2, N2: leases are renewed while the effect runs; settle of a leased key is owner-bound (repro b1)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from viewportai.core import ToolContext, tool
from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl

from .helpers import T0, Inbox

POLICY: dict[str, Any] = {
    "approvers": {"finance": {"channel": "inbox"}},
    "rules": {"r": {"ask": "issue_refund", "approver": "finance"}},
}


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
async def test_a_replay_during_a_long_effect_is_refused_and_the_refund_runs_once(kind: str, tmp_path: Any) -> None:
    clock = FakeClock(T0)
    store: hitl.HitlStore = hitl.MemoryStore() if kind == "memory" else hitl.sqlite(tmp_path / "n2.sqlite")
    gate = hitl.Gate(POLICY, store=store, clock=clock, ids=SequentialIds(), channels=[Inbox()])
    refunds = [0]
    release = asyncio.Event()

    @tool
    async def issue_refund(amount: int) -> str:
        """Refund."""
        refunds[0] += 1
        await release.wait()
        return "ok"

    wrapped = gate.wrap(issue_refund)
    ctx = ToolContext(call_id="call_1", attributes={"hitl": {"adapter": "x", "scope": "conv-1"}})
    p = await gate.authorize(
        {"tool": "issue_refund", "args": {"amount": 900}, "call_id": "call_1"},
        wait=False,
        adapter="x",
        scope="conv-1",
        consume=False,
    )
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    first = asyncio.ensure_future(wrapped.execute({"amount": 900}, ctx))
    # Ten minutes pass while the effect runs: the wrapper renews the lease every execution_lease / 3.
    for _ in range(6):
        for _ in range(50):
            await asyncio.sleep(0)
        await asyncio.sleep(0.002)
        clock.advance(100_000)
    for _ in range(50):
        await asyncio.sleep(0)
    with pytest.raises(hitl.ActionDenied, match="already executing"):
        await wrapped.execute({"amount": 900}, ctx)
    release.set()
    assert await first == "ok"
    assert refunds[0] == 1
    with pytest.raises(hitl.ActionDenied, match="already used"):
        await wrapped.execute({"amount": 900}, ctx)
    await gate.idle()
    await store.close()


async def test_after_a_takeover_the_stale_owners_settle_is_refused_and_the_winner_settles() -> None:
    clock = FakeClock(T0)
    errors: list[hitl.HitlError] = []
    store = hitl.MemoryStore()
    gate = hitl.Gate({"send": "allow"}, store=store, clock=clock, on_error=errors.append)
    action: dict[str, Any] = {"tool": "send", "args": {}, "call_id": "c1"}
    stale = await gate.authorize(action, adapter="x")
    clock.advance(5 * 60_000)
    winner = await gate.authorize(action, adapter="x")
    assert winner.granted
    assert await stale.renew() is False
    await stale.failed(RuntimeError("timeout"))
    assert [e.code for e in errors] == ["hitl.execution_lost"]
    await winner.succeeded()
    key = winner.execution_key
    assert key is not None
    got = await store.get_execution(key)
    assert got is not None and got.ok is True
    assert (await gate.settle(key, ok=False)).changed is False
    third = await gate.authorize({**action, "call_id": "c2"}, adapter="x")
    assert third.execution_key is not None
    r = await gate.settle(third.execution_key, ok=True)
    assert (r.changed, r.reason) == (False, "hitl.execution_lost")
    assert await third.renew() is True
    assert await gate.renew(third.execution_key, owner="own_nobody") is False
    assert gate.sync.renew(third.execution_key, owner="own_nobody") is False


async def test_host_keys_are_not_leased() -> None:
    gate = hitl.Gate({"send": "allow"}, ids=SequentialIds())
    a = await gate.authorize({"tool": "send", "call_id": "c1"}, execution_key="wf:1")
    assert await a.renew() is False
    a.keep_alive()()  # a no-op
    assert (await gate.settle("wf:1", ok=True)).changed is True
