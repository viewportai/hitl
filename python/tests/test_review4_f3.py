"""Review round 4, F3: write-ahead invariant history; taint writes retried until they land (repro d2)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl

from .helpers import T0


class Outage(hitl.MemoryStore):
    down = False

    async def append_history(self, entry: Any, *, now: float, retention_ms: float | None, max_entries: int) -> None:
        if self.down:
            raise OSError("db down")
        await super().append_history(entry, now=now, retention_ms=retention_ms, max_entries=max_entries)

    async def update_history(self, entry_id: str, event: dict[str, Any]) -> bool:
        if self.down:
            raise OSError("db down")
        return await super().update_history(entry_id, event)

    async def taint(self, scope: str, reason: str) -> None:
        if self.down:
            raise OSError("db down")
        await super().taint(scope, reason)


POLICY: dict[str, Any] = {
    "rules": {"a": {"allow": ["record_optout", "send_sms"]}},
    "invariants": [
        {
            "name": "no sms after opt-out",
            "each": {"tool": "send_sms"},
            "not_after": {"tool": "record_optout"},
            "same": {"$.args.customer": "$.args.customer"},
        },
        {
            "name": "welcome first",
            "each": {"tool": "send_promo"},
            "after": {"tool": "send_welcome"},
            "same": "$.args.customer",
        },
    ],
}
CTX: dict[str, Any] = {"context": {"thread_id": "t1"}}


def _call(tool: str, customer: str, call_id: str) -> dict[str, Any]:
    return {"tool": tool, "args": {"customer": customer}, "call_id": call_id, **CTX}


async def _settle(clock: FakeClock, gate: hitl.Gate, steps: int = 20, ms: float = 30_000) -> None:
    for _ in range(steps):
        clock.advance(ms)
        await asyncio.sleep(0.002)
    await gate.idle()


async def test_an_outage_during_the_effect_leaves_the_opt_out_pending_which_blocks_the_sms_everywhere() -> None:
    store = Outage()
    clock = FakeClock(T0)
    g1 = hitl.Gate(POLICY, store=store, clock=clock, ids=SequentialIds())
    o = await g1.authorize(_call("record_optout", "c1", "o1"))
    store.down = True  # the outage starts while the effect runs
    await o.succeeded()
    await _settle(clock, g1)
    store.down = False
    g2 = hitl.Gate(POLICY, store=store, clock=clock)
    assert (await g1.authorize(_call("send_sms", "c1", "s1"))).status == "denied"
    assert (await g2.authorize(_call("send_sms", "c1", "s2"))).status == "denied"
    assert (await g2.authorize(_call("send_sms", "c2", "s3"))).status == "allowed"
    [entry, *_] = await store.read_history("-|thread:t1")
    assert entry.event["tool_name"] == "record_optout" and entry.event["pending"] is True


async def test_a_settled_entry_is_finalized_in_place_and_a_pending_one_never_satisfies_after() -> None:
    store = Outage()
    clock = FakeClock(T0)
    gate = hitl.Gate({**POLICY, "rules": {"a": {"allow": ["send_welcome", "send_promo"]}}}, store=store, clock=clock)
    w = await gate.authorize(_call("send_welcome", "c1", "w1"))
    # Still running: the promo must wait.
    assert (await gate.authorize(_call("send_promo", "c1", "p1"))).status == "denied"
    await w.succeeded()
    history = await store.read_history("-|thread:t1")
    assert len(history) == 1
    assert history[0].event["tool_name"] == "send_welcome" and history[0].event["ok"] is True
    assert "pending" not in history[0].event
    assert (await gate.authorize(_call("send_promo", "c1", "p2"))).status == "allowed"


async def test_when_even_the_write_ahead_entry_fails_the_taint_lands_once_the_outage_ends() -> None:
    store = Outage()
    clock = FakeClock(T0)
    g1 = hitl.Gate(POLICY, store=store, clock=clock)
    store.down = True
    o = await g1.authorize(_call("record_optout", "c1", "o1"))
    await o.succeeded()
    # A long outage: the history append's retries run out (hitl.history_lost) and the first taint writes fail.
    for _ in range(40):
        clock.advance(1000)
        await asyncio.sleep(0.002)
    assert await store.tainted_scopes(["-|thread:t1"]) == []
    store.down = False
    await _settle(clock, g1)
    assert await store.tainted_scopes(["-|thread:t1"]) == ["-|thread:t1"]
    g2 = hitl.Gate(POLICY, store=store, clock=clock)
    assert (await g2.authorize(_call("send_sms", "c9", "s1"))).code == "hitl.history_unavailable"


async def test_clear_pending_history_finalizes_a_stuck_entry_as_abandoned_and_records_the_operator_action() -> None:
    """Review round 5: the operator remedy for pending history."""
    store = Outage()
    clock = FakeClock(T0)
    gate = hitl.Gate(POLICY, store=store, clock=clock, receipts=True)
    o = await gate.authorize(_call("record_optout", "c1", "o1"))
    store.down = True
    await o.succeeded()
    await _settle(clock, gate)
    store.down = False
    key = o.execution_key
    assert key is not None
    assert await gate.clear_pending_history(key, by="ops:dana") == 1
    [entry, *_] = await store.read_history("-|thread:t1")
    assert entry.event["ok"] is False and entry.event["abandoned"] is True
    assert "pending" not in entry.event
    assert await gate.clear_pending_history(key, by="ops:dana") == 0
    with pytest.raises(hitl.HitlError) as err:
        await gate.clear_pending_history("nope", by="x")
    assert err.value.code == "hitl.unknown_execution"
    assert await gate.clear_pending_history("orphan", by="x", scopes=["-|thread:t1"]) == 0
    kinds = [f"{r['kind']}:{r.get('action', '')}" async for r in store.receipts.read()]
    assert "operator_action:history.clear_pending" in kinds


async def test_clear_pending_history_refuses_scopes_outside_the_callers_tenant() -> None:
    """Round 6 low: explicit scopes carry the tenant prefix; the receipt goes to the execution's tenant chain."""
    store = Outage()
    gate = hitl.Gate(POLICY, store=store, clock=FakeClock(T0), receipts=True)
    for scopes in (["acme|thread:t1"], ["-|thread:t1", "acme|thread:t1"], ["-|x|thread:t1"]):
        with pytest.raises(hitl.HitlError) as err:
            await gate.clear_pending_history("orphan", by="x", scopes=scopes)
        assert err.value.code == "hitl.tenant_mismatch"
    with pytest.raises(hitl.HitlError) as other:
        await gate.clear_pending_history("orphan", by="x", tenant="acme", scopes=["-|thread:t1"])
    assert other.value.code == "hitl.tenant_mismatch"
    assert await gate.clear_pending_history("orphan", by="x", tenant="acme", scopes=["acme|thread:t1"]) == 0
    assert store.receipts is not None
    tenants = [r.get("tenant") async for r in store.receipts.read(chain="acme")]
    assert "acme" in tenants
