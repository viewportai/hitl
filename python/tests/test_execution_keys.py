"""One approval, one execution under a derived key (leases), host keys re-entrant, tenant-scoped keys."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl

from .helpers import T0, Inbox

POLICY: dict[str, Any] = {
    "approvers": {"finance": {"channel": "inbox"}},
    "rules": {"r": {"ask": "issue_refund", "approver": "finance"}},
}
ACTION: dict[str, Any] = {"tool": "issue_refund", "args": {"amount": 900}, "call_id": "call_1"}


async def _approved(store: hitl.HitlStore | None = None) -> tuple[hitl.Gate, FakeClock]:
    clock = FakeClock(T0)
    gate = hitl.Gate(POLICY, store=store or hitl.MemoryStore(), clock=clock, ids=SequentialIds(), channels=[Inbox()])
    p = await gate.authorize(ACTION, wait=False, adapter="x", consume=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    return gate, clock


async def test_five_parallel_redeems_grant_exactly_once() -> None:
    gate, _ = await _approved()
    all_ = await asyncio.gather(*(gate.redeem(ACTION, adapter="x") for _ in range(5)))
    assert len([a for a in all_ if a.granted]) == 1
    refused = [(a.code, a.retryable) for a in all_ if not a.granted]
    assert refused == [("hitl.execution_in_progress", True)] * 4


async def test_after_the_lease_exactly_one_takeover_wins(tmp_path: Any) -> None:
    for store in (hitl.MemoryStore(), hitl.sqlite(tmp_path / "c1.sqlite")):
        gate, clock = await _approved(store)
        first = await gate.redeem(ACTION, adapter="x")
        assert first.granted
        clock.advance(5 * 60_000)
        takeovers = await asyncio.gather(*(gate.redeem(ACTION, adapter="x") for _ in range(4)))
        winners = [a for a in takeovers if a.granted]
        assert len(winners) == 1
        await winners[0].succeeded()
        assert (await gate.redeem(ACTION, adapter="x")).code == "hitl.already_used"


async def test_a_host_passed_execution_key_stays_reentrant() -> None:
    gate, _ = await _approved()
    a = await gate.redeem(ACTION, adapter="x", execution_key="wf:1")
    b = await gate.redeem(ACTION, adapter="x", execution_key="wf:1")
    assert (a.granted, b.granted) == (True, True)
    assert b.execution_key == "wf:1"


async def test_execution_keys_are_tenant_scoped() -> None:
    gate = hitl.Gate({"x": "allow"}, ids=SequentialIds())
    a = await gate.authorize({"tool": "x", "tenant": "acme"}, execution_key="k1")
    for tenant in ("beta", None):
        with pytest.raises(hitl.HitlError) as e:
            await gate.settle("k1", ok=True, tenant=tenant)
        assert e.value.code == "hitl.unknown_execution"
    # The same key in another tenant is that tenant's own execution, never a collision.
    other = await gate.authorize({"tool": "x", "tenant": "beta"}, execution_key="k1")
    assert other.status == "allowed"
    assert other.execution_key == "k1"
    await a.succeeded()
    assert (await gate.settle("k1", ok=True, tenant="acme")).changed is False
    assert (await gate.settle("k1", ok=True, tenant="beta")).changed is True
    for tenant in ("acme", "beta"):
        found = await gate.execution("k1", tenant=tenant)
        assert found is not None and found.key == "k1" and found.action.tenant == tenant
