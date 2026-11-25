# pyright: reportUnknownLambdaType=false
"""Multi-tenancy (CR-HITL-6, FOUNDATIONS 12.2): per-tenant policies, receipt chains, tenant-filtered reads."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import pytest
from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl

from .helpers import T0, Inbox

if TYPE_CHECKING:
    from viewportai.core import Event

POLICIES: dict[str, dict[str, Any]] = {
    "acme": {
        "approvers": {"finance": {"channel": "inbox", "members": ["inbox:dana"]}},
        "rules": {
            "refunds": {"allow": "issue_refund"},
            "large": {"ask": "issue_refund", "when": {"args": {"amount": {"gt": 50}}}, "approver": "finance"},
        },
    },
    "beta": {"rules": {"no-refunds": {"deny": "issue_refund", "reason": "Beta never refunds"}}},
}


def refund(tenant: str, amount: int, call: str = "c1") -> dict[str, Any]:
    return {"tool": "issue_refund", "args": {"amount": amount}, "call_id": call, "tenant": tenant}


class World:
    def __init__(self, store: hitl.HitlStore | None = None, **options: Any) -> None:
        self.inbox = Inbox()
        self.calls: list[str | None] = []
        self.events: list[Event] = []
        self.errors: list[hitl.HitlError] = []
        self.store = store or hitl.MemoryStore()

        def resolver(tenant: str | None) -> dict[str, Any]:
            self.calls.append(tenant)
            p = POLICIES.get(tenant) if tenant is not None else None
            if p is None:
                raise LookupError(f"no policy for {tenant}")
            return p

        opts: dict[str, Any] = {
            "store": self.store,
            "clock": FakeClock(T0),
            "ids": SequentialIds(),
            "channels": [self.inbox],
            "receipts": True,
            "sink": self.events.append,
            "on_error": self.errors.append,
            "policy_resolver": resolver,
            **options,
        }
        self.gate = hitl.Gate(**opts)


async def test_two_tenants_get_their_own_policies_and_membership() -> None:
    w = World()
    a = await w.gate.authorize(refund("acme", 900), wait=False)
    assert a.status == "pending"
    assert w.inbox.requests[0].tenant == "acme"
    b = await w.gate.authorize(refund("beta", 900))
    assert b.status == "denied" and b.decision.reason == "Beta never refunds"
    assert (await w.gate.authorize(refund("acme", 5))).status == "allowed"
    assert a.approval is not None
    assert (await w.gate.respond(a.approval.id, hitl.approve(by="inbox:eve"))).status == "rejected"
    assert (await w.gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))).status == "accepted"
    r = await w.gate.authorize(refund("acme", 900), wait=False)
    assert r.status == "approved"
    await r.succeeded()
    tenants = [e.model_dump().get("tenant") for e in w.events]
    assert "acme" in tenants and "beta" in tenants
    assert all(t in ("acme", "beta") for t in tenants)


async def test_parses_are_shared_by_content_never_keyed_by_tenant() -> None:
    shared = {"rules": {"all": {"allow": "*"}}}
    calls: list[str | None] = []

    def resolver(t: str | None) -> dict[str, Any]:
        calls.append(t)
        return dict(shared)

    w = World(policy_resolver=resolver)
    p1 = await w.gate.policy_for("one")
    p2 = await w.gate.policy_for("two")
    assert p1 is p2
    await w.gate.authorize(refund("one", 1))
    await w.gate.authorize({"tool": "issue_refund", "args": {}})
    assert calls == ["one", "two", "one", None]
    with pytest.raises(hitl.HitlError, match="policy_for"):
        _ = w.gate.policy
    assert w.gate.reload().rules == 0
    p3 = await w.gate.policy_for("one")
    assert p3 is not p1 and p3.digest == p1.digest
    assert w.gate.sync.policy_for("one").digest == p1.digest


async def test_the_resolver_may_return_a_policy_or_paths() -> None:
    policy = hitl.Policy.from_object({"rules": {"all": {"deny": "*"}}})
    w = World(policy_resolver=lambda t: policy if t == "p" else ["/no/such/policies"])
    assert (await w.gate.authorize(refund("p", 1))).status == "denied"
    assert await w.gate.policy_for("p") is policy
    assert (await w.gate.authorize(refund("q", 1))).code == "hitl.policy_unavailable"
    with pytest.raises(hitl.HitlError) as e:
        await w.gate.policy_for("q")
    assert e.value.code == "hitl.policy_unavailable"


async def test_a_failing_invalid_or_slow_resolver_denies_only_that_tenant() -> None:
    clock = FakeClock(T0)

    async def resolver(tenant: str | None) -> Any:
        if tenant == "slow":
            await asyncio.Event().wait()
        if tenant == "invalid":
            return {"rules": {"x": {"maybe": "y"}}}
        if tenant == "weird":
            return 42
        if tenant in POLICIES:
            return POLICIES[tenant]
        raise ConnectionError("down")

    w = World(clock=clock, policy_resolver_timeout_ms=1000, policy_resolver=resolver)
    for t in ("gone", "invalid", "weird"):
        r = await w.gate.authorize(refund(t, 900), wait=False)
        assert (r.status, r.code) == ("denied", "hitl.policy_unavailable")
    slow = asyncio.ensure_future(w.gate.authorize(refund("slow", 900), wait=False))
    for _ in range(50):
        if clock.pending:
            break
        await asyncio.sleep(0)
    clock.advance(1000)
    assert (await slow).code == "hitl.policy_unavailable"
    assert (await w.gate.evaluate(refund("gone", 1))).effect == "deny"
    assert [e.code for e in w.errors] == ["hitl.policy_unavailable"] * 5
    assert w.errors[0].details == {"tenant": "gone"}
    assert w.inbox.requests == []
    assert (await w.gate.authorize(refund("acme", 5))).status == "allowed"


async def test_a_respond_whose_tenant_policy_is_unavailable_is_rejected() -> None:
    up = [True]

    def resolver(t: str | None) -> dict[str, Any]:
        if not up[0]:
            raise ConnectionError("down")
        return POLICIES[str(t)]

    w = World(policy_resolver=resolver)
    a = await w.gate.authorize(refund("acme", 900), wait=False)
    assert a.approval is not None
    up[0] = False
    r = await w.gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
    assert (r.status, r.code) == ("rejected", "hitl.policy_unavailable")
    got = await w.gate.get(a.approval.id)
    assert got is not None and got.status == "pending"


def test_policy_and_policy_resolver_are_exclusive() -> None:
    with pytest.raises(hitl.HitlError, match="not both"):
        hitl.Gate({"rules": {}}, policy_resolver=lambda t: {})
    gate = hitl.Gate(policy_resolver=lambda t: {})
    assert "per tenant" in repr(gate)


async def test_request_renders_with_the_tenants_last_resolved_policy() -> None:
    w = World()
    a = await w.gate.authorize(refund("acme", 900), wait=False)
    assert a.approval is not None
    assert w.gate.request(a.approval, "finance").approver == "finance"
    assert hitl.Gate(policy_resolver=lambda t: {}).request(a.approval, "finance").approver == "finance"
