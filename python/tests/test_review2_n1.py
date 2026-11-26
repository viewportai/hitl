"""Review round 2, N1: a remember covers only the rememberer's own quorum-1 requirement (repro b2)."""

from __future__ import annotations

from typing import Any

from viewportai import hitl

from .helpers import Inbox, gate_with

ACTOR = {"id": "user:42"}
REMEMBER: dict[str, Any] = {"scope": "actor", "match": "tool"}


async def test_support_remembers_finance_approves_the_next_finance_call_still_asks() -> None:
    gate, _ = gate_with(
        {
            "approvers": {
                "support": {"channel": "inbox", "members": ["inbox:sam"]},
                "finance": {"channel": "inbox", "members": ["inbox:fay"]},
            },
            "rules": {"big": {"ask": "issue_refund", "approver": ["support", "finance"]}},
        },
        channels=[Inbox()],
    )
    p = await gate.authorize(
        {"tool": "issue_refund", "args": {"amount": 6000}, "call_id": "c1", "actor": ACTOR}, wait=False
    )
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:sam", remember=REMEMBER))
    await gate.respond(p.approval.id, hitl.approve(by="inbox:fay"))
    [grant] = await gate.grants.list({"tool": "issue_refund", "actor": ACTOR})
    assert [r.to_json() for r in grant.requirements or ()] == [{"rule": "big", "approver": "support", "quorum": 1}]
    nxt = await gate.authorize(
        {"tool": "issue_refund", "args": {"amount": 900000}, "call_id": "c2", "actor": ACTOR}, wait=False
    )
    assert nxt.status == "pending"


async def test_a_quorum_2_remember_creates_no_grant() -> None:
    gate, _ = gate_with(
        {
            "approvers": {"board": {"channel": "inbox", "members": ["inbox:b1", "inbox:b2"], "quorum": 2}},
            "rules": {"w": {"ask": "wire", "approver": "board"}},
        },
        channels=[Inbox()],
    )
    p = await gate.authorize({"tool": "wire", "args": {"usd": 10}, "call_id": "c1", "actor": ACTOR}, wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:b1", remember=REMEMBER))
    await gate.respond(p.approval.id, hitl.approve(by="inbox:b2"))
    assert await gate.grants.list({"tool": "wire", "actor": ACTOR}) == []
    assert (await gate.authorize({"tool": "wire", "call_id": "c2", "actor": ACTOR}, wait=False)).status == "pending"


async def test_a_quorum_raised_after_the_grant_makes_it_stop_applying() -> None:
    def policy(q: int) -> dict[str, Any]:
        return {
            "approvers": {"board": {"channel": "inbox", "members": ["inbox:b1", "inbox:b2"], "quorum": q}},
            "rules": {"w": {"ask": "wire", "approver": "board"}},
        }

    store = hitl.MemoryStore()
    g1 = hitl.Gate(policy(1), store=store, channels=[Inbox()])
    p = await g1.authorize({"tool": "wire", "args": {"usd": 1}, "call_id": "c1", "actor": ACTOR}, wait=False)
    assert p.approval is not None
    await g1.respond(p.approval.id, hitl.approve(by="inbox:b1", remember=REMEMBER))
    assert (await g1.authorize({"tool": "wire", "call_id": "c2", "actor": ACTOR}, wait=False)).status == "allowed"
    g2 = hitl.Gate(policy(2), store=store, channels=[Inbox()])
    assert (await g2.authorize({"tool": "wire", "call_id": "c3", "actor": ACTOR}, wait=False)).status == "pending"
