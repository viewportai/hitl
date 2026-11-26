"""Review H1: a grant never escalates across rules or approvers (repro a1); rule ``grants: false``."""

from __future__ import annotations

from typing import Any

import pytest

from viewportai import hitl

from .helpers import Inbox, gate_with

POLICY: dict[str, Any] = {
    "approvers": {"support": {"channel": "inbox"}, "finance": {"channel": "inbox", "quorum": 2}},
    "rules": {
        "refunds": {"ask": "issue_refund", "approver": "support"},
        "big-refunds": {"ask": "issue_refund", "approver": "finance", "when": {"args": {"amount": {"gt": 10000}}}},
        "wires": {"ask": "wire", "approver": "support", "grants": False},
    },
}
REMEMBER: dict[str, Any] = {"scope": "session", "match": "tool"}


def _refund(amount: int, call: str) -> dict[str, Any]:
    return {"tool": "issue_refund", "args": {"amount": amount}, "call_id": call, "context": {"session_id": "s1"}}


async def test_a_support_grant_does_not_allow_the_finance_quorum_refund() -> None:
    gate, _ = gate_with(POLICY, channels=[Inbox()])
    p = await gate.authorize(_refund(50, "c1"), wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:sam", remember=REMEMBER))
    assert (await gate.authorize(_refund(60, "c2"), wait=False)).status == "allowed"
    big = await gate.authorize(_refund(100_000, "c3"), wait=False)
    assert big.status == "pending" and big.approval is not None
    assert [r.approver for r in big.approval.requirements] == ["support", "finance"]
    [grant] = await gate.grants.list(_refund(60, "c4"))
    assert [(r.rule, r.approver) for r in grant.requirements or ()] == [("refunds", "support")]


async def test_a_rule_with_grants_false_is_never_remembered() -> None:
    gate, _ = gate_with(POLICY, channels=[Inbox()])
    action = {"tool": "wire", "args": {}, "call_id": "w1", "context": {"session_id": "s1"}}
    p = await gate.authorize(action, wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:sam", remember=REMEMBER))
    assert await gate.grants.list(action) == []
    assert (await gate.authorize({**action, "call_id": "w2"}, wait=False)).status == "pending"


def test_grants_must_be_a_boolean() -> None:
    with pytest.raises(hitl.PolicyError, match="true or false"):
        hitl.Policy.from_object({"rules": {"r": {"ask": "x", "grants": "sometimes"}}})
