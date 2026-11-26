"""Review round 2, N5: review assignment is a maximum matching, so an early review never blocks a complete one (b3)."""

from __future__ import annotations

from typing import Any

from viewportai import hitl

from .helpers import Inbox, gate_with


async def _status(gate: hitl.Gate, approval_id: str) -> str | None:
    got = await gate.get(approval_id)
    return got.status if got is not None else None


async def test_dana_then_ed_approves_ops_and_security() -> None:
    policy: dict[str, Any] = {
        "approvers": {
            "ops": {"channel": "inbox", "members": ["inbox:dana", "inbox:ed"]},
            "security": {"channel": "inbox", "members": ["inbox:dana"]},
        },
        "rules": {"r": {"ask": "deploy", "approver": ["ops", "security"]}},
    }
    gate, _ = gate_with(policy, channels=[Inbox()])
    p = await gate.authorize({"tool": "deploy", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    assert await _status(gate, p.approval.id) == "pending"
    await gate.respond(p.approval.id, hitl.approve(by="inbox:ed"))
    assert await _status(gate, p.approval.id) == "approved"


async def test_two_people_fill_a_quorum_two_requirement_and_a_third_covers_the_other() -> None:
    policy: dict[str, Any] = {
        "approvers": {
            "board": {"channel": "inbox", "members": ["inbox:a", "inbox:b", "inbox:c"], "quorum": 2},
            "legal": {"channel": "inbox", "members": ["inbox:a"]},
        },
        "rules": {"r": {"ask": "wire", "approver": ["board", "legal"]}},
    }
    gate, _ = gate_with(policy, channels=[Inbox()])
    p = await gate.authorize({"tool": "wire", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    for by in ("inbox:a", "inbox:b"):
        await gate.respond(p.approval.id, hitl.approve(by=by))
    assert await _status(gate, p.approval.id) == "pending"
    await gate.respond(p.approval.id, hitl.approve(by="inbox:c"))
    assert await _status(gate, p.approval.id) == "approved"
