"""Who may answer is your app's decision. The policy names a permission (`members: { permission }`), and the gate asks
your reviewer for each answer. HITL keeps its own checks first: nobody approves an action taken on their own behalf.
A reviewer that fails rejects the answer. The approval shows up in the agent's trace as a `pending` event and then a
terminal one, linked by approval_id."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from viewportai.core import trace

from viewportai import hitl
from viewportai.hitl.testing import FakeClock

POLICY = Path(__file__).parent / "policies" / "refunds.yaml"


class Desk:
    name = "desk"

    def __init__(self) -> None:
        self.requests: list[hitl.ApprovalRequest] = []

    async def deliver(self, request: hitl.ApprovalRequest) -> None:
        self.requests.append(request)


desk = Desk()

# region reviewer
# Your directory: who holds which permission. Reviewers answer through the desk channel as `desk:<user>`.
PERMISSIONS = {"desk:dana": {"refunds.approve"}, "desk:omar": set[str](), "desk:sam": {"refunds.approve"}}


async def reviewer(approver: hitl.ApproverRef, identity: str, approval: hitl.Approval) -> bool:
    if identity == "desk:ghost":
        raise ConnectionError("directory unavailable")  # fails closed: the answer is rejected
    return approver.permission in PERMISSIONS.get(identity, set())


gate = hitl.Gate(
    POLICY,
    channels=[desk],
    reviewer=reviewer,
    identities={"desk:sam": "person:sam", "user:sam": "person:sam"},  # one person, two ids
    clock=FakeClock("2026-11-25T10:00:00Z"),
)
# endregion


async def main() -> None:
    # region answers
    action = {
        "tool": "issue_refund",
        "args": {"order_id": "A-1002", "amount": 900},
        "call_id": "call_1",
        "actor": {"id": "user:sam"},  # the agent acts for Sam
    }
    async with trace() as t:
        pending = await gate.authorize(action, wait=False)
        assert pending.approval is not None
        approval_id = pending.approval.id

        results = [
            await gate.respond(approval_id, hitl.approve(by="desk:omar")),  # no permission
            await gate.respond(approval_id, hitl.approve(by="desk:ghost")),  # the reviewer raises
            await gate.respond(approval_id, hitl.approve(by="desk:sam")),  # has it, but it is Sam's own refund
            await gate.respond(approval_id, hitl.approve(by="desk:dana")),  # has the permission
        ]
        assert [f"{r.status} {r.code}" if r.code else r.status for r in results] == [
            "rejected hitl.not_a_member",
            "rejected hitl.not_a_member",
            "rejected hitl.self_approval",
            "accepted",
        ]

        run = await gate.authorize(action, wait=False)  # "approved"
        await run.succeeded()
    # endregion

    # region events
    approvals: list[Any] = [e for e in t.events if e.type == "approval"]
    one_id = len({e.approval_id for e in approvals}) == 1
    print(f"approval events: {[e.status for e in approvals]}, one approval_id: {one_id}")
    # approval events: ['pending', 'approved'], one approval_id: True
    # endregion
    assert [e.status for e in approvals] == ["pending", "approved"]
    assert approvals[0].approval_id == approvals[1].approval_id
    assert all(e.decision == "ask" for e in approvals)
    assert len(desk.requests) == 1

    # region no-reviewer
    # A permission with no reviewer configured is refused when the gate is built, never allowed at runtime.
    try:
        hitl.Gate(POLICY, channels=[desk])
        raise AssertionError("a permission without a reviewer must not load")
    except hitl.PolicyError as e:
        print(f"permission without a reviewer: {e.code}")  # permission without a reviewer: hitl.policy_invalid
    # endregion

    print("rbac-reviewer: ok")


asyncio.run(main())
