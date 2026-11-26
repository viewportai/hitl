"""A sales lead edits a discount the agent proposed and says "always allow discounts in this thread". The edit is
re-checked by policy, the grant turns the next ask into an allow, and no grant can open a deny rule."""

from __future__ import annotations

import asyncio
from typing import Any

from viewportai import hitl
from viewportai.hitl.testing import FakeClock


class SalesInbox:
    name = "sales-inbox"

    def __init__(self) -> None:
        self.requests: list[hitl.ApprovalRequest] = []

    async def deliver(self, request: hitl.ApprovalRequest) -> None:
        self.requests.append(request)


inbox = SalesInbox()

# region policy
gate = hitl.Gate(
    {
        "approvers": {"sales": {"channel": "sales-inbox", "members": ["sales:ana"]}},
        "rules": {
            "discounts": {"allow": "apply_discount"},
            "big-discounts": {
                "ask": "apply_discount",
                "when": {"args": {"percent": {"gt": 10}}},
                "approver": "sales",
                "edits": True,  # approvers may change the args; policy re-checks them
                "reason": "Discounts over 10% need sales",
            },
            "no-deep-discounts": {
                "deny": "apply_discount",
                "when": {"args": {"percent": {"gt": 50}}},
                "reason": "Never more than 50% off",
            },
        },
    },
    channels=[inbox],
    clock=FakeClock("2026-11-25T10:00:00Z"),
)
# endregion

applied: list[Any] = []


async def apply_discount(args: Any) -> None:  # noqa: ANN401 - any JSON args
    applied.append(args)


def discount(percent: int, call_id: str, thread_id: str = "t-42") -> dict[str, Any]:
    return {
        "tool": "apply_discount",
        "args": {"order_id": "A-7", "percent": percent},
        "call_id": call_id,
        "context": {"thread_id": thread_id},
    }


async def main() -> None:
    # region edit
    first = await gate.authorize(discount(40, "call_1"), wait=False)  # "pending"
    ticket = inbox.requests[-1]

    await gate.respond(
        ticket.approval_id,
        hitl.approve(by="sales:ana", digest=ticket.digest, edited_args={"order_id": "A-7", "percent": 25}),
    )

    run = await gate.authorize(discount(40, "call_1"), wait=False)  # "approved"
    await apply_discount(run.args)  # {"order_id": "A-7", "percent": 25}: the edited args, never the proposed ones
    await run.succeeded()
    # endregion
    assert first.status == "pending"
    assert run.status == "approved"
    assert applied == [{"order_id": "A-7", "percent": 25}]

    # region remember
    second = await gate.authorize(discount(15, "call_2"), wait=False)  # "pending" again
    assert second.approval is not None
    await gate.respond(
        second.approval.id,
        hitl.approve(by="sales:ana", remember={"scope": "thread", "match": "tool"}),  # always allow in this thread
    )
    ran = await gate.authorize(discount(15, "call_2"), wait=False)  # granted: runs
    # endregion
    assert second.status == "pending"
    assert ran.granted
    assert len(inbox.requests) == 2

    # region grant
    nxt = await gate.authorize(discount(30, "call_3"), wait=False)
    print(nxt.status, nxt.decision.rules)  # allowed ('grant:grt_...',): nobody was asked

    deep = await gate.authorize(discount(60, "call_4"), wait=False)
    print(deep.status, deep.message)  # denied Never more than 50% off: a grant never opens a deny rule

    elsewhere = await gate.authorize(discount(30, "call_5", "t-99"), wait=False)
    print(elsewhere.status)  # pending: the grant covers thread t-42 only
    # endregion
    assert nxt.status == "allowed"
    assert nxt.decision.rules[0].startswith("grant:")
    assert (deep.status, deep.message) == ("denied", "Never more than 50% off")
    assert elsewhere.status == "pending"
    assert len(inbox.requests) == 3, "only the other thread reached sales again"

    # region edit-escapes
    third = await gate.authorize(discount(20, "call_6", "t-7"), wait=False)
    assert third.approval is not None
    result = await gate.respond(
        third.approval.id,
        hitl.approve(by="sales:ana", edited_args={"order_id": "A-7", "percent": 80}),  # an edit the policy denies
    )
    print(result.status, result.approval and result.approval.status)  # accepted denied: edits cannot escape policy
    # endregion
    assert result.status == "accepted"
    assert result.approval is not None
    assert result.approval.status == "denied"
    blocked = await gate.authorize(discount(20, "call_6", "t-7"), wait=False)
    assert not blocked.granted

    # region redeem
    # An execution wrapper (what adapters install) redeems right before the side effect. It never creates an approval.
    fourth = await gate.authorize(discount(30, "call_7", "t-8"), wait=False)  # "pending"
    assert fourth.approval is not None
    await gate.respond(fourth.approval.id, hitl.approve(by="sales:ana", edited_args={"order_id": "A-7", "percent": 20}))

    tampered = await gate.redeem(discount(45, "call_7", "t-8"))  # args changed after approval
    print(tampered.status, tampered.code)  # denied hitl.not_approved: refused, nobody notified

    redeemed = await gate.redeem(discount(30, "call_7", "t-8"))  # the call that was approved
    print(redeemed.status, redeemed.args)  # approved {'order_id': 'A-7', 'percent': 20}: the approver's edit
    # endregion
    assert (tampered.status, tampered.code) == ("denied", "hitl.not_approved")
    assert redeemed.status == "approved"
    assert redeemed.args == {"order_id": "A-7", "percent": 20}
    asked = len(inbox.requests)
    assert (await gate.redeem(discount(45, "call_8", "t-8"))).code == "hitl.not_approved"
    assert len(inbox.requests) == asked, "redeem never creates or delivers an approval"

    print("grants-and-edits: ok")


asyncio.run(main())
