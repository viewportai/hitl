"""A wire transfer waits up to 4 hours for treasury. Nobody answers, the approval expires and the transfer is refused.
The clock is a FakeClock: four hours pass in a few milliseconds, in wait mode and in suspend mode."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from viewportai import hitl
from viewportai.hitl.testing import FakeClock

if TYPE_CHECKING:
    from collections.abc import Callable

FOUR_HOURS = 4 * 60 * 60 * 1000


class Pager:
    name = "pager"

    def __init__(self) -> None:
        self.pages: list[hitl.ApprovalRequest] = []

    async def deliver(self, request: hitl.ApprovalRequest) -> None:
        self.pages.append(request)


pager = Pager()

# region gate
clock = FakeClock("2026-11-25T10:00:00Z")
gate = hitl.Gate(
    {
        "approvers": {"treasury": {"channel": "pager", "timeout": "4h"}},  # on_timeout defaults to deny
        "rules": {"wires": {"ask": "send_wire", "approver": "treasury", "reason": "Wires need treasury"}},
    },
    channels=[pager],
    clock=clock,
)


@gate
async def send_wire(to: str, amount: float) -> str:
    return f"Sent ${amount:g} to {to}"
# endregion


async def until(cond: Callable[[], bool]) -> None:
    for _ in range(1000):
        if cond():
            return
        await asyncio.sleep(0)
    raise AssertionError("condition never became true")


async def main() -> None:
    # region wait
    call = asyncio.create_task(send_wire("ACME-001", 25_000))  # waits on the clock, not on a timer
    await until(lambda: clock.pending > 0)  # the gate is asleep until the deadline
    clock.advance(FOUR_HOURS)

    try:
        await call
    except hitl.ActionDenied as refused:
        print(f"wire {refused.status}: {refused.message}")  # wire expired: The approval request expired
        assert refused.status == "expired"
    else:
        raise AssertionError("an expired approval must refuse the transfer")
    # endregion
    expired = await gate.get(pager.pages[0].approval_id)
    assert expired is not None
    assert expired.status == "expired"

    # region suspend
    action = {"tool": "send_wire", "args": {"to": "ACME-002", "amount": 9_000}, "call_id": "call_2"}
    auth = await gate.authorize(action, wait=False)  # returns "pending" at once
    assert auth.approval is not None
    approval_id = auth.approval.id

    clock.advance(FOUR_HOURS)  # nobody answered
    swept = await gate.sweep()  # optional: expiry is also applied lazily on every read

    late = await gate.respond(approval_id, hitl.approve(by="pager:kim"))  # too late: "conflict", already expired
    retry = await gate.authorize(action, wait=False)  # status "expired", never runs
    # endregion
    assert auth.status == "pending"
    assert swept == 1
    stored = await gate.get(approval_id)
    assert stored is not None
    assert stored.status == "expired"
    assert late.status == "conflict"
    assert retry.status == "expired"
    assert not retry.granted

    print("approval-expires: ok")


asyncio.run(main())
