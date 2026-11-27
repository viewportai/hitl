"""Invariants are rules over the whole conversation, not one call: "one charge per booking" and "no text message
without consent". The gate enforces them before each side effect, from the history of what actually ran."""

from __future__ import annotations

import asyncio
from itertools import count
from pathlib import Path
from typing import TYPE_CHECKING, Any

from viewportai.core import ToolContext

from viewportai import hitl
from viewportai.hitl.testing import FakeClock

if TYPE_CHECKING:
    from collections.abc import Awaitable

POLICY = Path(__file__).parent / "policies" / "booking.yaml"

class Desk:
    name = "desk"

    def __init__(self) -> None:
        self.requests: list[hitl.ApprovalRequest] = []

    async def deliver(self, request: hitl.ApprovalRequest) -> None:
        self.requests.append(request)


desk = Desk()

# region tools
gate = hitl.Gate(POLICY, channels=[desk], clock=FakeClock("2026-11-25T10:00:00Z"))


@gate
async def charge_card(booking_id: str, amount: float) -> str:
    return f"Charged ${amount:g} for {booking_id}"


@gate
async def record_consent(customer_id: str) -> str:
    return f"Consent recorded for {customer_id}"


@gate
async def send_sms(customer_id: str, text: str) -> str:
    return f"Texted {customer_id}"


# Adapters pass the framework's call id and thread; invariants are scoped to the thread by default.
calls = count(1)


def turn() -> ToolContext:
    thread = {"hitl": {"context": {"thread_id": "booking-chat-42"}}}
    return ToolContext(call_id=f"call_{next(calls)}", attributes=thread)
# endregion


async def refusal(call: Awaitable[Any]) -> hitl.ActionDenied:
    try:
        await call
    except hitl.ActionDenied as e:
        return e
    raise AssertionError("expected the gate to refuse")


async def main() -> None:
    # region consent
    early = await refusal(send_sms.tool.execute({"customer_id": "C-1", "text": "Your table is booked"}, turn()))
    print(f"text before consent: {early.message}")
    # text before consent: Invariant "no sms without consent" would be violated: no matching earlier event

    await record_consent.tool.execute({"customer_id": "C-1"}, turn())
    await send_sms.tool.execute({"customer_id": "C-1", "text": "Your table is booked"}, turn())  # now it runs

    other = await refusal(send_sms.tool.execute({"customer_id": "C-2", "text": "Hi"}, turn()))  # consent was for C-1
    # endregion
    assert early.authorization.decision.rules[0] == "invariant:no sms without consent"
    assert other.authorization.decision.rules[0] == "invariant:no sms without consent"

    # region charge
    await charge_card.tool.execute({"booking_id": "B-9", "amount": 120}, turn())
    twice = await refusal(charge_card.tool.execute({"booking_id": "B-9", "amount": 120}, turn()))  # a retry
    await charge_card.tool.execute({"booking_id": "B-10", "amount": 80}, turn())  # another booking is fine
    # endregion
    assert twice.authorization.decision.rules == ("invariant:one charge per booking",)

    # region correlation
    # `same: $.call_id`: an approval covers exactly the call it was given for.
    def refund(call_id: str) -> dict[str, Any]:
        return {
            "tool": "refund_booking",
            "args": {"booking_id": "B-9"},
            "call_id": call_id,
            "context": {"thread_id": "booking-chat-42"},
        }

    first = await gate.authorize(refund("call_r1"), wait=False)  # "pending": no approval for call_r1 yet
    assert first.approval is not None
    await gate.respond(first.approval.id, hitl.approve(by="desk:dana"))
    ran = await gate.authorize(refund("call_r1"), wait=False)  # "approved": the approval is for this call
    await ran.succeeded()

    second = await gate.authorize(refund("call_r2"), wait=False)  # a second refund call
    print(f"refund call_r1: {first.status}, then {ran.status}; refund call_r2: {second.status}")
    # refund call_r1: pending, then approved; refund call_r2: pending
    # endregion
    assert (first.status, ran.status, second.status) == ("pending", "approved", "pending")
    assert second.decision.rules == ("invariant:every refund approved by a person",)
    assert len(desk.requests) == 2, "each refund call gets its own request"

    # A policy explains itself: the same trace `viewport-hitl explain` prints.
    decision = await gate.evaluate(
        {
            "tool": "charge_card",
            "args": {"booking_id": "B-9", "amount": 1},
            "call_id": "call_x",
            "context": {"thread_id": "booking-chat-42"},
        }
    )
    assert decision.effect == "deny"
    assert "invariant:one charge per booking" in decision.explain()

    # Another conversation has its own history.
    other_chat = ToolContext(call_id="call_y", attributes={"hitl": {"context": {"thread_id": "other-chat"}}})
    assert await record_consent.tool.execute({"customer_id": "C-1"}, other_chat) == "Consent recorded for C-1"

    print("invariants: ok")


asyncio.run(main())
