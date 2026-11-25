from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from viewportai import hitl

if TYPE_CHECKING:
    from viewportai.hitl.testing import FakeApprovals

POLICY = {
    "rules": {
        "refunds": {"allow": "issue_refund"},
        "large-refunds": {
            "ask": "issue_refund",
            "when": {"args": {"amount": {"gt": 50}}},
            "reason": "Refunds over $50 need a human",
        },
    }
}

gate = hitl.Gate(POLICY)


@gate
def issue_refund(order_id: str, amount: float) -> str:
    return f"Refunded ${amount:g} on {order_id}"


@gate(name="issue_refund")
async def issue_refund_async(order_id: str, amount: float) -> str:
    return f"Refunded ${amount:g} on {order_id}"


def test_large_refund_needs_finance(approvals: FakeApprovals) -> None:
    approvals.answer("approve")
    assert issue_refund("A-1002", 900) == "Refunded $900 on A-1002"
    assert approvals.asked("issue_refund", args={"amount": {"gt": 50}})
    assert approvals.last is not None
    assert approvals.last.rules == ("large-refunds",)


def test_small_refund_never_asks(approvals: FakeApprovals) -> None:
    assert issue_refund("A-1001", 20) == "Refunded $20 on A-1001"
    assert approvals.allowed("issue_refund")
    assert not approvals.asked()


def test_denied_raises(approvals: FakeApprovals) -> None:
    approvals.answer("deny")
    with pytest.raises(hitl.ActionDenied) as err:
        issue_refund("A-1002", 900)
    assert err.value.status == "denied"
    assert approvals.denied("issue_refund")


async def test_async_function(approvals: FakeApprovals) -> None:
    approvals.answer({"issue_refund": "deny"})
    assert await issue_refund_async("A-1", 10) == "Refunded $10 on A-1"
    with pytest.raises(hitl.ActionDenied):
        await issue_refund_async("A-2", 100)


def test_timeout_expires(approvals: FakeApprovals) -> None:
    approvals.answer("timeout")
    with pytest.raises(hitl.ActionDenied) as err:
        issue_refund("A-3", 100)
    assert err.value.status == "expired"


def test_failed_assert_reads_well(approvals: FakeApprovals) -> None:
    issue_refund("A-1", 10)
    r = approvals.asked("issue_refund")
    assert not r
    assert "issue_refund" in r.message
