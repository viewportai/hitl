"""The 30-second quickstart: a policy file, a gated function, two calls. Small refunds run; a large one asks you in the
terminal first. With no terminal to ask (CI, `make examples`), the ask fails closed: denied, `hitl.no_approver`."""

import sys

# region quickstart
from pathlib import Path

from viewportai import hitl

gate = hitl.Gate(Path(__file__).parent / "policies" / "refunds.yaml")


@gate
def issue_refund(order_id: str, amount: float) -> str:
    return f"Refunded ${amount:g} on {order_id}"


print(issue_refund("A-1001", 20))  # policy allows it: runs now

try:
    print(issue_refund("A-1002", 900))  # asks you in the terminal first
except hitl.ActionDenied as denied:
    print(denied.status, denied.message)  # your "no", or no terminal to ask: denied
# endregion

if not sys.stdin.isatty():
    # No terminal and no channel: the same call is denied with hitl.no_approver, every time.
    try:
        issue_refund("A-1002", 900)
        raise AssertionError("an ask with no approver must be denied")
    except hitl.ActionDenied as again:
        assert again.status == "denied"
        assert again.authorization.code == "hitl.no_approver"

assert issue_refund("A-1001", 20) == "Refunded $20 on A-1001"

# A negative amount never runs, with or without a person.
try:
    issue_refund("A-1003", -900)
    raise AssertionError("a negative refund must be denied")
except hitl.ActionDenied as negative:
    assert negative.authorization.decision.rules == ("negative-refunds",)

# region test
with hitl.testing.fake_approvals(answer="approve") as approvals:
    assert issue_refund("A-1002", 900) == "Refunded $900 on A-1002"
    assert approvals.asked("issue_refund", args={"amount": {"gt": 50}})
# endregion

print("quickstart: ok")
