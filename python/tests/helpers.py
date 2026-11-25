from __future__ import annotations

from typing import TYPE_CHECKING, Any

from viewportai.core.testing import FakeClock

from viewportai import hitl

if TYPE_CHECKING:
    from viewportai.hitl import ApprovalRequest

T0 = "2026-11-25T10:00:00.000Z"


class Inbox:
    """A test channel that records deliveries and updates; answers arrive through ``gate.respond``."""

    def __init__(self, name: str = "inbox") -> None:
        self._name = name
        self.requests: list[ApprovalRequest] = []
        self.updates: list[hitl.Approval] = []
        self.fail = False

    @property
    def name(self) -> str:
        return self._name

    async def deliver(self, request: ApprovalRequest) -> str | None:
        if self.fail:
            raise RuntimeError("inbox is down")
        self.requests.append(request)
        return f"ref-{len(self.requests)}"

    async def update(self, approval: hitl.Approval, deliveries: Any) -> None:
        self.updates.append(approval)


def gate_with(policy: object, **options: Any) -> tuple[hitl.Gate, FakeClock]:
    clock = options.pop("clock", None) or FakeClock(T0)
    return hitl.Gate(policy, clock=clock, **options), clock  # type: ignore[arg-type]


REFUNDS: dict[str, Any] = {
    "approvers": {"finance": {"channel": "inbox", "members": ["inbox:dana", "inbox:bob"]}},
    "rules": {
        "refunds": {"allow": "issue_refund"},
        "large-refunds": {
            "ask": "issue_refund",
            "when": {"args": {"amount": {"gt": 50}}},
            "approver": "finance",
            "reason": "Refunds over $50 need finance sign-off",
        },
    },
}
