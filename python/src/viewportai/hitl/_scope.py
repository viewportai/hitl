"""The context-local fake scope (DESIGN 11), the same pattern as core's ambient sink: a ``ContextVar``. Inside a scope
every ``Gate`` keeps its own policy but answers through the script, a memory store and a FakeClock."""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from viewportai.core import Clock

    from ._types import Approval, ReviewInput
    from .approval import ApprovalRequest
    from .approvers import ApproverContext, Deferred
    from .store import HitlStore


@dataclass(frozen=True, slots=True)
class FakeRecord:
    """One gated action as the fake saw it."""

    tool: str
    args: Any
    effect: str
    status: str
    rules: tuple[str, ...]
    reason: str
    risk: int
    approval: Approval | None
    asked: bool


class FakeScope(Protocol):
    @property
    def store(self) -> HitlStore: ...
    @property
    def clock(self) -> Clock: ...
    async def answer_request(self, request: ApprovalRequest, ctx: ApproverContext) -> ReviewInput | Deferred: ...
    def record(self, record: FakeRecord) -> None: ...


CURRENT_FAKE: ContextVar[FakeScope | None] = ContextVar("viewportai.hitl.fake", default=None)


def current_fake() -> FakeScope | None:
    return CURRENT_FAKE.get()


__all__ = ["CURRENT_FAKE", "FakeRecord", "FakeScope", "current_fake"]
