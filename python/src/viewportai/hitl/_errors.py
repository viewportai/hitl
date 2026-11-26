"""HITL errors (DESIGN 2.4). Outcomes stay values: ``authorize`` never raises for a denied, expired or pending action.
The two raised carriers of an outcome exist because a gated call must stop the tool."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from viewportai.core import SpecError, SpecIssue, ViewportError

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ._authorization import Authorization
    from ._types import Approval, AuthorizationStatus


class PolicyError(SpecError):
    """A policy document is invalid (``hitl.policy_invalid``). Raised at load time, never at evaluation time."""

    def __init__(self, issues: Sequence[SpecIssue], subject: str | None = None) -> None:
        super().__init__(issues, code="hitl.policy_invalid", subject=subject)


class HitlError(ViewportError):
    """Misuse or a broken world: ``hitl.store_unavailable``, ``hitl.channel_failed``, ``hitl.key_required``..."""


class AuthorizationLike(Protocol):
    """The view of an authorization the errors carry."""

    @property
    def status(self) -> AuthorizationStatus: ...
    @property
    def message(self) -> str: ...
    @property
    def approval(self) -> Approval | None: ...


def _summary(authorization: Authorization, approval: Approval | None = None) -> dict[str, object]:
    """Plain data that survives pickling (durable workflow steps such as DBOS): status, code, approval id, rules."""
    a = approval if approval is not None else authorization.approval
    return {
        "status": authorization.status,
        "code": authorization.code,
        "approval_id": a.id if a is not None else None,
        "rules": list(authorization.decision.rules),
    }


class ActionDenied(ViewportError):
    """A gated call that must stop the tool was not granted: policy deny, human deny, expiry or cancel
    (``hitl.denied``). ``.status`` says which; ``.authorization`` has the decision and the approval."""

    authorization: Authorization
    """The full outcome: decision (rules, reason), refusal ``code``, approval."""
    status: AuthorizationStatus

    def __init__(self, authorization: Authorization) -> None:
        super().__init__("hitl.denied", authorization.message, details=_summary(authorization))
        self.authorization = authorization
        self.status = authorization.status


class ApprovalPending(ViewportError):
    """Suspend mode: the action waits for a human (``hitl.approval_pending``). Hosts persist their state and stop;
    adapters translate it into the framework's interrupt."""

    authorization: Authorization
    approval: Approval

    def __init__(self, authorization: Authorization, approval: Approval) -> None:
        super().__init__(
            "hitl.approval_pending", f"Waiting for approval {approval.id}", details=_summary(authorization, approval)
        )
        self.authorization = authorization
        self.approval = approval


__all__ = ["ActionDenied", "ApprovalPending", "AuthorizationLike", "HitlError", "PolicyError"]
