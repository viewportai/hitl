"""What a channel renders for one requirement of an approval (DESIGN 6)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict
from viewportai.core import query_path

from ..policy._evaluate import path_target

if TYPE_CHECKING:
    from .._types import Approval
    from ..policy import ApproverSpec


class ApprovalRequest(BaseModel):
    """What a channel shows a person. Args are the stored (redacted) args; digests are over the unredacted ones."""

    model_config = ConfigDict(frozen=True)

    approval_id: str
    tool: str
    args: Any
    """Redacted args (the ``redact`` hook ran)."""
    args_digest: str
    digest: str
    """The digest a reviewer must echo back: the action digest, or the edited action's digest after an edit."""
    risk: int
    rules: tuple[str, ...]
    reason: str
    """Rule reasons from the policy, never model-written text."""
    requester: str | None
    tenant: str | None
    expires_at: str
    approver: str
    """The approver (requirement) this delivery is for."""
    to: str | None
    """Its resolved destination (``to:``)."""
    edits: bool
    redacted: bool = False
    """The ``redact`` hook changed the args shown here (Console H6). Never offer edits unless ``edits``."""
    answers: tuple[Literal["approve", "deny"], ...] = ("approve", "deny")
    links: Mapping[str, str] | None = None
    """Signed response links by answer, when a ``web`` channel is configured."""

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = self.model_dump(mode="json", exclude_none=False)
        if out.get("links") is None:
            out.pop("links", None)
        return out


def resolve_to(spec: ApproverSpec | None, approval: Approval) -> str | None:
    """Resolve an approver's ``to:``: a literal, or a JSONPath over the action (``$.context.account_owner``)."""
    to = spec.to if spec is not None else None
    if to is None:
        return None
    if not to.startswith("$"):
        return to
    nodes = query_path(path_target(approval.action), to)
    v = nodes[0] if len(nodes) == 1 else None
    return v if isinstance(v, str) and v else None


def approval_request(approval: Approval, approver: str, spec: ApproverSpec | None) -> ApprovalRequest:
    """The request for one approver of an approval."""
    args = approval.granted_args if approval.granted_args is not None else approval.action.args
    return ApprovalRequest(
        approval_id=approval.id,
        tool=approval.action.tool,
        args=args if args is not None else {},
        args_digest=approval.args_digest,
        digest=approval.target_digest,
        risk=approval.decision.risk,
        rules=approval.decision.rules,
        reason=approval.decision.reason or "",
        requester=approval.action.actor.id if approval.action.actor is not None else None,
        tenant=approval.tenant,
        expires_at=approval.expires_at,
        approver=approver,
        to=resolve_to(spec, approval),
        edits=approval.edits,
        redacted=approval.redacted is True,
    )


__all__ = ["ApprovalRequest", "approval_request", "resolve_to"]
