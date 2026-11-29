"""What a channel renders for one requirement of an approval."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal, cast

from pydantic import BaseModel, ConfigDict
from viewportai.core import format_path, query_path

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
    """The ``redact`` hook changed the args shown here. Never offer edits unless ``edits``."""
    answers: tuple[Literal["approve", "deny"], ...] = ("approve", "deny")
    links: Mapping[str, str] | None = None
    """Signed response links by answer, when a ``web`` channel is configured."""
    hidden: tuple[str, ...] | None = None
    """Paths in ``args`` whose values are hidden (masked), for the "N values hidden" line every card shows. Absent when
    nothing is hidden."""

    def to_json(self) -> dict[str, Any]:
        out: dict[str, Any] = self.model_dump(mode="json", exclude_none=False)
        for key in ("links", "hidden"):
            if out.get(key) is None:
                out.pop(key, None)
        return out


def hidden_paths(args: object) -> list[str]:
    """Paths (``card.number``, ``headers[0].value``) of values a redaction marker replaced or edited, in order."""
    out: list[str] = []

    def walk(v: object, at: list[str | int]) -> None:
        if isinstance(v, str):
            if "[redacted" in v:
                out.append(format_path(at) or "args")
        elif isinstance(v, list | tuple):
            for i, x in enumerate(cast("list[object]", v)):
                walk(x, [*at, i])
        elif isinstance(v, Mapping):
            for k, x in cast("Mapping[str, object]", v).items():
                walk(x, [*at, k])

    walk(args, [])
    return out


EDIT_TOUCHES_REDACTED = "This edit still contains a redacted value; approve without editing, or deny"
"""Why an edit that still holds a redaction marker is refused: running it would run the marker as the secret."""


def contains_marker(v: object) -> bool:
    """Does any string anywhere in ``v`` hold a redaction marker?"""
    return bool(hidden_paths(v))


def hidden_line(hidden: tuple[str, ...] | list[str] | None) -> str | None:
    """The line a card shows when anything was hidden: "3 values hidden: a, b, c" (at most 5 paths, then "and N
    more")."""
    if not hidden:
        return None
    shown = ", ".join(hidden[:5])
    more = f" and {len(hidden) - 5} more" if len(hidden) > 5 else ""
    return f"{len(hidden)} {'value' if len(hidden) == 1 else 'values'} hidden: {shown}{more}"


_INVISIBLE = re.compile(
    r"[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u061c\ufeff\u00ad\u034f\u180e\u2060-\u2064\U000e0000-\U000e007f]"
)


def _escape(m: re.Match[str]) -> str:
    cp = ord(m.group(0))
    return f"\\u{cp:04X}" if cp <= 0xFFFF else f"\\u{{{cp:X}}}"


def escape_invisible(s: str) -> str:
    """Bidi overrides and invisible characters (tag characters too) shown as ``\\uXXXX``, or ``\\u{XXXXX}`` above
    U+FFFF, so text cannot disguise what it says."""
    return _INVISIBLE.sub(_escape, s)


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
    hidden = hidden_paths(args)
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
        hidden=tuple(hidden) if hidden else None,
    )


__all__ = [
    "EDIT_TOUCHES_REDACTED",
    "ApprovalRequest",
    "approval_request",
    "contains_marker",
    "escape_invisible",
    "hidden_line",
    "hidden_paths",
    "resolve_to",
]
