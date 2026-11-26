"""Channels (DESIGN 6): where approvals are shown and answered. A channel has a ``name`` and any of the capabilities
below; the gate checks which ones it has. Receivers verify inbound callbacks over the raw body before parsing."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, Protocol, runtime_checkable

from ._http import HttpResponse, Transport
from .approval import ApprovalRequest

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from ._types import Approval, Delivery, ReviewInput


@runtime_checkable
class Channel(Protocol):
    """Anything with a ``name`` YAML approvers can refer to (``channel: slack``)."""

    @property
    def name(self) -> str: ...


@runtime_checkable
class Delivers(Protocol):
    """Shows a request (posts the Slack card). Returns a reference used for later updates."""

    async def deliver(self, request: ApprovalRequest) -> str | None: ...


@runtime_checkable
class Updates(Protocol):
    """Reflects the final status in place (edits the Slack card)."""

    async def update(self, approval: Approval, deliveries: Sequence[Delivery]) -> None: ...


@runtime_checkable
class Prompts(Protocol):
    """Interactive channels answer in process (the terminal). ``None`` means no answer was given."""

    async def prompt(self, request: ApprovalRequest) -> ReviewInput | None: ...


@runtime_checkable
class Receives(Protocol):
    """Inbound callbacks, mounted by ``gate.webhooks()`` under ``/<name>``."""

    def receiver(self) -> Receiver: ...


@runtime_checkable
class Links(Protocol):
    """Signed response links (the ``web`` channel); the gate adds them to every other delivery."""

    async def links(self, request: ApprovalRequest) -> Mapping[str, str]: ...


@dataclass(frozen=True, slots=True)
class InboundRequest:
    """The raw inbound request a receiver verifies. ``body`` is exactly what arrived: signatures cover it."""

    method: str
    path: str
    """Path after ``/<channel name>``, e.g. ``""`` or ``/approve``."""
    headers: Mapping[str, str]
    """Header names lowercased."""
    body: str
    query: Mapping[str, str] = field(default_factory=dict[str, str])

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


@dataclass(frozen=True, slots=True)
class InboundResponse:
    status: int
    body: str = ""
    headers: Mapping[str, str] = field(default_factory=dict[str, str])


@dataclass(frozen=True, slots=True)
class Verified:
    request: InboundRequest
    data: Any = None
    """Whatever the receiver extracted while verifying (parsed claims, payload)."""
    ok: Literal[True] = True


@dataclass(frozen=True, slots=True)
class Rejected:
    status: int
    code: str
    reason: str
    ok: Literal[False] = False


@dataclass(frozen=True, slots=True)
class InboundReview:
    """A verified callback that answers an approval."""

    approval_id: str
    review: ReviewInput
    approver: str | None = None
    """The one approver this review may count for (a signed web link's ``approver`` claim)."""


@dataclass(frozen=True, slots=True)
class RespondResult:
    """``accepted`` (with ``decided``), ``duplicate``, ``conflict`` (someone already decided), ``rejected`` (not a
    member, self approval, wrong digest, expired) or ``not_found``."""

    status: Literal["accepted", "duplicate", "conflict", "rejected", "not_found"]
    approval: Approval | None = None
    decided: bool = False
    code: str | None = None
    message: str | None = None


class Receiver(Protocol):
    """Verify the signature over the raw body first, then parse into a review (or a direct reply)."""

    async def verify(self, request: InboundRequest, now: float) -> Verified | Rejected: ...
    async def parse(self, verified: Verified) -> InboundReview | InboundResponse: ...


@dataclass(frozen=True, slots=True)
class StatusQuery:
    """What ``Channel.status`` is asked about (Console H7)."""

    approval_id: str
    digest: str
    """The digest reviews must bind to."""
    delivery: Delivery


@runtime_checkable
class Statuses(Protocol):
    """Status pull (Console H7): ask the far side for answers it holds for one delivery, in case a callback was lost.
    Returns authenticated reviews, each with a stable ``id`` (the same id its callback would carry, so a review that
    arrives both ways counts once); reviews without an id are ignored. Used by the wait loop and ``sweep()``."""

    async def status(self, query: StatusQuery) -> Sequence[ReviewInput]: ...


@runtime_checkable
class VerifiesStatus(Protocol):
    """Receivers that serve status reads, ``GET <channel>/approvals/<id>`` (Console H7). Unauthenticated requests get
    401 and never any data."""

    async def verify_status(self, request: InboundRequest, approval_id: str, now: float) -> Verified | Rejected: ...


@runtime_checkable
class StatusReplies(Protocol):
    """Receivers that render (and sign) the status document. Default: JSON ``{"type": "approval.status", "data"}``."""

    async def status_reply(self, status: Mapping[str, Any], verified: Verified) -> InboundResponse: ...


def status_doc(a: Approval) -> dict[str, Any]:
    """The status document for one approval (Console H7): lifecycle fields only, never args."""
    return {
        "approval_id": a.id,
        "status": a.status,
        "version": a.version,
        "tenant": a.tenant,
        "tool": a.action.tool,
        "digest": a.granted_digest or a.action_digest,
        "requested_at": a.requested_at,
        "expires_at": a.expires_at,
        "decided_at": a.decided_at,
        "decided_by": a.decided_by,
        "message": a.message,
        "requirements": [
            {"approver": r.approver, "quorum": r.quorum, "satisfied": r.satisfied is True} for r in a.requirements
        ],
    }


@runtime_checkable
class Replies(Protocol):
    """Receivers that render the outcome themselves (default: JSON ``{ status }``)."""

    async def reply(self, result: RespondResult, verified: Verified) -> InboundResponse: ...


__all__ = [
    "ApprovalRequest",
    "Channel",
    "Delivers",
    "HttpResponse",
    "InboundRequest",
    "InboundResponse",
    "InboundReview",
    "Links",
    "Prompts",
    "Receiver",
    "Receives",
    "Rejected",
    "Replies",
    "RespondResult",
    "StatusQuery",
    "StatusReplies",
    "Statuses",
    "Transport",
    "Updates",
    "Verified",
    "VerifiesStatus",
    "status_doc",
]
