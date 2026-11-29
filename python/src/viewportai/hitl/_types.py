"""Wire shapes. Keys are snake_case because these are Viewport documents: they cross processes,
languages and files unchanged, so a record written by the TypeScript package reads here and back byte for byte.

Records are immutable pydantic models. Machine records (approvals, reviews, grants) keep unknown fields from newer
versions (``extra="allow"``) and write them back. Optional fields that are unset are omitted on output, exactly as
TypeScript omits ``undefined``; fields that are ``null`` on the wire stay ``null``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar, Final, Literal, TypeAlias, cast

from pydantic import BaseModel, ConfigDict, Field, SerializerFunctionWrapHandler, model_serializer

Effect: TypeAlias = Literal["allow", "ask", "deny"]
ApprovalStatus: TypeAlias = Literal["pending", "approved", "denied", "expired", "cancelled"]
AuthorizationStatus: TypeAlias = Literal["allowed", "approved", "denied", "expired", "cancelled", "pending"]
Answer: TypeAlias = Literal["approve", "deny", "escalate"]
DecidedVia: TypeAlias = Literal["channel", "resume_payload", "cli", "code", "api"]
GrantScope: TypeAlias = Literal["session", "thread", "actor"]
GrantMatch: TypeAlias = Literal["exact", "tool"]
OnTimeout: TypeAlias = Literal["deny", "allow"]

TERMINAL: Final[frozenset[str]] = frozenset({"approved", "denied", "expired", "cancelled"})
"""Every status except ``pending``."""


def is_terminal(status: str) -> bool:
    """True for every status except ``pending``."""
    return status in TERMINAL


class Wire(BaseModel):
    """Base of every wire record: immutable, open to unknown fields, ``None`` omitted for optional keys."""

    model_config = ConfigDict(extra="allow", frozen=True)

    _omit_none: ClassVar[frozenset[str]] = frozenset()
    """Optional keys that are left out instead of written as ``null`` (TypeScript ``undefined``)."""

    @model_serializer(mode="wrap")
    def _serialize(self, handler: SerializerFunctionWrapHandler) -> Any:  # noqa: ANN401 - pydantic's own contract
        data: object = handler(self)
        if isinstance(data, dict):
            fields = cast("dict[str, Any]", data)
            for key in self._omit_none:
                if key in fields and fields[key] is None:
                    del fields[key]
            return fields
        return data

    def to_json(self) -> dict[str, Any]:
        """The record as plain JSON data (wire keys, nested records included)."""
        out: dict[str, Any] = self.model_dump(mode="json")
        return out


class Actor(Wire):
    """Who the agent acts for. Extra keys (``team``, ``email``) are kept and can be matched by rules."""

    _omit_none: ClassVar[frozenset[str]] = frozenset({"kind", "roles"})

    id: str
    kind: str | None = None
    roles: Any = None
    """Role names (a list of strings). Kept as given: a malformed value makes role conditions undecidable, which
    fails closed, instead of failing to build the action."""


class Action(Wire):
    """A proposed side effect under review::

    hitl.Action(tool="issue_refund", args={"order_id": "A-1002", "amount": 900}, actor={"id": "user:42"})
    """

    model_config = ConfigDict(extra="forbid", frozen=True)
    _omit_none: ClassVar[frozenset[str]] = frozenset({"call_id", "actor", "resource", "tenant", "context", "risk"})

    tool: str = Field(min_length=1)
    args: Any = Field(default_factory=dict)
    call_id: str | None = None
    actor: Actor | None = None
    resource: str | None = None
    tenant: str | None = None
    context: dict[str, Any] | None = None
    risk: int | None = None
    """Computed by the gate from named scorers; 0..100."""


class Requirement(Wire):
    """One approver that must approve, ``quorum`` distinct people strong. Rules routed to the same approver merge into
    one requirement: ``rule`` is the first, ``rules`` lists them all."""

    _omit_none: ClassVar[frozenset[str]] = frozenset({"rules"})

    rule: str
    approver: str
    quorum: int = 1
    satisfied: bool = False
    rules: tuple[str, ...] | None = None
    """Every rule routed to this approver (absent: just ``rule``)."""


def requirement_rules(r: Requirement) -> tuple[str, ...]:
    """Every rule a requirement stands for."""
    return r.rules if r.rules is not None else (r.rule,)


class GrantSpec(Wire):
    """``remember`` on a review: turn later matching asks in this scope into allows."""

    _omit_none: ClassVar[frozenset[str]] = frozenset({"ttl", "match"})

    scope: GrantScope
    ttl: str | None = None
    """A duration (``8h``). Default ``8h``."""
    match: GrantMatch | None = None
    """``exact`` (default): the same action again. ``tool``: any call of the tool."""


_REVIEW_OPTIONAL: Final = frozenset(
    {
        "at",
        "reason",
        "message",
        "edited_args",
        "remember",
        "decided_via",
        "edit_digest",
        "eligible_for",
        "identity",
        "for_approver",
    }
)


class ReviewInput(Wire):
    """What a caller writes when answering: ``hitl.approve(by="slack:U1")``. The gate fills ``id`` (generated) and
    ``digest`` (the approval's current digest) when they are absent.

    Only ``id``, ``answer``, ``by``, ``reason``, ``message``, ``edited_args``, ``remember`` and ``digest`` are read.
    Server-owned fields (``decided_via``, ``eligible_for``, ``edit_digest``, ``at``) and anything else are ignored:
    ``decided_via`` comes only from ``respond(via=...)`` or ``trusted=True``."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    _omit_none: ClassVar[frozenset[str]] = frozenset(
        {"id", "by", "digest", "reason", "message", "edited_args", "remember"}
    )

    answer: Answer
    id: str | None = None
    by: str | None = None
    digest: str | None = None
    reason: str | None = None
    message: str | None = None
    """Returned to the model on deny."""
    edited_args: Any = None
    remember: GrantSpec | None = None


class Review(Wire):
    """One answer to an approval, from a person through a channel or from a code approver (``hitl/review/v1``)."""

    _omit_none: ClassVar[frozenset[str]] = _REVIEW_OPTIONAL

    id: str
    """Idempotency key: the Slack action id, the webhook id, a link token id, or generated."""
    answer: Answer
    by: str
    """Who answered: ``slack:U01ABC``, ``terminal:dana@host``, ``auto:kyc``."""
    digest: str
    """The action digest the reviewer saw. A mismatch is rejected."""
    at: str | None = None
    reason: str | None = None
    message: str | None = None
    edited_args: Any = None
    remember: GrantSpec | None = None
    decided_via: DecidedVia | None = None
    edit_digest: str | None = None
    """Set by the gate on an approve with edits: the digest of the edited action this review produced."""
    eligible_for: tuple[str, ...] | None = None
    """Set by the gate when a host reviewer decided membership: the approvers this review counts for."""
    identity: str | None = None
    """Set by the gate: the person behind ``by`` from the identities resolver, when it differs from ``by``."""
    for_approver: str | None = None
    """Set by the gate for reviews that may count only for one approver (a signed web link's ``approver`` claim)."""


class Delivered(Wire):
    """What a channel reports after delivering; the gate adds the approver and the time."""

    _omit_none: ClassVar[frozenset[str]] = frozenset({"ref"})

    channel: str
    ref: str | None = None


class Delivery(Wire):
    """A delivery recorded on an approval, so a resumed run never notifies twice."""

    _omit_none: ClassVar[frozenset[str]] = frozenset({"ref"})

    channel: str
    approver: str
    at: str
    ref: str | None = None


class DecisionRecord(Wire):
    """The policy decision an approval was created for."""

    _omit_none: ClassVar[frozenset[str]] = frozenset({"reason"})

    effect: Effect
    rules: tuple[str, ...]
    reason: str | None = None
    risk: int = 0
    policy_digest: str


class Approval(Wire):
    """Durable record of a human decision, bound to an action digest (``hitl/approval/v1``). A machine record:
    unknown fields from newer versions survive a round trip."""

    id: str
    idempotency_key: str
    status: ApprovalStatus
    version: int
    tenant: str | None = None
    action: Action
    args_digest: str
    action_digest: str
    decision: DecisionRecord
    requirements: tuple[Requirement, ...] = ()
    reviews: tuple[Review, ...] = ()
    granted_args: Any = None
    granted_digest: str | None = None
    requested_at: str
    expires_at: str
    on_timeout: OnTimeout = "deny"
    decided_at: str | None = None
    decided_by: str | None = None
    use_by: str | None = None
    consumed_at: str | None = None
    message: str | None = None
    edits: bool = False
    """Whether approvers may edit: the rule allows it and nothing was redacted, or the rule says ``edits: redacted``."""
    redacted: bool | None = None
    """The ``redact`` hook changed the stored args, so channels show redacted args. Absent on records
    written before it existed."""
    deliveries: tuple[Delivery, ...] = ()
    resume: dict[str, Any] | None = None
    trace: dict[str, Any] | None = None
    bound_paths: tuple[str, ...] = ()
    """Context and actor paths bound into ``action_digest`` when it was computed (2.1)."""
    nonce: str | None = None
    """Discriminator used instead of ``call_id`` (caller key in suspend mode, random nonce in wait mode)."""
    superseded_by: str | None = None
    """Set when ``use_by`` passed unused and the action was asked again: the id of the newer approval."""
    bound_execution_key: str | None = None
    """The only execution key that may consume this approval (``bind_execution_key``); absent when unbound."""

    _omit_none: ClassVar[frozenset[str]] = frozenset({"bound_execution_key"})

    @property
    def target_digest(self) -> str:
        """The digest a reviewer must echo back: the edited action's digest after an edit, else the action's."""
        return self.granted_digest or self.action_digest

    def extra(self, key: str) -> Any:  # noqa: ANN401 - unknown fields are any JSON
        """An unknown (newer, or gate-internal) field, or ``None``."""
        return (self.model_extra or {}).get(key)

    def evolve(self, **changes: Any) -> Approval:  # noqa: ANN401 - any record field
        """A copy with fields replaced (nested values validated)."""
        data = self.model_dump(mode="json")
        data.update({k: _plain(v) for k, v in changes.items()})
        return Approval.model_validate(data)


class GrantRequirement(Wire):
    """One ``{rule, approver}`` pair a grant covers."""

    _omit_none: ClassVar[frozenset[str]] = frozenset({"quorum"})

    rule: str
    approver: str
    quorum: int | None = None
    """The quorum the pair was granted at (always 1; a later, higher quorum invalidates the grant)."""


class Grant(Wire):
    """A remembered approval ("always allow" in a scope), revocable, partitioned by tenant."""

    id: str
    tenant: str | None = None
    scope: GrantScope
    scope_key: str
    tool: str
    match: GrantMatch
    action_digest: str | None = None
    approval_id: str
    requirements: tuple[GrantRequirement, ...] | None = None
    """The requirements the creating approval satisfied. A grant turns an ask into allow only when every
    requirement of the new decision is in this set (same rule id and approver); a grant without it never applies."""
    created_at: str
    expires_at: str
    revoked_at: str | None = None


class ExecutionAction(Wire):
    """What the ``executed`` receipt records for an execution."""

    _omit_none: ClassVar[frozenset[str]] = frozenset({"call_id", "actor_id", "tenant"})

    tool: str
    args_digest: str
    call_id: str | None = None
    actor_id: str | None = None
    tenant: str | None = None


class HeldReservation(Wire):
    """What an execution remembers of each reservation, so settle can commit it even if the row was cleaned."""

    id: str
    key: str
    amount: float
    at: float
    """Epoch ms the usage counts at."""


class ExecutionHistory(Wire):
    """Invariant history to append at settle: the scopes and the projected event (``ok`` is added then)."""

    scopes: tuple[str, ...]
    event: dict[str, Any]


class Execution(Wire):
    """One consumed execution: what was granted under an execution key and how it settled."""

    _omit_none: ClassVar[frozenset[str]] = frozenset(
        {"ok", "error_type", "settled_at", "owner", "lease_until", "reentrant", "held", "wal"}
    )

    key: str
    approval_id: str | None = None
    action_digest: str
    """Digest of the action granted under this key (a re-entry must present the same)."""
    reservations: tuple[str, ...] = ()
    """Limit reservations to commit (ok) or release (failed) at settle."""
    held: tuple[HeldReservation, ...] | None = None
    """The same reservations with what they reserved, to commit even after their row was cleaned."""
    status: Literal["consumed", "settled"]
    owner: str | None = None
    """The consume holding it: a random id, replaced by a takeover after ``lease_until``."""
    lease_until: float | None = None
    """Epoch ms on the gate's clock until which ``owner`` holds a non-re-entrant key."""
    reentrant: bool | None = None
    """True for a host-passed execution key: a consume with the same key and action re-grants while unsettled."""
    ok: bool | None = None
    error_type: str | None = None
    consumed_at: str
    settled_at: str | None = None
    decision: DecisionRecord
    """The decision that granted it, so a re-entry returns the same Authorization without re-evaluating."""
    action: ExecutionAction
    wal: bool | None = None
    """True when the write-ahead ``pending`` history entries landed at consume; settle finalizes them in place."""
    history: ExecutionHistory | None = None


def _plain(v: object) -> object:
    if isinstance(v, BaseModel):
        return v.model_dump(mode="json")
    if isinstance(v, tuple | list):
        return [_plain(x) for x in v]  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    if isinstance(v, Mapping):
        return {k: _plain(x) for k, x in v.items()}  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
    return v


def as_action(value: Action | Mapping[str, Any]) -> Action:
    """Accept an Action or its wire mapping."""
    return value if isinstance(value, Action) else Action.model_validate(value)


__all__ = [
    "TERMINAL",
    "Action",
    "Actor",
    "Answer",
    "Approval",
    "ApprovalStatus",
    "AuthorizationStatus",
    "DecidedVia",
    "DecisionRecord",
    "Delivered",
    "Delivery",
    "Effect",
    "Execution",
    "ExecutionAction",
    "ExecutionHistory",
    "Grant",
    "GrantMatch",
    "GrantRequirement",
    "GrantScope",
    "GrantSpec",
    "HeldReservation",
    "OnTimeout",
    "Requirement",
    "Review",
    "ReviewInput",
    "Wire",
    "as_action",
    "is_terminal",
    "requirement_rules",
]
