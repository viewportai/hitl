"""The approval state machine, pure: every function returns the next record (``version + 1``) or why
not. The gate does the IO and the compare-and-set. Pinned by ``spec/conformance/lifecycle``."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Literal

from viewportai.core import iso_timestamp

from .._time import parse_iso
from .._types import Approval, Effect, Requirement, Review, requirement_rules
from ..policy import ApproverSpec
from ._request import EDIT_TOUCHES_REDACTED, contains_marker

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence, Set


@dataclass(frozen=True, slots=True)
class EditCheck:
    """The gate's re-evaluation of an approve with ``edited_args``."""

    args: Any
    digest: str
    effect: Effect
    requirements: Sequence[Requirement]
    reason: str


@dataclass(frozen=True, slots=True)
class ReviewContext:
    """Everything the pure transitions need, resolved by the gate beforehand."""

    now: float
    use_by_ms: float
    """How long an approved approval stays redeemable."""
    approvers: Mapping[str, ApproverSpec] = field(default_factory=dict[str, ApproverSpec])
    default_channel: str | None = None
    """The channel behind the implicit ``default`` approver, when one is configured."""
    code_approvers: Set[str] = frozenset()
    """Approvers registered in code; their reviews come ``by: "auto:<name>"``."""
    reviewer_identity: str | None = None
    actor_identity: str | None = None
    trusted: bool = False
    """Reviews from a trusted resume payload count for every requirement."""
    edit: EditCheck | None = None
    host_reviewed: Set[str] = frozenset()
    """Approvers whose membership the host ``reviewer`` decides (YAML ``members: { permission }``, or any list)."""
    eligibility: Mapping[str, bool] = field(default_factory=dict[str, bool])
    """The host reviewer's answer for this reviewer, by approver name."""


@dataclass(frozen=True, slots=True)
class ReviewOutcome:
    """``accepted`` (with ``decided``), ``duplicate``, ``conflict`` (someone already decided) or ``rejected``."""

    kind: Literal["accepted", "duplicate", "conflict", "rejected"]
    approval: Approval
    decided: bool = False
    code: str | None = None
    message: str | None = None


def identity_channel(by: str) -> str:
    """The channel a reviewer identity was authenticated by. Receivers namespace who answered: ``slack:U01``,
    ``console:dana``, ``terminal:dana@host``, and ``webhook:<channel name>:<sender's by>`` (a shared secret
    authenticates the channel, never a person on another channel). For a webhook id the channel is its second
    segment; otherwise the namespace. Empty when the id has no namespace."""
    i = by.find(":")
    if i <= 0:
        return ""
    namespace = by[:i]
    if namespace == "webhook":
        j = by.find(":", i + 1)
        # ``webhook:<channel>:<by>``: the channel that authenticated it, even with an empty last segment (never another
        # channel). A bare ``webhook:<x>`` (from code) stays ``webhook``.
        if j > i + 1:
            return by[i + 1 : j]
    return namespace


_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def reviewer_named(by: str) -> bool:
    """Does ``by`` name a reviewer? The part after its channel namespace (``webhook:<channel>:`` for a webhook id) must
    be non-empty, not only whitespace, and free of control characters."""
    if not by or _CONTROL.search(by):
        return False
    user = by
    if by.startswith("webhook:") and by.find(":", 8) > 8:
        user = by[by.find(":", 8) + 1 :]
    elif ":" in by:
        user = by[by.find(":") + 1 :]
    return bool(user.replace("\ufeff", " ").strip())  # blank as JS trim() sees it (U+FEFF included)


def structurally_eligible(
    by: str,
    approver_name: str,
    *,
    approvers: Mapping[str, ApproverSpec],
    default_channel: str | None = None,
    code_approvers: Set[str] = frozenset(),
) -> bool:
    """Membership as declared: code approver identity, ``members`` list, else the channel the identity came
    through (``identity_channel``)."""
    if approver_name in code_approvers:
        return by == f"auto:{approver_name}"
    spec = approvers.get(approver_name)
    channel = identity_channel(by)
    if spec is not None:
        if spec.permission is not None:
            return True  # the host reviewer decides
        if spec.members:
            return by in spec.members
        return channel != "" and channel == spec.channel
    if approver_name == "default" and default_channel is not None:
        return channel != "" and channel == default_channel
    return False


def eligible(
    by: str,
    approver_name: str,
    *,
    approvers: Mapping[str, ApproverSpec],
    default_channel: str | None = None,
    code_approvers: Set[str] = frozenset(),
    host_reviewed: Set[str] = frozenset(),
    eligibility: Mapping[str, bool] | None = None,
) -> bool:
    """Does a reviewer identity count for an approver? Declared membership, and for approvers the host reviewer
    governs (``host_reviewed``), also the host's yes for this reviewer (``eligibility``)."""
    if not structurally_eligible(
        by, approver_name, approvers=approvers, default_channel=default_channel, code_approvers=code_approvers
    ):
        return False
    if approver_name in host_reviewed:
        return (eligibility or {}).get(approver_name) is True
    return True


def _declared(by: str, name: str, ctx: ReviewContext) -> bool:
    return structurally_eligible(
        by, name, approvers=ctx.approvers, default_channel=ctx.default_channel, code_approvers=ctx.code_approvers
    )


_WEBHOOK_BY = re.compile(r"^webhook:([^:]+):.")


def person_of(r: Review) -> str:
    """The person a review counts as: the resolved identity, else ``by``. Every review through one shared-secret
    webhook channel (``webhook:<channel>:<by>``) is the same person, ``webhook:<channel>``: the secret
    authenticates the channel, never a person."""
    m = _WEBHOOK_BY.match(r.by)
    if m is not None:
        return f"webhook:{m.group(1)}"
    return r.identity if r.identity is not None else r.by


def assign_reviews(
    approval: Approval, ctx: ReviewContext, trusted_ids: Set[str] = frozenset()
) -> tuple[dict[str, int], list[bool]]:
    """Which requirement each approving review counts toward (review id -> requirement index; ``-1`` for trusted
    resume payloads, which count for every requirement), and which requirements are satisfied."""
    target = approval.target_digest
    # A review counts for the action it saw, or for the edited action it produced.
    approvals = [r for r in approval.reviews if r.answer == "approve" and target in (r.digest, r.edit_digest)]
    # Maximum bipartite matching of people to requirement slots (quorum slots per requirement), so an early
    # review never blocks a later complete assignment. Deterministic: people in arrival order (their first approving
    # review), requirements in decision order, augmenting paths tried in that order. Trusted resume payloads are the
    # host's own decision and fill a slot in every requirement.
    reqs = approval.requirements
    assigned: dict[str, int] = {}
    filled = [0 for _ in reqs]
    people: list[Review] = []
    seen: set[str] = set()
    for r in approvals:
        person = person_of(r)
        if person in seen:
            continue
        seen.add(person)
        if r.id in trusted_ids or r.decided_via == "resume_payload":
            for k in range(len(reqs)):
                filled[k] += 1
            assigned[r.id] = -1
            continue
        people.append(r)

    def eligible(r: Review, req: Requirement) -> bool:
        if r.for_approver is not None and r.for_approver != req.approver:
            return False
        if req.approver in ctx.host_reviewed:
            return _declared(r.by, req.approver, ctx) and req.approver in (r.eligible_for or ())
        return _declared(r.by, req.approver, ctx)

    edges = [[eligible(r, req) for req in reqs] for r in people]
    slot_of = [-1 for _ in people]
    holders: list[list[int]] = [[] for _ in reqs]

    def try_assign(p: int, visited: set[int]) -> bool:
        for j, req in enumerate(reqs):
            if not edges[p][j] or j in visited:
                continue
            visited.add(j)
            if req.quorum - filled[j] - len(holders[j]) > 0:
                holders[j].append(p)
                slot_of[p] = j
                return True
            for q in list(holders[j]):
                if try_assign(q, visited):
                    holders[j] = [x for x in holders[j] if x != q]
                    holders[j].append(p)
                    slot_of[p] = j
                    return True
        return False

    for p in range(len(people)):
        try_assign(p, set())
    for k, r in enumerate(people):
        if slot_of[k] >= 0:
            assigned[r.id] = slot_of[k]
    return assigned, [filled[j] + len(holders[j]) >= req.quorum for j, req in enumerate(reqs)]


def satisfy(approval: Approval, ctx: ReviewContext, trusted_ids: Set[str] = frozenset()) -> tuple[Requirement, ...]:
    """Recompute which requirements are satisfied by distinct eligible approvers whose review matches the target."""
    _, satisfied = assign_reviews(approval, ctx, trusted_ids)
    return tuple(req.model_copy(update={"satisfied": satisfied[i]}) for i, req in enumerate(approval.requirements))


def _self_approval_allowed(names: Sequence[str], approvers: Mapping[str, ApproverSpec]) -> bool:
    return bool(names) and all((s := approvers.get(n)) is not None and s.self_approval is True for n in names)


def apply_review(approval: Approval, review: Review, ctx: ReviewContext) -> ReviewOutcome:
    """Apply one review to a pending approval."""
    # Idempotency first: a replayed answer is a duplicate even after the approval was decided.
    if any(r.id == review.id for r in approval.reviews):
        return ReviewOutcome("duplicate", approval)
    if approval.status != "pending":
        by = f" by {approval.decided_by}" if approval.decided_by else ""
        return ReviewOutcome(
            "conflict", approval, code="hitl.already_decided", message=f"Approval is already {approval.status}{by}"
        )
    if ctx.now >= parse_iso(approval.expires_at):
        return ReviewOutcome("rejected", approval, code="hitl.expired", message="Approval has expired")
    if review.digest != approval.target_digest:
        return ReviewOutcome(
            "rejected",
            approval,
            code="hitl.digest_mismatch",
            message="The review is for a different version of this action",
        )
    if not reviewer_named(review.by):
        return ReviewOutcome("rejected", approval, code="hitl.bad_request", message="by must name the reviewer")
    names = list(dict.fromkeys(r.approver for r in approval.requirements))
    # Self-approval runs before membership, so a host reviewer is never asked about the requester themself.
    declared = [n for n in names if _declared(review.by, n, ctx)]
    if (
        not ctx.trusted
        and ctx.reviewer_identity
        and ctx.actor_identity
        and ctx.reviewer_identity == ctx.actor_identity
        and not _self_approval_allowed(declared, ctx.approvers)
    ):
        return ReviewOutcome(
            "rejected", approval, code="hitl.self_approval", message="The requester cannot approve their own action"
        )
    eligible_names = (
        names
        if ctx.trusted
        else [
            n
            for n in names
            if eligible(
                review.by,
                n,
                approvers=ctx.approvers,
                default_channel=ctx.default_channel,
                code_approvers=ctx.code_approvers,
                host_reviewed=ctx.host_reviewed,
                eligibility=ctx.eligibility,
            )
        ]
    )
    if not eligible_names:
        return ReviewOutcome(
            "rejected", approval, code="hitl.not_a_member", message=f"{review.by} may not answer this approval"
        )
    at = iso_timestamp(ctx.now)
    recorded = review.model_copy(
        update={
            "at": review.at if review.at is not None else at,
            **({"edit_digest": ctx.edit.digest} if review.edited_args is not None and ctx.edit is not None else {}),
            **({"eligible_for": tuple(eligible_names)} if ctx.host_reviewed and not ctx.trusted else {}),
            **(
                {"identity": ctx.reviewer_identity}
                if ctx.reviewer_identity and ctx.reviewer_identity != review.by
                else {}
            ),
        }
    )
    base = approval.model_copy(update={"reviews": (*approval.reviews, recorded), "version": approval.version + 1})

    if review.answer == "escalate":
        return ReviewOutcome("accepted", base, decided=False)
    if review.answer == "deny":
        return ReviewOutcome(
            "accepted",
            base.model_copy(
                update={
                    "status": "denied",
                    "decided_at": at,
                    "decided_by": review.by,
                    "message": review.message if review.message is not None else review.reason,
                }
            ),
            decided=True,
        )
    nxt = base
    if review.edited_args is not None:
        if not approval.edits:
            return ReviewOutcome(
                "rejected", approval, code="hitl.edits_not_allowed", message="This approval does not allow edits"
            )
        # An edit still holding a redaction marker would run the marker as the secret's value.
        if contains_marker(review.edited_args):
            return ReviewOutcome("rejected", approval, code="hitl.edit_touches_redacted", message=EDIT_TOUCHES_REDACTED)
        edit = ctx.edit
        if edit is None:
            raise ValueError("apply_review: edited_args needs ctx.edit (the gate re-evaluates the edited action)")
        if edit.effect == "deny":
            return ReviewOutcome(
                "accepted",
                base.model_copy(
                    update={
                        "status": "denied",
                        "decided_at": at,
                        "decided_by": review.by,
                        "message": f"The edited action is denied by policy: {edit.reason}",
                    }
                ),
                decided=True,
            )
        have = {(rule, r.approver) for r in approval.requirements for rule in requirement_rules(r)}
        added = tuple(
            r.model_copy(update={"satisfied": False})
            for r in edit.requirements
            if any((rule, r.approver) not in have for rule in requirement_rules(r))
        )
        nxt = base.model_copy(
            update={
                "granted_args": edit.args,
                "granted_digest": edit.digest,
                "requirements": (*approval.requirements, *added),
            }
        )
    requirements = satisfy(nxt, ctx, frozenset({review.id}) if ctx.trusted else frozenset())
    nxt = nxt.model_copy(update={"requirements": requirements})
    if all(r.satisfied for r in requirements):
        nxt = nxt.model_copy(
            update={
                "status": "approved",
                "decided_at": at,
                "decided_by": review.by,
                "use_by": iso_timestamp(ctx.now + ctx.use_by_ms),
            }
        )
        return ReviewOutcome("accepted", nxt, decided=True)
    return ReviewOutcome("accepted", nxt, decided=False)


def expire_if_due(approval: Approval, now: float, use_by_ms: float) -> Approval | None:
    """Lazy expiry: a pending approval past its deadline becomes expired (or approved, for ``on_timeout: allow``)."""
    if approval.status != "pending" or now < parse_iso(approval.expires_at):
        return None
    at = iso_timestamp(now)
    if approval.on_timeout == "allow":
        return approval.model_copy(
            update={
                "status": "approved",
                "version": approval.version + 1,
                "decided_at": at,
                "decided_by": "timeout",
                "use_by": iso_timestamp(now + use_by_ms),
            }
        )
    return approval.model_copy(
        update={
            "status": "expired",
            "version": approval.version + 1,
            "decided_at": at,
            "decided_by": "timeout",
            "message": approval.message if approval.message is not None else "The approval request expired",
        }
    )


def cancel(approval: Approval, reason: str, now: float, by: str = "system") -> Approval | None:
    """Cancel a pending approval; terminal approvals are left alone (``None``)."""
    if approval.status != "pending":
        return None
    return approval.model_copy(
        update={
            "status": "cancelled",
            "version": approval.version + 1,
            "decided_at": iso_timestamp(now),
            "decided_by": by,
            "message": reason,
        }
    )


__all__ = [
    "EditCheck",
    "ReviewContext",
    "ReviewOutcome",
    "apply_review",
    "assign_reviews",
    "cancel",
    "eligible",
    "expire_if_due",
    "identity_channel",
    "person_of",
    "satisfy",
]
