"""Grants: remembered approvals in a scope (DESIGN 4.6)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from viewportai.core import iso_timestamp, parse_duration

from .._digest import match_digest
from .._types import Action, Approval, Grant, GrantRequirement, GrantScope, GrantSpec, Requirement, requirement_rules

if TYPE_CHECKING:
    from collections.abc import Sequence

DEFAULT_GRANT_TTL: Final = "8h"
"""Default lifetime of a remembered approval."""

_SCOPES: Final[tuple[GrantScope, ...]] = ("session", "thread", "actor")


def scope_key(scope: GrantScope, action: Action) -> str | None:
    """The key an action has for a grant scope: ``context.session_id``, ``context.thread_id`` or the actor id."""
    ctx = action.context or {}
    if scope == "actor":
        v: object = action.actor.id if action.actor is not None else None
    elif scope == "session":
        v = ctx.get("session_id")
    else:
        v = ctx.get("thread_id")
    return v if isinstance(v, str) and v else None


def scope_keys(action: Action) -> list[str]:
    """Every ``<scope>:<key>`` this action can match grants under."""
    return [f"{s}:{k}" for s in _SCOPES if (k := scope_key(s, action)) is not None]


def grant_from(
    approval: Approval,
    spec: GrantSpec,
    grant_id: str,
    now: float,
    requirements: Sequence[Requirement] | None = None,
) -> Grant | None:
    """The grant a ``remember`` review asks for, or ``None`` when the action has no key for that scope or there is
    nothing to grant. ``requirements`` are those this reviewer's own review satisfied (N1); only quorum-1 ones are
    grantable, each pair recorded with ``quorum: 1``."""
    key = scope_key(spec.scope, approval.action)
    if key is None:
        return None
    pairs = tuple(
        GrantRequirement(rule=rule, approver=r.approver, quorum=1)
        for r in (approval.requirements if requirements is None else requirements)
        if r.quorum == 1
        for rule in requirement_rules(r)
    )
    if not pairs:
        return None
    match = spec.match or "exact"
    return Grant(
        id=grant_id,
        tenant=approval.tenant,
        scope=spec.scope,
        scope_key=key,
        tool=approval.action.tool,
        match=match,
        action_digest=match_digest(approval.action, approval.args_digest, approval.bound_paths)
        if match == "exact"
        else None,
        approval_id=approval.id,
        requirements=pairs,
        created_at=iso_timestamp(now),
        expires_at=iso_timestamp(now + parse_duration(spec.ttl or DEFAULT_GRANT_TTL)),
    )


__all__ = ["DEFAULT_GRANT_TTL", "grant_from", "scope_key", "scope_keys"]
