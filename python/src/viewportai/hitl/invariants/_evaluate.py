"""Runtime enforcement of ``invariant/v1`` before an action runs. Pure: the gate loads the facts (scope history,
limit usage) and this decides. Every unknown fails closed: a missing scope key, an unresolved ``same`` or ``by``
path, or unavailable usage is a violation. The twin of ``ts/src/invariants/evaluate.ts``."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Literal, TypeAlias

from viewportai.core import deep_equal, format_number, query_path

from .._invariants_schema import CompiledInvariant, EventDoc, InvariantKind, InvariantScope

if TYPE_CHECKING:
    from .._types import Action

MISSING_PATH: Final = object()


@dataclass(frozen=True, slots=True)
class InvariantFacts:
    """What ``check_invariants`` needs, loaded by the gate."""

    history: Mapping[InvariantScope, Sequence[EventDoc]] = field(
        default_factory=dict[InvariantScope, Sequence[EventDoc]]
    )
    """Prior events per scope, oldest first. A scope that is absent means the action has no key for it."""
    usage: Mapping[str, float] = field(default_factory=dict[str, float])
    """Guarded events already counted for each ``limit`` invariant, in this action's partition and window."""
    self_status: Literal["allowed", "approved"] | None = None
    """HITL's own outcome for this call, which satisfies approval selectors for this call id."""
    own_outcomes: bool = True
    """A policy allow counts as this call's ``allowed`` approval outcome (gate option ``own_approvals``)."""


@dataclass(frozen=True, slots=True)
class InvariantResult:
    name: str
    kind: InvariantKind
    effect: Literal["deny", "ask"]
    status: Literal["pass", "violated", "not_applicable"]
    why: str


def action_event(action: Action) -> EventDoc:
    """The event document an Action is matched as (a ``tool_call`` event)."""
    ev: EventDoc = {
        "type": "tool_call",
        "tool_name": action.tool,
        "tool": action.tool,
        "args": action.args if action.args is not None else {},
        "ok": True,
    }
    if action.call_id is not None:
        ev["call_id"] = action.call_id
    return ev


def resolve_path(doc: EventDoc, path: str) -> Any:  # noqa: ANN401 - any JSON, or MISSING_PATH
    """One path resolved on an event; ``MISSING_PATH`` when it selects nothing (or several nodes)."""
    root = {**doc, "tool": doc["tool_name"]} if "tool_name" in doc and "tool" not in doc else doc
    nodes = query_path(root, path)
    return nodes[0] if len(nodes) == 1 else MISSING_PATH


def _num(v: float) -> str:
    return format_number(int(v) if float(v).is_integer() else v)


def invariant_amount(inv: CompiledInvariant, action: Action) -> float | None:
    """What this action adds to a ``limit`` invariant: 1, or the ``sum`` path's value (``None`` when not >= 0)."""
    if inv.limit is None or inv.limit.sum is None:
        return 1
    v = resolve_path(action_event(action), inv.limit.sum)
    if isinstance(v, int | float) and not isinstance(v, bool) and math.isfinite(v) and v >= 0:
        return v
    return None


def check_invariants(
    invariants: Sequence[CompiledInvariant], action: Action, facts: InvariantFacts | None = None
) -> list[InvariantResult]:
    """Check every invariant for one guarded action."""
    facts = facts or InvariantFacts()
    guarded = action_event(action)
    return [_check_one(inv, action, guarded, facts) for inv in invariants]


Status: TypeAlias = Literal["pass", "violated", "not_applicable"]


def _check_one(inv: CompiledInvariant, action: Action, guarded: EventDoc, facts: InvariantFacts) -> InvariantResult:
    def r(status: Status, why: str) -> InvariantResult:
        return InvariantResult(inv.name, inv.kind, inv.effect, status, why)

    if inv.tenant is not None and action.tenant != inv.tenant:
        return r("not_applicable", f"only for tenant {inv.tenant}")
    if inv.kind == "followed_by":
        return r("not_applicable", "followed_by is checked after the run (Viewport Evals)")
    if inv.kind == "never":
        t = inv.target.test(guarded) if inv.target is not None else "fail"
        if t == "fail":
            return r("pass", "")
        return r(
            "violated", "might match a never selector (undecidable)" if t == "unknown" else "matches a never selector"
        )
    if (inv.each.test(guarded) if inv.each is not None else "fail") == "fail":
        return r("not_applicable", "")
    if inv.kind == "limit":
        lim = inv.limit
        if lim is None:
            return r("violated", "invalid limit")
        if lim.by is not None and resolve_path(guarded, lim.by) is MISSING_PATH:
            return r("violated", f"{lim.by} resolves nothing on this action")
        amount = invariant_amount(inv, action)
        if amount is None:
            return r("violated", f"{lim.sum} is not a non-negative number on this action")
        used = facts.usage.get(inv.name)
        if used is None:
            return r("violated", f"no {inv.scope} key for this action, or usage unavailable")
        total = used + amount
        if total > lim.max:
            per = f" per {lim.per}" if lim.per else ""
            return r("violated", f"would be {_num(total)} of at most {_num(lim.max)}{per}")
        return r("pass", f"{_num(total)} of {_num(lim.max)}")
    # after / not_after
    history = facts.history.get(inv.scope)
    if history is None:
        return r("violated", f"no {inv.scope} key for this action")
    want = [resolve_path(guarded, p.guarded) for p in inv.same]
    for p, w in zip(inv.same, want, strict=True):
        if w is MISSING_PATH:
            return r("violated", f"{p.guarded} resolves nothing on this action")
    candidates: list[EventDoc] = list(history)
    if facts.self_status is not None:
        own: EventDoc = {"type": "approval", "tool_name": action.tool, "status": facts.self_status}
        if action.call_id is not None:
            own["call_id"] = action.call_id
        candidates.append(own)

    def correlates(e: EventDoc) -> bool:
        if inv.target is None or inv.target.test(e) != "pass":
            return False
        for p, w in zip(inv.same, want, strict=True):
            v = resolve_path(e, p.other)
            if v is MISSING_PATH or not deep_equal(v, w):
                return False
        return True

    found = any(correlates(e) for e in candidates)
    if inv.kind == "not_after":
        return r("violated", "a matching earlier event exists") if found else r("pass", "")
    return r("pass", "") if found else r("violated", "no matching earlier event")


__all__ = [
    "MISSING_PATH",
    "InvariantFacts",
    "InvariantResult",
    "action_event",
    "check_invariants",
    "invariant_amount",
    "resolve_path",
]
