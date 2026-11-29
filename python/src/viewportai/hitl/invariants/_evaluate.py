"""Runtime enforcement of ``invariant/v1`` before an action runs. Pure: the gate loads the facts (scope history,
limit usage) and this decides. Every unknown fails closed: a missing scope key, an unresolved ``same`` or ``by``
path, or unavailable usage is a violation. The twin of ``ts/src/invariants/evaluate.ts``."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Literal, TypeAlias

from viewportai.core import deep_equal, format_number, query_path

from ._compiled import CompiledInvariant, EventDoc, InvariantKind, InvariantScope, SamePair

if TYPE_CHECKING:
    from .._types import Action

MISSING_PATH: Final = object()

HISTORY_UNAVAILABLE: Final = "hitl.history_unavailable"
"""The reason prefix of a denial because invariant history was lost."""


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
    tool_call_id: str | None = None
    """Id of the guarded ``tool_call`` event (the gate's ``tool_call_id``), for approvals correlated by it."""
    tainted: tuple[InvariantScope, ...] = ()
    """Scope kinds whose history was lost: their after, not_after and limit invariants deny."""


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
    if inv.scope in facts.tainted:
        why = f"{HISTORY_UNAVAILABLE}: history for this {inv.scope} was lost; an operator must clear it"
        return InvariantResult(inv.name, inv.kind, "deny", "violated", why)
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
    if inv.target is not None and "approval" in inv.target.spec and any(_is_call_pair(p) for p in inv.same):
        by_call = _approval_by_call(inv, action, history, facts)
        if isinstance(by_call, str):
            return r("violated", by_call)
        if inv.kind == "not_after":
            return r("violated", "a matching earlier approval exists") if by_call else r("pass", "")
        return r("pass", "") if by_call else r("violated", "no approval for this call")
    # A write-ahead entry whose effect has not settled may or may not have happened: it counts for not_after
    # (conservative) but never satisfies an after precondition.
    candidates: list[EventDoc] = [e for e in history if inv.kind != "after" or e.get("pending") is not True]
    if facts.self_status is not None:
        own: EventDoc = {"type": "approval", "tool_name": action.tool, "status": facts.self_status}
        if action.call_id is not None:
            own["call_id"] = action.call_id
        candidates.append(own)
    want = [resolve_path(guarded, p.guarded) for p in inv.same]
    for p, w in zip(inv.same, want, strict=True):
        if w is MISSING_PATH:
            return r("violated", f"{p.guarded} resolves nothing on this action")

    def correlates(e: EventDoc) -> bool:
        # Unknown never produces an allow: an event that might match satisfies no ``after``, and counts for
        # ``not_after``.
        t = inv.target.test(e) if inv.target is not None else "fail"
        if (t == "fail") if inv.kind == "not_after" else (t != "pass"):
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


_CALL_ID: Final = "$.call_id"


def _consumes(each: str, *, strict: bool) -> bool:
    """Does a call consume an id-less approval? For ``after`` a call that might be this tool does; for ``not_after``
    only a surely matching one."""
    return each != "fail" if strict else each == "pass"


def _is_call_pair(p: SamePair) -> bool:
    return p.guarded == _CALL_ID and p.other == _CALL_ID


def _correlate(e: EventDoc, call_id: object, event_id: object) -> bool | Literal["order"]:
    """How an approval correlates with a call on ``same: $.call_id`` (core invariant/v1, shared with Evals):
    1. both carry ``call_id``: equal ids; 2. else the approval carries ``tool_call_id``: equal to the call's event id;
    3. the approval carries neither: by order; otherwise no match."""
    if call_id is not None and "call_id" in e:
        return deep_equal(e["call_id"], call_id)
    if "tool_call_id" in e:
        return event_id is not None and deep_equal(e["tool_call_id"], event_id)
    return "order" if "call_id" not in e else False


def _approval_by_call(
    inv: CompiledInvariant, action: Action, history: Sequence[EventDoc], facts: InvariantFacts
) -> bool | str:
    """``after`` / ``not_after`` an approval selector with ``same: $.call_id``. Ids correlate first; approvals with
    neither id are matched by order: each guarded call of the same tool, earliest first, takes the nearest earlier
    unmatched one (one approval covers one call). Returns whether this call has one, or why it is undecidable."""
    guarded = action_event(action)
    rest = [p for p in inv.same if not _is_call_pair(p)]
    want = [resolve_path(guarded, p.guarded) for p in rest]
    for p, w in zip(rest, want, strict=True):
        if w is MISSING_PATH:
            return f"{p.guarded} resolves nothing on this action"
    events: list[EventDoc] = list(history)
    if facts.self_status is not None:
        own: EventDoc = {"type": "approval", "tool_name": action.tool}
        if action.call_id is not None:
            own["call_id"] = action.call_id
        if facts.tool_call_id is not None:
            own["tool_call_id"] = facts.tool_call_id
        own["status"] = facts.self_status
        events.append(own)

    # Unknown never produces an allow: for ``after`` an approval must surely match and a call that might be this tool
    # consumes one; for ``not_after`` an approval that might match counts and only a surely matching call consumes one.
    strict = inv.kind != "not_after"

    def candidate(e: EventDoc) -> bool:
        if e.get("type") != "approval" or e.get("tool_name") != action.tool:
            return False
        t = inv.target.test(e) if inv.target is not None else "fail"
        if (t != "pass") if strict else (t == "fail"):
            return False
        for p, w in zip(rest, want, strict=True):
            v = resolve_path(e, p.other)
            if v is MISSING_PATH or not deep_equal(v, w):
                return False
        return True

    def by_id(call_id: object, event_id: object) -> bool:
        return any(candidate(e) and _correlate(e, call_id, event_id) is True for e in events)

    if by_id(action.call_id, facts.tool_call_id):
        return True
    # Order: replay earlier calls of this tool, each consuming the nearest earlier unmatched id-less approval.
    open_: list[EventDoc] = []
    for e in events:
        if candidate(e) and "call_id" not in e and "tool_call_id" not in e:
            open_.append(e)
        elif (
            e.get("type") == "tool_call"
            and e.get("tool_name") == action.tool
            and _consumes(inv.each.test(e) if inv.each is not None else "fail", strict=strict)
            and not by_id(e.get("call_id"), e.get("id"))
            and open_
        ):
            open_.pop()
    return len(open_) > 0


__all__ = [
    "MISSING_PATH",
    "InvariantFacts",
    "InvariantResult",
    "action_event",
    "check_invariants",
    "invariant_amount",
    "resolve_path",
]
