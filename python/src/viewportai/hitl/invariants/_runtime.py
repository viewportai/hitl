"""The store side of invariant enforcement: loading facts (scope history, limit usage), reserving ``limit``
invariants like rule limits (so concurrency cannot overshoot), and recording history when actions execute and
approvals end. The twin of ``ts/src/invariants/runtime.ts``."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, cast

from viewportai.core import jcs

from .._types import HeldReservation
from ._evaluate import MISSING_PATH, InvariantFacts, action_event, invariant_amount, resolve_path

if TYPE_CHECKING:
    from viewportai.core import IdGenerator

    from .._types import Action, AuthorizationStatus
    from ..store import HistoryStore, LimitStore
    from ._compiled import CompiledInvariant, EventDoc, InvariantScope

DEFAULT_HISTORY_MAX_ENTRIES: Final = 10_000
"""Default cap on remembered events per scope; the oldest are dropped."""
_FOREVER_MS: Final = 100 * 365 * 86_400_000
_ARGS_KEY: Final = re.compile(r"""\$\.args(?:\.([A-Za-z_][A-Za-z0-9_]*)|\['([^']+)'\]|\["([^"]+)"\])""")


@dataclass(frozen=True, slots=True)
class HistoryOptions:
    max_entries: int = DEFAULT_HISTORY_MAX_ENTRIES
    retention_ms: float | None = None


def scope_id(kind: InvariantScope, action: Action) -> str | None:
    """``<tenant or ->|<kind>:<key>``, or ``None`` when the action has no key for that scope (fail closed)."""
    ctx = action.context or {}
    v: object
    if kind == "thread":
        v = ctx.get("thread_id")
    elif kind == "session":
        v = ctx.get("session_id")
    elif kind == "actor":
        v = action.actor.id if action.actor is not None else None
    else:
        v = action.tenant
    if not isinstance(v, str) or not v:
        return None
    return f"{action.tenant if action.tenant is not None else '-'}|{kind}:{v}"


def _applies(inv: CompiledInvariant, action: Action) -> bool:
    if inv.tenant is not None and inv.tenant != action.tenant:
        return False
    return (inv.each.test(action_event(action)) if inv.each is not None else "fail") != "fail"


def invariant_limit_key(inv: CompiledInvariant, action: Action) -> str | None:
    """The usage-store key of a limit invariant for this action, or ``None`` when it cannot be partitioned."""
    scope = scope_id(inv.scope, action)
    if scope is None or inv.limit is None:
        return None
    by = ""
    if inv.limit.by is not None:
        v = resolve_path(action_event(action), inv.limit.by)
        if v is MISSING_PATH:
            return None
        by = jcs(v)
    return f"inv|{inv.name}|{scope}|{by}"


def _window(inv: CompiledInvariant) -> float:
    """``per`` window: an earlier event counts when ``now - per <= at <= now``. Usage stores count
    ``now - window < at``, so the window passed is ``per + 1`` ms."""
    return inv.limit.per_ms + 1 if inv.limit is not None and inv.limit.per_ms is not None else _FOREVER_MS


async def load_invariant_facts(
    store: HistoryStore,
    limits: LimitStore,
    invariants: Sequence[CompiledInvariant],
    action: Action,
    now: float,
) -> InvariantFacts:
    """Load what ``check_invariants`` needs. Scopes without a key and partitions that cannot be computed stay
    absent (so they fail closed)."""
    usage: dict[str, float] = {}
    history: dict[InvariantScope, list[EventDoc]] = {}
    for inv in invariants:
        if not _applies(inv, action):
            continue
        if inv.kind == "limit":
            key = invariant_limit_key(inv, action)
            if key is not None:
                usage[inv.name] = await limits.usage(key, _window(inv), now)
        elif inv.kind in ("after", "not_after") and inv.scope not in history:
            sid = scope_id(inv.scope, action)
            if sid is not None:
                history[inv.scope] = [e.event for e in await store.read_history(sid)]
    # R4: scopes whose history was lost (store side; the gate adds what it knows in process).
    kinds: list[InvariantScope] = []
    for i in invariants:
        if _applies(i, action) and i.kind != "never" and i.scope not in kinds:
            kinds.append(i.scope)
    ids: list[tuple[InvariantScope, str]] = [(k, sid) for k in kinds if (sid := scope_id(k, action)) is not None]
    tainted_in: Any = getattr(store, "tainted_scopes", None)
    tainted: list[str] = list(await tainted_in([sid for _, sid in ids])) if tainted_in is not None and ids else []
    tainted_kinds: tuple[InvariantScope, ...] = tuple(k for k, sid in ids if sid in tainted)
    return InvariantFacts(history=dict(history), usage=usage, tainted=tainted_kinds)


async def reserve_invariants(
    store: LimitStore,
    invariants: Sequence[CompiledInvariant],
    action: Action,
    now: float,
    ttl_ms: float,
    unchecked: frozenset[str] | set[str],
    held: list[HeldReservation] | None = None,
) -> tuple[list[str], bool]:
    """Reserve every applicable limit invariant at the moment the action is about to execute. ``unchecked``
    (``invariant:<name>``) were approved by a human and are recorded without checking. Returns ``(ids, exceeded)``;
    ``held`` (when given) collects what each reservation reserved (M1)."""
    ids: list[str] = []
    for inv in invariants:
        if inv.kind != "limit" or inv.limit is None or not _applies(inv, action):
            continue
        key = invariant_limit_key(inv, action)
        amount = invariant_amount(inv, action)
        if key is None or amount is None:
            return ids, True
        r = await store.reserve(
            key=key,
            amount=amount,
            max=math.inf if f"invariant:{inv.name}" in unchecked else inv.limit.max,
            window_ms=_window(inv),
            ttl_ms=ttl_ms,
            now=now,
        )
        if not r.ok or r.id is None:
            return ids, True
        ids.append(r.id)
        if held is not None:
            held.append(HeldReservation(id=r.id, key=key, amount=amount, at=now))
    return ids, False


def _arg_keys(invariants: Sequence[CompiledInvariant]) -> set[str] | None:
    """The args keys history must keep: what correlation paths and look-back selectors read (``None``: all)."""
    keys: set[str] = set()
    for inv in invariants:
        if inv.kind not in ("after", "not_after"):
            continue
        if inv.target is not None:
            if inv.target.arg_keys is None:
                return None
            keys.update(inv.target.arg_keys)
        for p in (x for pair in inv.same for x in (pair.guarded, pair.other)):
            m = _ARGS_KEY.match(p)
            if m:
                keys.add(m.group(1) or m.group(2) or m.group(3))
            elif p == "$.args" or p.startswith("$.args["):
                return None
    return keys


def _look_back_scopes(invariants: Sequence[CompiledInvariant]) -> list[InvariantScope]:
    return list(dict.fromkeys(i.scope for i in invariants if i.kind in ("after", "not_after")))


async def _record(
    store: HistoryStore,
    invariants: Sequence[CompiledInvariant],
    action: Action,
    event: EventDoc,
    now: float,
    ids: IdGenerator,
    options: HistoryOptions,
) -> None:
    from ..store import HistoryEntry

    for kind in _look_back_scopes(invariants):
        sid = scope_id(kind, action)
        if sid is None:
            continue
        await store.append_history(
            HistoryEntry(id=ids.next("hst"), scope=sid, at=now, event=event),
            now=now,
            retention_ms=options.retention_ms,
            max_entries=options.max_entries,
        )


def history_for(
    invariants: Sequence[CompiledInvariant], action: Action, tool_call_id: str | None = None
) -> tuple[list[str], EventDoc] | None:
    """What to remember about this action when it executes: its look-back scopes and projected event (no ``ok``)."""
    kinds = _look_back_scopes(invariants)
    if not kinds:
        return None
    scopes = [s for s in (scope_id(k, action) for k in kinds) if s is not None]
    if not scopes:
        return None
    keys = _arg_keys(invariants)
    args: object = action.args
    if keys is None:
        projected = args
    elif isinstance(args, Mapping):
        projected = {k: v for k, v in cast("Mapping[str, object]", args).items() if k in keys}
    else:
        projected = {}
    event: EventDoc = {"type": "tool_call", "tool_name": action.tool}
    if tool_call_id is not None:
        event["id"] = tool_call_id
    if action.call_id is not None:
        event["call_id"] = action.call_id
    event["args"] = projected
    return scopes, event


async def append_history_event(
    store: HistoryStore,
    scopes: Sequence[str],
    event: EventDoc,
    *,
    ok: bool,
    now: float,
    ids: IdGenerator,
    options: HistoryOptions,
) -> None:
    """Append a prepared history event (from ``history_for``) with its outcome."""
    from ..store import HistoryEntry

    for scope in scopes:
        await store.append_history(
            HistoryEntry(id=ids.next("hst"), scope=scope, at=now, event={**event, "ok": ok}),
            now=now,
            retention_ms=options.retention_ms,
            max_entries=options.max_entries,
        )


async def record_tool_call(
    store: HistoryStore,
    invariants: Sequence[CompiledInvariant],
    action: Action,
    *,
    ok: bool,
    now: float,
    ids: IdGenerator,
    options: HistoryOptions,
) -> None:
    """Remember an executed tool call (only the projection invariants reference)."""
    if not _look_back_scopes(invariants):
        return
    keys = _arg_keys(invariants)
    args: object = action.args
    if keys is None:
        projected = args
    elif isinstance(args, Mapping):
        projected = {k: v for k, v in cast("Mapping[str, object]", args).items() if k in keys}
    else:
        projected = {}
    event: EventDoc = {"type": "tool_call", "tool_name": action.tool}
    if action.call_id is not None:
        event["call_id"] = action.call_id
    event["args"] = projected
    event["ok"] = ok
    await _record(store, invariants, action, event, now, ids, options)


async def record_approval(
    store: HistoryStore,
    invariants: Sequence[CompiledInvariant],
    action: Action,
    status: AuthorizationStatus,
    *,
    now: float,
    ids: IdGenerator,
    options: HistoryOptions,
    tool_call_id: str | None = None,
) -> None:
    """Remember an approval outcome (``allowed``, ``approved``, ``denied``, ``expired``, ``cancelled``) for a call."""
    if status == "pending":
        return
    if not any(
        i.kind in ("after", "not_after") and i.target is not None and "approval" in i.target.spec for i in invariants
    ):
        return
    event: EventDoc = {"type": "approval", "tool_name": action.tool}
    if action.call_id is not None:
        event["call_id"] = action.call_id
    if tool_call_id is not None:
        event["tool_call_id"] = tool_call_id
    event["status"] = status
    await _record(store, invariants, action, event, now, ids, options)


__all__ = [
    "DEFAULT_HISTORY_MAX_ENTRIES",
    "HistoryOptions",
    "append_history_event",
    "history_for",
    "invariant_limit_key",
    "load_invariant_facts",
    "record_approval",
    "record_tool_call",
    "reserve_invariants",
    "scope_id",
]
