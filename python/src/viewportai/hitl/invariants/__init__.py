"""Runtime invariants (``invariant/v1`` in policies): pure checks plus the store side (history, limit usage)."""

from .._invariants_schema import (
    APPROVAL_STATUSES,
    INVARIANT_SCOPES,
    CompiledInvariant,
    CompiledSelector,
    EventDoc,
    InvariantKind,
    InvariantScope,
    LimitSpec,
    SamePair,
    parse_invariants,
)
from ._evaluate import InvariantFacts, InvariantResult, action_event, check_invariants, invariant_amount, resolve_path
from ._runtime import (
    DEFAULT_HISTORY_MAX_ENTRIES,
    HistoryOptions,
    invariant_limit_key,
    load_invariant_facts,
    record_approval,
    record_tool_call,
    reserve_invariants,
    scope_id,
)

__all__ = [
    "APPROVAL_STATUSES",
    "DEFAULT_HISTORY_MAX_ENTRIES",
    "INVARIANT_SCOPES",
    "CompiledInvariant",
    "CompiledSelector",
    "EventDoc",
    "HistoryOptions",
    "InvariantFacts",
    "InvariantKind",
    "InvariantResult",
    "InvariantScope",
    "LimitSpec",
    "SamePair",
    "action_event",
    "check_invariants",
    "invariant_amount",
    "invariant_limit_key",
    "load_invariant_facts",
    "parse_invariants",
    "record_approval",
    "record_tool_call",
    "reserve_invariants",
    "resolve_path",
    "scope_id",
]
