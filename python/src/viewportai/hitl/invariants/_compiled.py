"""HITL's compiled form of core's ``invariant/v1`` (``viewportai.core.invariants.parse_invariants``): core validates
and normalizes; HITL compiles the selectors into tri-state tests over event documents and enforces them."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Final, Literal, TypeAlias, cast

from viewportai.core import MATCHER_OPERATORS, CompiledMatcher, MatcherOperator, SpecIssue, compile_matcher
from viewportai.core.invariants import (
    APPROVAL_STATUSES,
    INVARIANT_SCOPES,
    InvariantKind,
    InvariantScope,
    ParsedInvariant,
)
from viewportai.core.invariants import parse_invariants as core_parse_invariants
from viewportai.core.yaml import SourcePosition

_OPERATORS: Final[tuple[MatcherOperator, ...]] = tuple(o for o in MATCHER_OPERATORS if o != "judge")

Tri: TypeAlias = Literal["pass", "fail", "unknown"]
EventDoc: TypeAlias = dict[str, Any]
"""The event shape selectors and paths resolve against (trajectory ``tool_call`` / ``approval`` events)."""
Locate: TypeAlias = Callable[[Sequence[str | int]], "tuple[int, int] | None"]


def _and(a: Tri, b: Tri) -> Tri:
    if "fail" in (a, b):
        return "fail"
    return "unknown" if "unknown" in (a, b) else "pass"


@dataclass(frozen=True, slots=True, eq=False)
class CompiledSelector:
    """A selector compiled to a tri-state test over an event document."""

    spec: Mapping[str, Any]
    test: Callable[[EventDoc], Tri]
    arg_keys: tuple[str, ...] | None
    """Top-level ``args`` keys this selector reads (``None``: all of args)."""


@dataclass(frozen=True, slots=True)
class SamePair:
    """A correlation: the guarded event path and the other (earlier) event path."""

    guarded: str
    other: str


@dataclass(frozen=True, slots=True)
class LimitSpec:
    max: float
    by: str | None = None
    per_ms: int | None = None
    per: str | None = None
    """The authored window (``24h``), for messages."""
    sum: str | None = None


@dataclass(frozen=True, slots=True, eq=False)
class CompiledInvariant:
    name: str
    kind: InvariantKind
    each: CompiledSelector | None
    target: CompiledSelector | None
    limit: LimitSpec | None
    same: tuple[SamePair, ...]
    scope: InvariantScope
    effect: Literal["deny", "ask"]
    doc: Mapping[str, Any]
    warnings: tuple[SpecIssue, ...] = ()
    """Load-time warnings (not errors), e.g. ``invariant.uncorrelated``."""
    tenant: str | None = None
    """Set on invariants from a tenant overlay: they apply only to that tenant."""
    source: tuple[str | None, int | None, int | None] | None = field(default=None, compare=False)

    def for_tenant(self, tenant: str) -> CompiledInvariant:
        return replace(self, tenant=tenant)


def _glob_or_equals(patterns: Sequence[str]) -> CompiledMatcher:
    def one(p: str) -> object:
        return {"glob": p} if any(c in p for c in "*?[") else {"equals": p}

    spec = one(patterns[0]) if len(patterns) == 1 else {"any_of": [one(p) for p in patterns]}
    return compile_matcher(spec, operators=_OPERATORS, parse_json_strings=False)


def _names(v: object) -> list[str]:
    return [v] if isinstance(v, str) else list(cast("Sequence[str]", v))


def compile_selector(spec: Mapping[str, Any]) -> CompiledSelector:
    """Compile a selector core already validated."""
    if "tool" in spec:
        ok: bool | None = spec["ok"] if isinstance(spec.get("ok"), bool) else None
        tm = _glob_or_equals(_names(spec["tool"]))
        args_m = (
            compile_matcher(spec["args"], operators=_OPERATORS, parse_json_strings=False) if "args" in spec else None
        )
        raw_args = spec.get("args")
        arg_keys: tuple[str, ...] | None
        if "args" not in spec:
            arg_keys = ()
        elif isinstance(raw_args, Mapping) and not any(
            k in MATCHER_OPERATORS for k in cast("Mapping[str, object]", raw_args)
        ):
            arg_keys = tuple(cast("Mapping[str, object]", raw_args))
        else:
            arg_keys = None

        def test_tool(e: EventDoc) -> Tri:
            name = e.get("tool_name")
            if e.get("type") != "tool_call" or not isinstance(name, str):
                return "fail"
            # An undecidable tool name (a traversal, a NUL) might be this tool: unknown, never a plain no.
            tool: Tri = tm.match(name).status
            if tool == "fail":
                return "fail"
            if ok is not None and e.get("ok", True) is not ok:
                return "fail"
            if args_m is None:
                return tool
            args = e.get("args")
            return _and(tool, args_m.match(args if args is not None else {}).status)

        return CompiledSelector(spec, test_tool, arg_keys)
    if "approval" in spec:
        a = cast("Mapping[str, Any]", spec["approval"])
        tm2 = _glob_or_equals(_names(a["tool"])) if "tool" in a else None
        statuses = _names(a["status"]) if "status" in a else None

        def test_approval(e: EventDoc) -> Tri:
            if e.get("type") != "approval":
                return "fail"
            name = e.get("tool_name")
            tool: Tri = "pass"
            if tm2 is not None:
                if not isinstance(name, str):
                    return "fail"
                tool = tm2.match(name).status  # undecidable: unknown, never a plain no
                if tool == "fail":
                    return "fail"
            status = e.get("status")
            if statuses is not None and not (isinstance(status, str) and status in statuses):
                return "fail"
            return tool

        return CompiledSelector(spec, test_approval, ())
    etype = spec["event"]
    where = compile_matcher(spec["where"], operators=_OPERATORS, parse_json_strings=False) if "where" in spec else None

    def test_event(e: EventDoc) -> Tri:
        first: Tri = "pass" if e.get("type") == etype else "fail"
        return _and(first, where.match(e).status if where is not None else "pass")

    return CompiledSelector(spec, test_event, None)


def compile_invariant(p: ParsedInvariant) -> CompiledInvariant:
    limit: LimitSpec | None = None
    if p.limit is not None:
        raw = p.doc.get("limit")
        per = cast("Mapping[str, Any]", raw).get("per") if isinstance(raw, Mapping) else None
        limit = LimitSpec(
            max=p.limit.max,
            by=p.limit.by,
            per_ms=p.limit.per_ms,
            per=per if isinstance(per, str) and p.limit.per_ms is not None else None,
            sum=p.limit.sum,
        )
    return CompiledInvariant(
        name=p.name,
        kind=p.kind,
        each=compile_selector(p.each) if p.each is not None else None,
        target=compile_selector(p.target) if p.target is not None else None,
        limit=limit,
        same=tuple(SamePair(c.guarded, c.other) for c in p.same),
        scope=p.scope,
        effect=p.effect,
        doc=p.doc,
        warnings=p.warnings,
        source=(p.file, p.line, p.column) if p.file is not None or p.line is not None else None,
    )


def parse_invariants(
    raw: object, *, file: str | None = None, at: Sequence[str | int] = (), locate: Locate | None = None
) -> list[CompiledInvariant]:
    """Core's ``parse_invariants`` (raises ``SpecError`` ``core.invariant_invalid``), compiled for enforcement."""

    def core_locate(path: Sequence[str | int]) -> SourcePosition | None:
        pos = locate(path) if locate is not None else None
        return SourcePosition(pos[0], pos[1]) if pos is not None else None

    return [compile_invariant(p) for p in core_parse_invariants(raw, file=file, at=at, locate=core_locate)]


__all__ = [
    "APPROVAL_STATUSES",
    "INVARIANT_SCOPES",
    "CompiledInvariant",
    "CompiledSelector",
    "EventDoc",
    "InvariantKind",
    "InvariantScope",
    "LimitSpec",
    "SamePair",
    "compile_invariant",
    "compile_selector",
    "parse_invariants",
]
