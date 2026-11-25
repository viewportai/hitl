"""LOCAL STAND-IN for core's ``invariant/v1`` schema and ``parse_invariants`` (filed in ``_work/core-requests.md``,
"invariant/v1 schema and conformance"). Faithful to the filed shape and to ``ts/src/invariants/schema.ts``; swap for
core's validator when it lands and keep only the HITL checks (``followed_by`` is not enforceable before an action
runs). Issue paths and codes are pinned by ``spec/conformance/invariants/invalid``."""

from __future__ import annotations

import json
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Final, Literal, TypeAlias, cast

from viewportai.core import (
    MATCHER_OPERATORS,
    CompiledMatcher,
    MatcherOperator,
    SpecError,
    SpecIssue,
    compile_matcher,
    format_path,
    parse_duration,
    parse_path,
)

_OPERATORS: Final[tuple[MatcherOperator, ...]] = tuple(o for o in MATCHER_OPERATORS if o != "judge")
_KEYS: Final = ("name", "each", "after", "not_after", "followed_by", "limit", "never", "same", "scope", "effect")
_KINDS: Final = ("after", "not_after", "followed_by", "limit", "never")
INVARIANT_SCOPES: Final = ("thread", "session", "actor", "tenant")
APPROVAL_STATUSES: Final = ("allowed", "approved", "denied", "expired", "cancelled")

InvariantScope: TypeAlias = Literal["thread", "session", "actor", "tenant"]
InvariantKind: TypeAlias = Literal["after", "not_after", "followed_by", "limit", "never"]
Tri: TypeAlias = Literal["pass", "fail", "unknown"]
EventDoc: TypeAlias = dict[str, Any]
"""The event shape selectors and paths resolve against (trajectory ``tool_call`` / ``approval`` events)."""

Path = Sequence[str | int]
Locate = Callable[[Path], "tuple[int, int] | None"]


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


def _js(v: object) -> str:
    try:
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return repr(v)


def _glob_or_equals(patterns: Sequence[str]) -> CompiledMatcher:
    def one(p: str) -> object:
        return {"glob": p} if any(c in p for c in "*?[") else {"equals": p}

    return compile_matcher(
        one(patterns[0]) if len(patterns) == 1 else {"any_of": [one(p) for p in patterns]}, operators=_OPERATORS
    )


def _as_map(v: object) -> Mapping[str, Any] | None:
    return cast("Mapping[str, Any]", v) if isinstance(v, Mapping) else None


def _is_number(v: object) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool)


def parse_invariants(
    raw: object, *, file: str | None = None, at: Path = (), locate: Locate | None = None
) -> list[CompiledInvariant]:
    """Validate and compile an ``invariants:`` list. Raises ``SpecError`` listing every problem. ``followed_by`` is
    accepted here (it is valid ``invariant/v1``); HITL rejects it separately."""
    issues: list[SpecIssue] = []

    def add(path: Path, code: str, message: str) -> None:
        pos = locate(path) if locate else None
        issues.append(
            SpecIssue(
                path=format_path(path),
                code=code,
                message=message,
                file=file,
                line=pos[0] if pos else None,
                column=pos[1] if pos else None,
            )
        )

    def str_list(v: object, path: Path, what: str) -> list[str] | None:
        items: object = [v] if isinstance(v, str) else v
        if (
            not isinstance(items, list | tuple)
            or not items
            or not all(isinstance(x, str) and x for x in cast("Sequence[object]", items))
        ):
            add(path, "type", f"expected {what}: a non-empty string or list of strings")
            return None
        return list(cast("Sequence[str]", items))

    def matcher(v: object, path: Path) -> CompiledMatcher | None:
        try:
            return compile_matcher(v, at=format_path(path), operators=_OPERATORS, file=file)
        except SpecError as e:
            issues.extend(e.issues)
            return None

    def json_path(v: object, path: Path) -> str | None:
        if not isinstance(v, str) or not v.startswith("$"):
            add(path, "path_invalid", f"expected a JSONPath starting with $, got {_js(v)}")
            return None
        try:
            parse_path(v)
        except SpecError as e:
            add(path, "path_invalid", e.issues[0].message if e.issues else str(e))
            return None
        return v

    def selector(v: object, path: Path) -> CompiledSelector | None:
        if not isinstance(v, Mapping):
            add(
                path,
                "type",
                "expected a selector: { tool, args? }, { approval: { tool?, status? } } or { event, where? }",
            )
            return None
        s = cast("Mapping[str, Any]", v)
        if "tool" in s:
            for k in s:
                if k not in ("tool", "args", "ok"):
                    add([*path, k], "unknown_key", "a tool selector has tool, args and ok")
            if "ok" in s and not isinstance(s["ok"], bool):
                add([*path, "ok"], "type", "expected true or false")
            ok: bool | None = s["ok"] if isinstance(s.get("ok"), bool) else None
            tools = str_list(s["tool"], [*path, "tool"], "a tool name or glob")
            args_m = matcher(s["args"], [*path, "args"]) if "args" in s else None
            if tools is None:
                return None
            tm = _glob_or_equals(tools)
            arg_keys: tuple[str, ...] | None
            if "args" not in s:
                arg_keys = ()
            elif isinstance(s["args"], Mapping) and not any(
                k in MATCHER_OPERATORS for k in cast("Mapping[str, object]", s["args"])
            ):
                arg_keys = tuple(cast("Mapping[str, object]", s["args"]))
            else:
                arg_keys = None

            def test_tool(e: EventDoc) -> Tri:
                name = e.get("tool_name")
                if e.get("type") != "tool_call" or not isinstance(name, str) or not tm.match(name).passed:
                    return "fail"
                if ok is not None and e.get("ok", True) is not ok:
                    return "fail"
                if args_m is None:
                    return "pass"
                args = e.get("args")
                return args_m.match(args if args is not None else {}).status

            return CompiledSelector(s, test_tool, arg_keys)
        if "approval" in s:
            for k in s:
                if k == "ok":
                    add([*path, k], "ok_not_allowed", "ok filters tool_call events; approval selectors use status")
                elif k != "approval":
                    add([*path, k], "unknown_key", "an approval selector has only approval")
            a = s["approval"]
            if not isinstance(a, Mapping):
                add([*path, "approval"], "type", "expected { tool?, status? }")
                return None
            am = cast("Mapping[str, Any]", a)
            for k in am:
                if k not in ("tool", "status"):
                    add([*path, "approval", k], "unknown_key", "expected tool or status")
            tools = str_list(am["tool"], [*path, "approval", "tool"], "a tool name or glob") if "tool" in am else None
            statuses = str_list(am["status"], [*path, "approval", "status"], "a status") if "status" in am else None
            for st in statuses or []:
                if st not in APPROVAL_STATUSES:
                    add(
                        [*path, "approval", "status"],
                        "enum",
                        f'unknown status "{st}"; expected {", ".join(APPROVAL_STATUSES)}',
                    )
            tm2 = _glob_or_equals(tools) if tools else None

            def test_approval(e: EventDoc) -> Tri:
                if e.get("type") != "approval":
                    return "fail"
                name = e.get("tool_name")
                if tm2 is not None and not (isinstance(name, str) and tm2.match(name).passed):
                    return "fail"
                status = e.get("status")
                if statuses is not None and not (isinstance(status, str) and status in statuses):
                    return "fail"
                return "pass"

            return CompiledSelector(s, test_approval, ())
        if "event" in s:
            for k in s:
                if k == "ok":
                    add([*path, k], "ok_not_allowed", "ok filters tool_call events only")
                elif k not in ("event", "where"):
                    add([*path, k], "unknown_key", "an event selector has event and where")
            etype = s["event"]
            if not isinstance(etype, str) or not etype:
                add([*path, "event"], "type", "expected an event type")
                return None
            where = matcher(s["where"], [*path, "where"]) if "where" in s else None

            def test_event(e: EventDoc) -> Tri:
                first: Tri = "pass" if e.get("type") == etype else "fail"
                return _and(first, where.match(e).status if where is not None else "pass")

            return CompiledSelector(s, test_event, None)
        add(path, "selector_invalid", "a selector needs tool, approval or event")
        return None

    if not isinstance(raw, list | tuple):
        add(at, "type", "expected a list of invariants")
        raise SpecError(issues)
    out: list[CompiledInvariant] = []
    names: set[str] = set()
    for i, inv_raw in enumerate(cast("Sequence[object]", raw)):
        path: list[str | int] = [*at, i]
        if not isinstance(inv_raw, Mapping):
            add(path, "type", "expected an invariant mapping")
            continue
        inv = cast("Mapping[str, Any]", inv_raw)
        for k in inv:
            if k not in _KEYS:
                add([*path, k], "unknown_key", f"unknown key; expected one of {', '.join(_KEYS)}")
        name = inv.get("name")
        if not isinstance(name, str) or not name:
            add([*path, "name"], "required", "an invariant needs a name")
        elif name in names:
            add([*path, "name"], "duplicate_name", f'invariant "{name}" is defined twice')
        else:
            names.add(name)
        kinds = [k for k in _KINDS if k in inv]
        if len(kinds) != 1:
            add(
                path,
                "operator_missing" if not kinds else "operator_ambiguous",
                "an invariant has exactly one of after, followed_by, limit, never",
            )
            continue
        kind = cast("InvariantKind", kinds[0])
        if kind == "never" and "each" in inv:
            add([*path, "each"], "unexpected", "never selects its own events; drop each")
        if kind != "never" and "each" not in inv:
            add([*path, "each"], "required", f"{kind} needs each: the guarded events")
        each = None if kind == "never" or "each" not in inv else selector(inv["each"], [*path, "each"])
        target_spec: object = inv[kind]
        spec_map = _as_map(target_spec)
        if kind == "followed_by" and spec_map is not None and "within" in spec_map:
            ts: dict[str, Any] = dict(spec_map)
            within = ts.pop("within")
            try:
                parse_duration(within)
            except (SpecError, TypeError):
                add([*path, kind, "within"], "duration_invalid", f"expected a duration, got {_js(within)}")
            target_spec = ts
        target_path: list[str | int] = [*path, kind]
        target = None if kind == "limit" else selector(target_spec, target_path)
        limit: LimitSpec | None = None
        if kind == "limit":
            lraw = inv["limit"]
            if not isinstance(lraw, Mapping):
                add([*path, "limit"], "type", "expected { max, by?, per? }")
            else:
                lm = cast("Mapping[str, Any]", lraw)
                for k in lm:
                    if k not in ("max", "by", "per", "sum"):
                        add([*path, "limit", k], "unknown_key", "expected max, by, per or sum")
                lsum = json_path(lm["sum"], [*path, "limit", "sum"]) if "sum" in lm else None
                mx = lm.get("max")
                if (
                    not _is_number(mx)
                    or not math.isfinite(cast("float", mx))
                    or cast("float", mx) < 0
                    or ("sum" not in lm and not float(cast("float", mx)).is_integer())
                ):
                    add([*path, "limit", "max"], "type", "expected a number >= 0 (an integer when counting)")
                by = json_path(lm["by"], [*path, "limit", "by"]) if "by" in lm else None
                per_ms: int | None = None
                if "per" in lm:
                    try:
                        per_ms = parse_duration(lm["per"])
                    except (SpecError, TypeError):
                        add(
                            [*path, "limit", "per"],
                            "duration_invalid",
                            f"expected a duration like 30s, 15m, 24h, got {_js(lm['per'])}",
                        )
                if _is_number(mx):
                    limit = LimitSpec(
                        max=cast("float", mx),
                        by=by,
                        sum=lsum,
                        per_ms=per_ms,
                        per=lm["per"] if per_ms is not None else None,
                    )
        same: list[SamePair] = []
        same_raw = inv.get("same")
        if isinstance(same_raw, Mapping):
            entries = list(cast("Mapping[str, object]", same_raw).items())
            if not entries:
                add([*path, "same"], "type", "expected a non-empty map of guarded path to other path")
            for g, o in entries:
                same.append(
                    SamePair(
                        guarded=json_path(g, [*path, "same", g]) or g,
                        other=json_path(o, [*path, "same", g]) or str(o),
                    )
                )
        elif "same" in inv:
            paths = str_list(same_raw, [*path, "same"], "a JSONPath, a list of them, or a map") or []
            for j, p in enumerate(paths):
                v = json_path(p, [*path, "same", *([j] if isinstance(same_raw, list | tuple) else [])]) or p
                same.append(SamePair(v, v))
        if "same" in inv and kind not in ("after", "not_after", "followed_by"):
            add([*path, "same"], "unexpected", "same correlates after, not_after and followed_by")
        if "scope" in inv and inv["scope"] not in INVARIANT_SCOPES:
            add([*path, "scope"], "enum", f"expected {', '.join(INVARIANT_SCOPES)}")
        if "effect" in inv and inv["effect"] not in ("deny", "ask"):
            add([*path, "effect"], "enum", "expected deny or ask")
        pos = locate(path) if locate else None
        warnings: tuple[SpecIssue, ...] = ()
        if kind in ("after", "not_after") and not same:
            warnings = (
                SpecIssue(
                    path=format_path(path),
                    code="invariant.uncorrelated",
                    message=f"{kind} has no same: one earlier event covers every later guarded event",
                    file=file,
                    line=pos[0] if pos else None,
                    column=pos[1] if pos else None,
                ),
            )
        scope = inv.get("scope")
        effect = inv.get("effect")
        out.append(
            CompiledInvariant(
                name=name if isinstance(name, str) else "",
                kind=kind,
                each=each,
                target=target,
                limit=limit,
                same=tuple(same),
                scope=scope if scope in INVARIANT_SCOPES else "thread",
                effect="ask" if effect == "ask" else "deny",
                doc=inv,
                warnings=warnings,
                source=(file, pos[0], pos[1]) if pos else ((file, None, None) if file is not None else None),
            )
        )
    if issues:
        raise SpecError(issues)
    return out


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
    "parse_invariants",
]
