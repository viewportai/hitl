"""Declared secrets (the redaction guarantee, DESIGN "Redaction guarantee"): fields declared secret are always masked,
in every shape. Declared in the tool's input schema (``"x-viewport-secret": true``, ``"writeOnly": true``,
``"format": "password"``, at any depth) or in the policy (``secrets:`` tool patterns to JSONPaths over the Action
document, e.g. ``$.args.card.number``). Scalars are masked by value; objects and arrays are masked whole, one marker
over their canonical JSON. Runs before the heuristics, and again after a custom redact function."""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final, cast
from urllib.parse import unquote

from viewportai.core import compile_matcher, jcs, parse_path, query_path_nodes

Mark = Callable[[str], str]


def _is_secret_schema(s: object) -> bool:
    if not isinstance(s, Mapping):
        return False
    m = cast("Mapping[str, Any]", s)
    return m.get("x-viewport-secret") is True or m.get("writeOnly") is True or m.get("format") == "password"


def _mark_whole(v: Any, mark: Mark) -> Any:  # noqa: ANN401 - any JSON
    """The marker for a whole declared value: scalars by value, objects and arrays by their JCS. Null stays null."""
    if v is None:
        return v
    if isinstance(v, str):
        return mark(v)
    try:
        return mark(jcs(v))
    except Exception:
        return mark(str(v))


_UNRESOLVED: Final[Mapping[str, Any]] = {"x-viewport-secret": True}
"""Marks a schema that must be treated as secret because it cannot be resolved (fail closed)."""


def _resolve_ref(ref: str, root: object) -> object:
    """Resolve a local ``$ref`` (``#/...`` JSON pointer) against the root schema; remote or broken refs are secret."""
    if not ref.startswith("#"):
        return _UNRESOLVED
    node: object = root
    for raw in ref[1:].split("/")[1:]:
        key = unquote(raw).replace("~1", "/").replace("~0", "~")
        if isinstance(node, Mapping):
            m = cast("Mapping[str, object]", node)
            if key not in m:
                return _UNRESOLVED
            node = m[key]
        elif isinstance(node, list):
            lst = cast("list[object]", node)
            if not key.isdigit() or int(key) >= len(lst):
                return _UNRESOLVED
            node = lst[int(key)]
        else:
            return _UNRESOLVED
    return node


def _expand(schema: object, root: object, seen: frozenset[str] = frozenset()) -> list[object]:
    """The flat set of schemas that apply at one location: itself, its ``$ref`` target, every ``allOf`` / ``anyOf``
    / ``oneOf`` branch, and ``if`` / ``then`` / ``else`` (all three: masking more is the safe side), with a cycle guard
    on refs. A location is secret when ANY of them is."""
    if not isinstance(schema, Mapping):
        return []
    s = cast("Mapping[str, Any]", schema)
    out: list[object] = [s]
    ref = s.get("$ref")
    if isinstance(ref, str):
        if ref in seen:
            return out
        out.extend(_expand(_resolve_ref(ref, root), root, seen | {ref}))
    for k in ("allOf", "anyOf", "oneOf"):
        if isinstance(s.get(k), list):
            for b in cast("list[object]", s[k]):
                out.extend(_expand(b, root, seen))
    for k in ("if", "then", "else"):
        if k in s:
            out.extend(_expand(s[k], root, seen))
    return out


def _compiled(pattern: str) -> Callable[[str], bool] | None:
    """A patternProperties regex (RE2, through core's matcher), or None when it cannot be compiled."""
    try:
        m = compile_matcher({"regex": pattern})
    except Exception:
        return None
    return lambda key: m.match(key).passed


def _member_schemas(schemas: Sequence[object], key: str) -> list[object]:
    """The schemas that apply to member ``key`` of an object governed by ``schemas``."""
    out: list[object] = []
    for schema in schemas:
        if not isinstance(schema, Mapping):
            continue
        s = cast("Mapping[str, Any]", schema)
        matched = False
        props = s.get("properties")
        if isinstance(props, Mapping) and key in props:
            out.append(cast("Mapping[str, object]", props)[key])
            matched = True
        pattern_props = s.get("patternProperties")
        if isinstance(pattern_props, Mapping):
            for pattern, ps in cast("Mapping[str, object]", pattern_props).items():
                test = _compiled(pattern)
                # An unusable pattern could have matched: treat its schema as applying (fail closed).
                if test is None or test(key):
                    out.append(ps if test is not None else _UNRESOLVED)
                    matched = True
        if not matched:
            for k in ("additionalProperties", "unevaluatedProperties"):
                if k in s and not isinstance(s[k], bool):
                    out.append(s[k])
    return out


def _dependent_schemas(schemas: Sequence[object], value: Mapping[str, Any]) -> list[object]:
    """The schemas that apply to the whole object because of ``dependentSchemas`` triggered by present keys."""
    out: list[object] = []
    for schema in schemas:
        if isinstance(schema, Mapping):
            deps = cast("Mapping[str, Any]", schema).get("dependentSchemas")
            if isinstance(deps, Mapping):
                out.extend(ds for k, ds in cast("Mapping[str, object]", deps).items() if k in value)
    return out


def _element_schemas(schemas: Sequence[object], i: int) -> list[object]:
    """The schemas that apply to element ``i`` of an array governed by ``schemas``."""
    out: list[object] = []
    for schema in schemas:
        if not isinstance(schema, Mapping):
            continue
        s = cast("Mapping[str, Any]", schema)
        items = s.get("items")
        prefix: list[object] = (
            cast("list[object]", s["prefixItems"])
            if isinstance(s.get("prefixItems"), list)
            else cast("list[object]", items)
            if isinstance(items, list)
            else []
        )
        if i < len(prefix):
            out.append(prefix[i])
        elif isinstance(items, Mapping):
            out.append(cast("Mapping[str, object]", items))
        elif isinstance(items, list) and "additionalItems" in s and not isinstance(s["additionalItems"], bool):
            out.append(s["additionalItems"])
        if isinstance(s.get("contains"), Mapping):
            out.append(s["contains"])
    return out


def _apply_schema(value: Any, schemas0: Sequence[object], root: object, mark: Mark) -> Any:  # noqa: ANN401 - any JSON
    schemas = [x for s in schemas0 for x in _expand(s, root)]
    if any(_is_secret_schema(s) for s in schemas):
        return _mark_whole(value, mark)
    if isinstance(value, list):
        lst = cast("list[Any]", value)  # type: ignore[redundant-cast]
        return [_apply_schema(x, _element_schemas(schemas, i), root, mark) for i, x in enumerate(lst)]
    if isinstance(value, dict):
        v = cast("dict[str, Any]", value)
        deps = [x for s in _dependent_schemas(schemas, v) for x in _expand(s, root)]
        if any(_is_secret_schema(s) for s in deps):
            return _mark_whole(value, mark)
        schemas = [*schemas, *deps]
        out: dict[str, Any] = {}
        for k, x in v.items():
            ms = _member_schemas(schemas, k)
            out[k] = _apply_schema(x, ms, root, mark) if ms else x
        return out
    return value


def _mask_at(doc: dict[str, Any], segs: list[str | int], mark: Mark) -> None:
    parent: object = doc
    for seg in segs[:-1]:
        if isinstance(parent, dict) and seg in parent:
            parent = cast("dict[Any, object]", parent)[seg]
        elif isinstance(parent, list) and isinstance(seg, int) and 0 <= seg < len(cast("list[object]", parent)):
            parent = cast("list[object]", parent)[seg]
        else:
            return
    last = segs[-1]
    if isinstance(parent, dict) and last in parent:
        d = cast("dict[Any, Any]", parent)  # type: ignore[redundant-cast]
        d[last] = _mark_whole(d[last], mark)
    elif isinstance(parent, list) and isinstance(last, int):
        lst = cast("list[Any]", parent)  # type: ignore[redundant-cast]
        if 0 <= last < len(lst):
            lst[last] = _mark_whole(lst[last], mark)


def check_secret_path(path: str) -> None:
    """Validate a declared secret path (a JSONPath over the Action document). Raises core's ``SpecError``."""
    parse_path(path)


def mask_declared(
    args: Any,  # noqa: ANN401 - any JSON
    mark: Mark,
    *,
    input_schema: object = None,
    paths: Sequence[str] = (),
) -> Any:  # noqa: ANN401 - any JSON
    """Mask declared secrets in ``args``. ``paths`` are JSONPaths over the Action document (``{"args": ...}``); only
    nodes inside ``args`` are masked. Returns a new value."""
    out = args if input_schema is None else _apply_schema(args, [input_schema], input_schema, mark)
    if paths:
        doc: dict[str, Any] = {"args": copy.deepcopy(out)}
        for p in paths:
            try:
                nodes = query_path_nodes(doc, p)
            except Exception:  # noqa: S112 - paths are validated at policy load; a bad one masks nothing more
                continue
            # Deepest first, so masking a parent whole never hides a child path being set afterwards.
            for n in sorted(nodes, key=lambda n: -len(n.segments)):
                segs = list(n.segments)
                if not segs or segs[0] != "args":
                    continue
                if len(segs) == 1:
                    doc["args"] = _mark_whole(doc["args"], mark)
                    continue
                _mask_at(doc, segs, mark)
        out = doc["args"]
    return out


__all__ = ["check_secret_path", "mask_declared"]
