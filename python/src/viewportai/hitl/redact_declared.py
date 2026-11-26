"""Declared secrets (the redaction guarantee, DESIGN "Redaction guarantee"): fields declared secret are always masked,
in every shape. Declared in the tool's input schema (``"x-viewport-secret": true``, ``"writeOnly": true``,
``"format": "password"``, at any depth) or in the policy (``secrets:`` tool patterns to JSONPaths over the Action
document, e.g. ``$.args.card.number``). Scalars are masked by value; objects and arrays are masked whole, one marker
over their canonical JSON. Runs before the heuristics, and again after a custom redact function."""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping, Sequence
from typing import Any, cast

from viewportai.core import jcs, parse_path, query_path_nodes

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


def _combinators(s: Mapping[str, Any]) -> list[object]:
    out: list[object] = []
    for k in ("allOf", "anyOf", "oneOf"):
        if isinstance(s.get(k), list):
            out.extend(cast("list[object]", s[k]))
    return out


def _property_schemas(schema: object, out: dict[str, list[object]]) -> None:
    """Property schemas of an object schema, including those reached through allOf / anyOf / oneOf."""
    if not isinstance(schema, Mapping):
        return
    s = cast("Mapping[str, Any]", schema)
    props = s.get("properties")
    if isinstance(props, Mapping):
        for k, v in cast("Mapping[str, object]", props).items():
            out.setdefault(k, []).append(v)
    for x in _combinators(s):
        _property_schemas(x, out)


def _item_schemas(schema: object, out: list[object]) -> None:
    if not isinstance(schema, Mapping):
        return
    s = cast("Mapping[str, Any]", schema)
    items = s.get("items")
    if items is not None:
        out.extend(cast("list[object]", items) if isinstance(items, list) else [items])
    for x in _combinators(s):
        _item_schemas(x, out)


def _apply_schema(value: Any, schemas: Sequence[object], mark: Mark) -> Any:  # noqa: ANN401 - any JSON
    if any(_is_secret_schema(s) for s in schemas):
        return _mark_whole(value, mark)
    if isinstance(value, list):
        lst = cast("list[Any]", value)  # type: ignore[redundant-cast]
        items: list[object] = []
        for s in schemas:
            _item_schemas(s, items)
        return lst if not items else [_apply_schema(x, items, mark) for x in lst]
    if isinstance(value, dict):
        v = cast("dict[str, Any]", value)
        props: dict[str, list[object]] = {}
        for s in schemas:
            _property_schemas(s, props)
        if not props:
            return v
        return {k: _apply_schema(x, props[k], mark) if k in props else x for k, x in v.items()}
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
    out = args if input_schema is None else _apply_schema(args, [input_schema], mark)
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
