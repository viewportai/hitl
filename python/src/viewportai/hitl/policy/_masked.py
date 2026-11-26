"""Review H6-4: messages about values that are masked in this action (declared secrets and heuristically masked
values) never embed the value. Failure lines for such paths are rebuilt from the structured MatchFailure (path,
operator, status) and the value's type, not by string replacement."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, cast

from viewportai.core import format_path, jcs, join_path

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from viewportai.core import MatchFailure, PathSegment

    from .._types import Action


@dataclass(frozen=True, slots=True)
class Masked:
    paths: frozenset[str]
    """Paths over the match target (``args.card``, ``args.items[2]``) whose value the redacted args do not show."""
    types: dict[str, str] = field(default_factory=dict[str, str])
    """The type of every node under ``args``, by path."""
    values: tuple[str, ...] = ()
    """String forms of the masked values (4+ characters), as a second check on messages."""


def _type_of(v: object) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int | float):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list | tuple):
        return "array"
    if isinstance(v, dict):
        return "object"
    return "object"


def _text(v: object) -> str:
    if isinstance(v, str):
        return v
    try:
        return jcs(v)
    except Exception:
        return str(v)


def _leaves(v: object, out: list[str]) -> None:
    if isinstance(v, list | tuple):
        for x in cast("list[object]", v):
            _leaves(x, out)
    elif isinstance(v, dict):
        for x in cast("dict[str, object]", v).values():
            _leaves(x, out)
    elif v is not None:
        s = _text(v)
        if len(s) >= 4:
            out.append(s)


def masked_paths(original: Any, redacted: Any) -> Masked | None:  # noqa: ANN401 - args are any JSON
    """Compare the args with their redacted form: every node the redaction changed is masked. None when none."""
    paths: set[str] = set()
    types: dict[str, str] = {}
    values: list[str] = []
    missing = object()

    def walk(o: object, r: object, at: list[PathSegment]) -> None:
        path = format_path(at)
        types[path] = _type_of(o)
        ol: list[object] | None = cast("list[object]", o) if isinstance(o, list) else None
        rl: list[object] | None = cast("list[object]", r) if isinstance(r, list) else None
        if ol is not None and rl is not None and len(ol) == len(rl):
            for i, (x, y) in enumerate(zip(ol, rl, strict=True)):
                walk(x, y, [*at, i])
            return
        if ol is not None:
            for i, x in enumerate(ol):
                types[format_path([*at, i])] = _type_of(x)
        od: dict[str, object] | None = cast("dict[str, object]", o) if isinstance(o, dict) else None
        rd: dict[str, object] | None = cast("dict[str, object]", r) if isinstance(r, dict) else None
        if od is not None and rd is not None:
            for k, x in od.items():
                walk(x, rd.get(k, missing), [*at, k])
            return
        if r is not missing and type(o) is type(r) and o == r:  # pyright: ignore[reportUnknownArgumentType]
            return
        paths.add(path)
        _leaves(o, values)  # pyright: ignore[reportUnknownArgumentType]

    walk(original, redacted, ["args"])
    return Masked(frozenset(paths), types, tuple(values)) if paths else None


def _under(path: str, parent: str) -> bool:
    return parent in ("", path) or path.startswith(f"{parent}.") or path.startswith(f"{parent}[")


def touches_masked(masked: Masked, path: str) -> bool:
    """Does a failure at ``path`` concern a masked value (the value itself, inside it, or a container holding it)?"""
    return any(_under(path, m) or _under(m, path) for m in masked.paths)


def _article(t: str) -> str:
    return f"an {t}" if t[:1] in "aeiou" else f"a {t}"


_SCHEMA_LOCATION: Final = re.compile(r"does not match the schema: ([^\s:]+): ")


def failure_line(f: MatchFailure, masked: Masked | None) -> str:
    """``path: message``, or for a masked path a message rebuilt from the failure's structure without the value."""
    if masked is None:
        return f"{f.path or 'value'}: {f.message}"
    # A json_schema failure names the first failing instance location in its message: use it as the path.
    m = _SCHEMA_LOCATION.match(f.message) if f.operator == "json_schema" else None
    path = join_path(f.path, m.group(1)) if m is not None else f.path
    if not touches_masked(masked, path) and not any(v in f.message for v in masked.values):
        return f"{f.path or 'value'}: {f.message}"
    where = path or "value"
    t = masked.types.get(path)
    verdict = "could not be decided" if f.status == "unknown" else "did not match"
    return f"{where}: {f.operator} {verdict}{f' on {_article(t)}' if t else ''} (value masked)"


_PROBE_KEY: Final = "viewport-hitl-mask-probe-0000000000000000"
"""A throwaway key: only which values the redaction changes matters here."""


def masked_for_action(
    action: Action, secret_paths: Sequence[str], schemas: Sequence[Mapping[str, Any]] = ()
) -> Masked | None:
    """The paths the default redaction masks in this action (M7-1): input schema secrets, the policy's ``secrets:``
    paths and the default rules. The policy engine uses it when the caller (the gate) does not say, so ``explain`` and
    ``test`` never print a declared secret either."""
    from ..redact import redact_secrets, redaction_marker
    from ..redact_declared import mask_declared

    def mark(v: str) -> str:
        return redaction_marker(v, _PROBE_KEY)

    try:
        out: Any = copy.deepcopy(action.args)
        for schema in schemas:
            out = mask_declared(out, mark, input_schema=schema)
        out = mask_declared(out, mark, paths=secret_paths)
        scope: Mapping[str, Any] | None = (
            None if not schemas else schemas[0] if len(schemas) == 1 else {"allOf": list(schemas)}
        )
        return masked_paths(action.args, redact_secrets(out, _PROBE_KEY, input_schema=scope))
    except Exception:
        # Unredactable args: withhold every value.
        return masked_paths(action.args, "[redacted]")


__all__ = ["Masked", "failure_line", "masked_for_action", "masked_paths", "touches_masked"]
