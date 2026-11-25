"""Optional OpenTelemetry (DESIGN 9.3): ``opentelemetry-api`` when installed (the ``[otel]`` extra), a no-op
otherwise. Never installs an SDK. Args are never span attributes."""

from __future__ import annotations

import contextlib
import re
from collections.abc import Generator, Sequence
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from types import ModuleType

AttrValue = str | int | float | bool | Sequence[str]

_trace: ModuleType | None
try:  # pragma: no cover - depends on the environment
    from opentelemetry import trace as _otel_trace

    _trace = _otel_trace
except ImportError:  # pragma: no cover
    _trace = None

_TRACEPARENT = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})")


class SpanLike(Protocol):
    def set_attribute(self, key: str, value: AttrValue) -> None: ...
    def add_event(self, name: str, attributes: dict[str, AttrValue] | None = None) -> None: ...
    def record_error(self, error_type: str) -> None: ...
    def traceparent(self) -> str | None: ...


class _Noop:
    def set_attribute(self, key: str, value: AttrValue) -> None:
        return None

    def add_event(self, name: str, attributes: dict[str, AttrValue] | None = None) -> None:
        return None

    def record_error(self, error_type: str) -> None:
        return None

    def traceparent(self) -> str | None:
        return None


NOOP: SpanLike = _Noop()


class _Span:
    def __init__(self, span: Any) -> None:  # noqa: ANN401 - an opentelemetry Span
        self._span = span

    def set_attribute(self, key: str, value: AttrValue) -> None:
        self._span.set_attribute(key, list(value) if isinstance(value, tuple | list) else value)

    def add_event(self, name: str, attributes: dict[str, AttrValue] | None = None) -> None:
        self._span.add_event(name, attributes or {})

    def record_error(self, error_type: str) -> None:
        self._span.set_attribute("error.type", error_type)
        assert _trace is not None  # noqa: S101 - only built when the API is present
        self._span.set_status(_trace.Status(_trace.StatusCode.ERROR, error_type))

    def traceparent(self) -> str | None:
        c = self._span.get_span_context()
        if not c.is_valid:
            return None
        return f"00-{c.trace_id:032x}-{c.span_id:016x}-{int(c.trace_flags):02x}"


def _link(traceparent: str | None) -> list[Any]:
    if _trace is None or traceparent is None:
        return []
    m = _TRACEPARENT.fullmatch(traceparent)
    if not m:
        return []
    ctx = _trace.SpanContext(int(m[1], 16), int(m[2], 16), is_remote=True, trace_flags=_trace.TraceFlags(int(m[3], 16)))
    return [_trace.Link(ctx)]


@contextlib.contextmanager
def span(name: str, attributes: dict[str, AttrValue] | None = None, *, link: str | None = None) -> Generator[SpanLike]:
    """A span named ``name``, current while the block runs (child spans nest), or a no-op without the API."""
    if _trace is None:
        yield NOOP
        return
    tracer = _trace.get_tracer("viewportai.hitl", "0.1.0")
    attrs = {k: (list(v) if isinstance(v, tuple | list) else v) for k, v in (attributes or {}).items()}
    with tracer.start_as_current_span(name, attributes=attrs, links=_link(link), record_exception=False) as s:
        yield _Span(s)


__all__ = ["NOOP", "SpanLike", "span"]
