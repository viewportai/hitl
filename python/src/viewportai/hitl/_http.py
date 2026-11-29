"""A tiny injectable HTTP transport for channels: ``httpx`` when installed (the ``[slack]`` extra), else the standard
library on a worker thread. Tests pass their own transport."""

from __future__ import annotations

import asyncio
import json
import os
import urllib.error
import urllib.request
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, NamedTuple, TypeAlias, cast

from ._errors import HitlError


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """What a ``Transport`` returns: the status and the body text. Pass ``transport=`` to Slack and webhook channels
    to route their HTTP calls (proxies, retries, tests)."""

    status: int
    text: str
    headers: Mapping[str, str] = field(default_factory=dict[str, str])
    """Response headers, names lowercased (the Console channel verifies signatures on them)."""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def json(self) -> Any:  # noqa: ANN401 - JSON
        try:
            return json.loads(self.text)
        except ValueError:
            return {}


Transport: TypeAlias = Callable[[str, str, Mapping[str, str], str], Awaitable[HttpResponse]]
"""``await transport(method, url, headers, body)``."""


def _urllib(method: str, url: str, headers: Mapping[str, str], body: str) -> HttpResponse:
    if not url.startswith(("https://", "http://")):
        raise HitlError("hitl.channel_config", f"unsupported URL {url!r}")
    data = body.encode() if body or method not in ("GET", "HEAD") else None
    req = urllib.request.Request(url, data=data, headers=dict(headers), method=method)  # noqa: S310 - scheme checked
    try:
        with urllib.request.urlopen(req, timeout=15) as res:  # noqa: S310 - scheme checked
            heads = {k.lower(): v for k, v in res.headers.items()}
            return HttpResponse(res.status, res.read().decode("utf-8", "replace"), heads)
    except urllib.error.HTTPError as e:
        return HttpResponse(e.code, e.read().decode("utf-8", "replace"), {k.lower(): v for k, v in e.headers.items()})


async def default_transport(method: str, url: str, headers: Mapping[str, str], body: str) -> HttpResponse:
    try:
        import httpx
    except ImportError:
        return await asyncio.to_thread(_urllib, method, url, headers, body)
    async with httpx.AsyncClient(timeout=15) as client:
        content = body.encode() if body or method not in ("GET", "HEAD") else None
        r = await client.request(method, url, headers=dict(headers), content=content)
        return HttpResponse(r.status_code, r.text, {k.lower(): v for k, v in r.headers.items()})


def env(name: str) -> str | None:
    v = os.environ.get(name)
    return v or None


def required(value: str | None, what: str, env_name: str) -> str:
    if not value:
        raise HitlError("hitl.channel_config", f"{what} is required: pass it in code or set {env_name}")
    return value


MIN_FIELD_CHARS = 40
"""The shortest a cut value gets: below it a card cannot show every key and must not offer Approve."""


class RenderedArgs(NamedTuple):
    text: str
    truncated: bool
    fits: bool
    """False when even the smallest cap is too long: the reviewer cannot see every key."""


def _cut_value(text: str, b: int) -> str:
    """A value cut to ``b`` code points, with what was left out."""
    if len(text) <= b:
        return text
    return f"{text[:b]}\N{HORIZONTAL ELLIPSIS}({len(text) - b} more chars; full value covered by the digest)"


def render_args(args: object, max_chars: int, ok: Callable[[str], bool] | None = None) -> RenderedArgs:
    """Pretty JSON for humans that always shows every top-level key: when the whole does not fit, each value is cut to
    the same cap (the largest that fits, never under ``MIN_FIELD_CHARS`` code points) with a note of what was left
    out; the digest covers the full args. ``ok`` adds a size test of the caller's own (Slack measures the escaped
    text)."""

    def fits_in(t: str) -> bool:
        return len(t) <= max_chars and (ok is None or ok(t))

    full = json.dumps(args, indent=2, ensure_ascii=False)
    if fits_in(full):
        return RenderedArgs(full, False, True)

    def largest(lo: int, hi: int, render: Callable[[int], str]) -> int:
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if fits_in(render(mid)):
                lo = mid
            else:
                hi = mid - 1
        return lo

    if not isinstance(args, Mapping):  # no keys to keep: one value, cut like a field
        b = largest(0, len(full), lambda n: _cut_value(full, n))
        return RenderedArgs(_cut_value(full, b), True, True)
    entries = [
        (json.dumps(str(k), ensure_ascii=False), json.dumps(v, indent=2, ensure_ascii=False).replace("\n", "\n  "))
        for k, v in cast("Mapping[object, object]", args).items()
    ]

    def render(b: int) -> str:
        return "{\n" + ",\n".join(f"  {k}: {_cut_value(v, b)}" for k, v in entries) + "\n}"

    if not fits_in(render(MIN_FIELD_CHARS)):
        return RenderedArgs(render(MIN_FIELD_CHARS), True, False)
    longest = max((len(v) for _, v in entries), default=0)
    return RenderedArgs(render(largest(MIN_FIELD_CHARS, longest, render)), True, True)


__all__ = [
    "MIN_FIELD_CHARS",
    "HttpResponse",
    "RenderedArgs",
    "Transport",
    "default_transport",
    "env",
    "render_args",
    "required",
]
