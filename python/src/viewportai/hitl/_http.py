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
from typing import Any, TypeAlias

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


def render_args(args: object, max_chars: int) -> tuple[str, bool]:
    """Pretty JSON for humans, truncated by code points with a label (the digest identifies the full args)."""
    full = json.dumps(args, indent=2, ensure_ascii=False)
    if len(full) <= max_chars:
        return full, False
    return f"{full[:max_chars]}\n... (truncated; the digest covers the full args)", True


__all__ = ["HttpResponse", "Transport", "default_transport", "env", "render_args", "required"]
