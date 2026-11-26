"""``gate.webhooks()``: one inbound handler for every channel with a receiver (DESIGN 6). An ASGI app for
Starlette/FastAPI (``app.mount("/hitl", gate.webhooks())``) and a plain ``handle(method, path, headers, body)`` for
anything else. The raw body is read (bounded) before anything parses it: signatures cover it."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl

from .channel import InboundRequest, InboundResponse, Receives

if TYPE_CHECKING:
    from ._gate import Gate

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]


def _json(status: int, body: object) -> InboundResponse:
    return InboundResponse(status, json.dumps(body), {"content-type": "application/json"})


class WebhookApp:
    """Routes ``/<channel name>/...`` to that channel's receiver (``/hitl/slack``, ``/api/hitl/webhook``)."""

    def __init__(self, gate: Gate, *, base_path: str = "", max_body_bytes: int = 1_000_000) -> None:
        self._gate = gate
        self._base = base_path.rstrip("/")
        self._max = max_body_bytes

    async def dispatch(self, request: InboundRequest) -> InboundResponse:
        """Route an already-read request. ``request.path`` is the full path (base path and channel included)."""
        path = request.path
        if self._base and path.startswith(self._base):
            path = path[len(self._base) :]
        segments = [s for s in path.split("/") if s]
        channels = self._gate._inbound_channels()  # pyright: ignore[reportPrivateUsage]
        idx = next((i for i, s in enumerate(segments) if isinstance(channels.get(s), Receives)), -1)
        if idx < 0:
            return _json(404, {"error": "not_found"})
        if len(request.body.encode()) > self._max:
            return _json(413, {"error": "too_large"})
        rest = "/" + "/".join(segments[idx + 1 :])
        inbound = InboundRequest(
            method=request.method.upper(),
            path=rest.rstrip("/"),
            headers={k.lower(): v for k, v in request.headers.items()},
            body=request.body,
            query=request.query,
        )
        return await self._gate._dispatch(channels[segments[idx]], inbound)  # pyright: ignore[reportPrivateUsage]

    async def handle(
        self, method: str, path: str, headers: Mapping[str, str], body: str | bytes, query: str = ""
    ) -> InboundResponse:
        """For any server: pass the method, the path (``/hitl/slack``), headers and the raw body."""
        text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
        if "?" in path and not query:
            path, _, query = path.partition("?")
        return await self.dispatch(InboundRequest(method, path, dict(headers), text, dict(parse_qsl(query))))

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """ASGI 3."""
        if scope["type"] == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        response: InboundResponse | None = None
        declared = headers.get("content-length", "0")
        if declared.isdigit() and int(declared) > self._max:
            response = _json(413, {"error": "too_large"})
        chunks: list[bytes] = []
        size = 0
        more = response is None
        while more:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            chunk: bytes = msg.get("body", b"")
            size += len(chunk)
            if size > self._max:
                response = _json(413, {"error": "too_large"})
                break
            chunks.append(chunk)
            more = bool(msg.get("more_body", False))
        if response is None:
            path: str = scope.get("path", "/")
            root: str = scope.get("root_path", "")
            if root and path.startswith(root):
                path = path[len(root) :]
            response = await self.handle(
                scope.get("method", "GET"),
                path,
                headers,
                b"".join(chunks),
                scope.get("query_string", b"").decode("latin-1"),
            )
        await send(
            {
                "type": "http.response.start",
                "status": response.status,
                "headers": [(k.encode("latin-1"), v.encode("latin-1")) for k, v in response.headers.items()],
            }
        )
        await send({"type": "http.response.body", "body": response.body.encode()})


__all__ = ["WebhookApp"]
