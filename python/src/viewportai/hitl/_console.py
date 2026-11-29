"""``hitl.console(...)``: approvals answered in Viewport Console.

One setting, ``VIEWPORT_HITL_CONSOLE_URL=<scheme>://<source_id>:<delivery_secret>@<host>[/<base>]?k=<public key>``:

- Deliveries (``approval.requested``, ``approval.decided``) are POSTed to ``<base>/hooks/hitl/<source_id>``, signed
  per Standard Webhooks with the delivery secret (HMAC, ``v1,``). Signed approve/deny links are never sent.
- Reviews come back to ``gate.webhooks()`` under ``/<channel name>`` (default ``/console``) signed by Console with an
  Ed25519 key that never leaves Console (``v1a,``); the gate holds only the public key, so a reader of the app's env
  can deliver requests but cannot forge answers. ``by`` is forced into ``<channel name>:<user>`` (default
  ``console:<user>``), every message has a checked ``type``, and the review id is ``<channel name>:<webhook-id>``, so a
  replay is a duplicate.
- Status pull both ways: the gate asks Console (``GET .../approvals/<id>``, HMAC-signed; the answer must be
  Ed25519-signed and about the same approval), and Console asks the gate (Ed25519-signed; the answer is HMAC-signed).

Explicit options win over the environment; ``VIEWPORT_HITL_CONSOLE_PUBLIC_KEY`` and the URL's ``k`` must agree.
Ed25519 needs the ``sign`` extra (from a hitl checkout: ``uv sync --extra sign``)."""

from __future__ import annotations

import json
import math
import re
import time
from typing import TYPE_CHECKING, Any, Final, cast
from urllib.parse import parse_qs, quote, unquote, urlsplit

from viewportai.core import iso_timestamp, new_id

from ._errors import HitlError
from ._http import Transport, default_transport, env
from ._types import ReviewInput
from .channel import InboundRequest, InboundResponse, InboundReview, Rejected, StatusQuery, Verified
from .crypto import (
    DEFAULT_TOLERANCE_S,
    ed25519_public_key,
    from_base64,
    standard_webhook_headers,
    status_request_payload,
    verify_ed25519_webhook,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from ._types import Approval, Delivery
    from .approval import ApprovalRequest

CONSOLE_URL_ENV: Final = "VIEWPORT_HITL_CONSOLE_URL"
CONSOLE_PUBLIC_KEY_ENV: Final = "VIEWPORT_HITL_CONSOLE_PUBLIC_KEY"
_SOURCE_ID: Final = re.compile(r"[A-Za-z0-9_-]{1,128}")
_CONTROL: Final = re.compile(r"[\u0000-\u001f\u007f-\u009f]")


def _config(message: str) -> HitlError:
    return HitlError("hitl.channel_config", f"console channel: {message}")


class ConsoleUrl:
    """A parsed ``VIEWPORT_HITL_CONSOLE_URL``."""

    __slots__ = ("endpoint", "public_key", "secret", "source_id")

    def __init__(self, endpoint: str, source_id: str, secret: str, public_key: str | None) -> None:
        self.endpoint = endpoint
        """Where Console listens, without credentials or query: ``https://console.example.com/base``."""
        self.source_id = source_id
        self.secret = secret
        self.public_key = public_key
        """The URL's ``k``, when present."""

    def __repr__(self) -> str:  # never the secret
        return f"ConsoleUrl(endpoint={self.endpoint!r}, source_id={self.source_id!r})"


def parse_console_url(text: str) -> ConsoleUrl:
    """Parse a ``VIEWPORT_HITL_CONSOLE_URL``. Raises ``hitl.channel_config`` naming what is wrong (never the secret)."""
    try:
        u = urlsplit(text)
        host = u.hostname
        port = u.port
    except ValueError as e:
        raise _config("the URL is not valid; expected <scheme>://<source_id>:<secret>@<host>?k=<public key>") from e
    if u.scheme not in ("https", "http"):
        raise _config("the URL must be http or https")
    if not host:
        raise _config("the URL is not valid; expected <scheme>://<source_id>:<secret>@<host>?k=<public key>")
    source_id = unquote(u.username or "")
    secret = unquote(u.password or "")
    if not _SOURCE_ID.fullmatch(source_id):
        raise _config("the URL needs the source id as its user name")
    if not secret:
        raise _config("the URL needs the delivery secret as its password")
    ks = parse_qs(u.query, keep_blank_values=True).get("k")
    k = ks[0].replace(" ", "+") if ks and ks[0] else None
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return ConsoleUrl(f"{u.scheme}://{netloc}{u.path.rstrip('/')}", source_id, secret, k)


def _same_key(a: str, b: str) -> bool:
    def norm(t: str) -> str:
        t = t.strip().replace(" ", "+")
        t = t.removeprefix("whpk_")
        try:
            return from_base64(t).hex()
        except ValueError:
            return t

    return norm(a) == norm(b)


def _resolve(url: str | None, public_key: object) -> tuple[ConsoleUrl, object]:
    raw = url if url is not None else env(CONSOLE_URL_ENV)
    if raw is None:
        raise _config(f"set {CONSOLE_URL_ENV} or pass url")
    parsed = parse_console_url(raw)
    if public_key is not None:
        return parsed, public_key
    if url is not None and parsed.public_key is not None:
        return parsed, parsed.public_key
    from_env = env(CONSOLE_PUBLIC_KEY_ENV)
    if from_env is not None and parsed.public_key is not None and not _same_key(from_env, parsed.public_key):
        raise _config(f"{CONSOLE_PUBLIC_KEY_ENV} and the URL's k disagree; remove one")
    key = from_env if from_env is not None else parsed.public_key
    if key is None:
        raise _config(f"Console's review key is required: the URL's k, {CONSOLE_PUBLIC_KEY_ENV}, or public_key")
    return parsed, key


def console_by(by: object, name: str = "console") -> str | None:
    """A Console user id as ``by``: always in the channel's namespace (``<channel name>:<user>``, default
    ``console:``), printable, bounded. ``None`` when unusable."""
    if not isinstance(by, str):
        return None
    user = by.removeprefix(f"{name}:")
    if not user.strip() or len(user) > 256 or _CONTROL.search(user):
        return None
    return f"{name}:{user}"


def _to_review(d: object, review_id: str, name: str = "console") -> ReviewInput | str:
    """One review message from Console (``data`` of ``approval.review``, or an entry of ``approval.status`` reviews)."""
    if not isinstance(d, dict):
        return "expected an object"
    m = cast("dict[str, Any]", d)
    if m.get("answer") not in ("approve", "deny"):
        return "answer must be approve or deny"
    by = console_by(m.get("by"), name)
    if by is None:
        return "by must be a Console user id"
    digest = m.get("digest")
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        return "digest is required"
    return ReviewInput(
        id=review_id,
        answer=m["answer"],
        by=by,
        digest=digest,
        reason=m["reason"] if isinstance(m.get("reason"), str) else None,
        message=m["message"] if isinstance(m.get("message"), str) else None,
        edited_args=m.get("edited_args") if m["answer"] == "approve" else None,
    )


class ConsoleReceiver:
    def __init__(self, channel: ConsoleChannel) -> None:
        self._c = channel

    async def verify(self, request: InboundRequest, now: float) -> Verified | Rejected:
        if request.method != "POST":
            return Rejected(405, "hitl.method_not_allowed", "POST only")
        try:
            key = self._c.public_key()
        except (ValueError, HitlError) as e:
            return Rejected(401, "hitl.signature_invalid", str(e))
        check = verify_ed25519_webhook(key, request.headers, request.body, now, self._c.tolerance_s)
        if not check.ok:
            return Rejected(401, check.code or "hitl.signature_invalid", check.reason or "")
        return Verified(request)

    async def parse(self, verified: Verified) -> InboundReview | InboundResponse:
        try:
            body: object = json.loads(verified.request.body)
        except ValueError:
            return InboundResponse(400, "body is not JSON")
        if not isinstance(body, dict) or cast("dict[str, Any]", body).get("type") != "approval.review":
            return InboundResponse(400, 'expected type "approval.review"')
        d = cast("dict[str, Any]", body).get("data")
        if not isinstance(d, dict) or not isinstance(cast("dict[str, Any]", d).get("approval_id"), str):
            return InboundResponse(400, "data.approval_id is required")
        data = cast("dict[str, Any]", d)
        review = _to_review(data, f"{self._c.name}:{verified.request.header('webhook-id')}", self._c.name)
        if isinstance(review, str):
            return InboundResponse(400, review)
        return InboundReview(approval_id=data["approval_id"], review=review)

    async def verify_status(self, request: InboundRequest, approval_id: str, now: float) -> Verified | Rejected:
        try:
            key = self._c.public_key()
        except (ValueError, HitlError) as e:
            return Rejected(401, "hitl.signature_invalid", str(e))
        check = verify_ed25519_webhook(
            key, request.headers, status_request_payload(approval_id), now, self._c.tolerance_s
        )
        if not check.ok:
            return Rejected(401, check.code or "hitl.signature_invalid", check.reason or "")
        return Verified(request)

    async def status_reply(self, status: Mapping[str, Any], verified: Verified) -> InboundResponse:
        now = self._c.now()
        body = json.dumps(
            {"type": "approval.status", "timestamp": iso_timestamp(now), "data": dict(status)}, separators=(",", ":")
        )
        headers = standard_webhook_headers(self._c.url.secret, new_id("msg"), math.floor(now / 1000), body)
        return InboundResponse(200, body, {"content-type": "application/json", **headers})


class ConsoleChannel:
    """The Console channel: deliver, update, receive Ed25519-signed reviews, and pull status."""

    def __init__(
        self,
        *,
        url: str | None = None,
        public_key: str | bytes | object | None = None,
        name: str = "console",
        transport: Transport | None = None,
        now: Callable[[], float] | None = None,
        tolerance_s: float = DEFAULT_TOLERANCE_S,
    ) -> None:
        self.url, key = _resolve(url, public_key)
        self._name = name
        self.transport: Transport = transport or default_transport
        self._now = now or (lambda: time.time() * 1000)
        self.tolerance_s = tolerance_s
        # A bad key surfaces at start, not at the first review.
        self._key: object = ed25519_public_key(cast("Any", key))
        self._hooks = f"{self.url.endpoint}/hooks/hitl/{quote(self.url.source_id, safe='')}"
        self._receiver = ConsoleReceiver(self)

    @property
    def name(self) -> str:
        return self._name

    def now(self) -> float:
        return self._now()

    def public_key(self) -> Any:  # noqa: ANN401 - a cryptography Ed25519PublicKey
        return self._key

    def receiver(self) -> ConsoleReceiver:
        return self._receiver

    async def _post(self, kind: str, data: object) -> str:
        msg_id = new_id("msg")
        now = self._now()
        body = json.dumps({"type": kind, "timestamp": iso_timestamp(now), "data": data}, separators=(",", ":"))
        headers = standard_webhook_headers(self.url.secret, msg_id, math.floor(now / 1000), body)
        res = await self.transport("POST", self._hooks, {"content-type": "application/json", **headers}, body)
        if not res.ok:
            raise HitlError("hitl.channel_failed", f"Console answered {res.status} to {kind}")
        return msg_id

    async def deliver(self, request: ApprovalRequest) -> str | None:
        # Signed approve/deny links grant whoever holds them: Console never needs them, so they are never sent.
        data = request.to_json()
        data.pop("links", None)
        return await self._post("approval.requested", data)

    async def update(self, approval: Approval, deliveries: Sequence[Delivery]) -> None:
        await self._post(
            "approval.decided",
            {
                "approval_id": approval.id,
                "status": approval.status,
                "decided_by": approval.decided_by,
                "decided_at": approval.decided_at,
                "message": approval.message,
            },
        )

    async def status(self, query: StatusQuery) -> Sequence[ReviewInput]:
        now = self._now()
        headers = standard_webhook_headers(
            self.url.secret, new_id("msg"), math.floor(now / 1000), status_request_payload(query.approval_id)
        )
        res = await self.transport("GET", f"{self._hooks}/approvals/{quote(query.approval_id, safe='')}", headers, "")
        if res.status == 404:
            return []
        if not res.ok:
            raise HitlError("hitl.channel_failed", f"Console answered {res.status} to a status pull")
        check = verify_ed25519_webhook(self._key, res.headers, res.text, self._now(), self.tolerance_s)
        if not check.ok:
            raise HitlError(
                check.code or "hitl.signature_invalid",
                f"Console's status answer is not signed by Console: {check.reason}",
            )
        try:
            doc: object = json.loads(res.text)
        except ValueError as e:
            raise HitlError("hitl.channel_failed", "Console's status answer is not JSON") from e
        if not isinstance(doc, dict) or cast("dict[str, Any]", doc).get("type") != "approval.status":
            raise HitlError("hitl.channel_failed", 'expected type "approval.status"')
        data = cast("dict[str, Any]", doc).get("data")
        if not isinstance(data, dict):
            raise HitlError("hitl.channel_failed", 'expected type "approval.status"')
        d = cast("dict[str, Any]", data)
        if d.get("approval_id") != query.approval_id:
            raise HitlError("hitl.channel_failed", "Console's status answer is for another approval")
        raw = d.get("reviews")
        out: list[ReviewInput] = []
        for r in cast("list[object]", raw) if isinstance(raw, list) else []:
            if not isinstance(r, dict):
                continue
            entry = cast("dict[str, Any]", r)
            rid = entry.get("id")
            if not isinstance(rid, str) or not rid:
                continue
            review = _to_review(entry, f"{self._name}:{rid}", self._name)
            if not isinstance(review, str):
                out.append(review)
        return out


def console(
    *,
    url: str | None = None,
    public_key: str | bytes | object | None = None,
    name: str = "console",
    transport: Transport | None = None,
    now: Callable[[], float] | None = None,
    tolerance_s: float = DEFAULT_TOLERANCE_S,
) -> ConsoleChannel:
    """``hitl.console()`` from ``VIEWPORT_HITL_CONSOLE_URL`` (explicit options win). Raises ``hitl.channel_config``
    naming what is wrong."""
    return ConsoleChannel(
        url=url, public_key=public_key, name=name, transport=transport, now=now, tolerance_s=tolerance_s
    )


__all__ = [
    "CONSOLE_PUBLIC_KEY_ENV",
    "CONSOLE_URL_ENV",
    "ConsoleChannel",
    "ConsoleReceiver",
    "ConsoleUrl",
    "console",
    "console_by",
    "parse_console_url",
]
