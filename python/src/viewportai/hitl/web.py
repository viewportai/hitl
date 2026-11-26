"""``hitl.web(...)``: signed, single-use approval links that other channels (email, chat) include (DESIGN 6). Sends
nothing by itself. A link token is HMAC-SHA256 over JCS-encoded claims ``{apr, approver, digest, sub, exp, jti}``; its
``jti`` is the review id, so each link answers at most once. In v0.1 your page (or a form) POSTs ``token`` (and
``answer`` when the link is not answer-bound) to ``gate.webhooks()`` under ``/web``."""

from __future__ import annotations

import json
import math
import time
from typing import TYPE_CHECKING, Any, Literal, cast
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from viewportai.core import new_id

from ._http import env, required
from ._modules import callable_module
from ._time import parse_iso
from ._types import ReviewInput
from .channel import InboundRequest, InboundResponse, InboundReview, Rejected, Verified
from .crypto import LinkClaims, sign_link_token, verify_link_token

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from .approval import ApprovalRequest


class WebReceiver:
    def __init__(self, channel: WebChannel) -> None:
        self._c = channel

    async def verify(self, request: InboundRequest, now: float) -> Verified | Rejected:
        if request.method != "POST":
            return Rejected(405, "hitl.method_not_allowed", "POST only")
        fields: object
        try:
            if "json" in (request.header("content-type") or ""):
                fields = json.loads(request.body)
            else:
                fields = dict(parse_qsl(request.body))
        except ValueError:
            return Rejected(400, "hitl.request_invalid", "unreadable body")
        if not isinstance(fields, dict) or not isinstance(cast("dict[str, Any]", fields).get("token"), str):
            return Rejected(400, "hitl.request_invalid", "missing token")
        f = cast("dict[str, Any]", fields)
        check = verify_link_token(self._c.secret(), f["token"], now)
        if not check.ok:
            return Rejected(401, check.code or "hitl.signature_invalid", check.reason or "")
        return Verified(request, {"claims": check.claims, "fields": f})

    async def parse(self, verified: Verified) -> InboundReview | InboundResponse:
        data = cast("dict[str, Any]", verified.data)
        claims = cast("LinkClaims", data["claims"])
        fields = cast("dict[str, Any]", data["fields"])
        answer = claims.get("ans") or fields.get("answer")
        if answer not in ("approve", "deny"):
            return InboundResponse(400, "answer must be approve or deny")
        reason = fields.get("reason")
        message = fields.get("message")
        name = self._c.name
        return InboundReview(
            approval_id=claims["apr"],
            approver=claims["approver"],
            review=ReviewInput(
                id=f"{name}:{claims['jti']}",
                answer=answer,
                by=f"{name}:{claims['sub']}",
                digest=claims["digest"],
                reason=reason if isinstance(reason, str) and reason else None,
                message=message if answer == "deny" and isinstance(message, str) and message else None,
            ),
        )


class WebChannel:
    """Signed response links."""

    def __init__(
        self,
        *,
        base_url: str,
        secret: str | None = None,
        ttl_ms: float = 86_400_000,
        subject: Callable[[ApprovalRequest], str] | None = None,
        name: str = "web",
        now: Callable[[], float] | None = None,
    ) -> None:
        self.base_url = base_url
        self._secret = secret
        self._ttl_ms = ttl_ms
        self._subject = subject
        self._name = name
        self._now = now or (lambda: time.time() * 1000)
        self._receiver = WebReceiver(self)

    @property
    def name(self) -> str:
        return self._name

    def secret(self) -> str:
        return required(self._secret or env("VIEWPORT_HITL_WEB_SECRET"), "Web link secret", "VIEWPORT_HITL_WEB_SECRET")

    def link(
        self, request: ApprovalRequest, *, answer: Literal["approve", "deny"] | None = None, subject: str | None = None
    ) -> str:
        """A signed link for one approver of a request, optionally bound to one answer."""
        exp = math.floor(min(self._now() + self._ttl_ms, parse_iso(request.expires_at)) / 1000)
        sub = subject or (self._subject(request) if self._subject else None) or request.to or request.approver
        claims: LinkClaims = {
            "apr": request.approval_id,
            "approver": request.approver,
            "digest": request.digest,
            "sub": sub,
            "exp": exp,
            "jti": new_id("lnk"),
        }
        if answer is not None:
            claims["ans"] = answer
        token = sign_link_token(self.secret(), claims)
        parts = urlsplit(self.base_url)
        query = [*parse_qsl(parts.query), ("token", token)]
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))

    async def links(self, request: ApprovalRequest) -> Mapping[str, str]:
        return {"approve": self.link(request, answer="approve"), "deny": self.link(request, answer="deny")}

    def receiver(self) -> WebReceiver:
        return self._receiver


def web(
    *,
    base_url: str,
    secret: str | None = None,
    ttl_ms: float = 86_400_000,
    subject: Callable[[ApprovalRequest], str] | None = None,
    name: str = "web",
    now: Callable[[], float] | None = None,
) -> WebChannel:
    """``hitl.web(base_url="https://example.com/approve", secret=...)``."""
    return WebChannel(base_url=base_url, secret=secret, ttl_ms=ttl_ms, subject=subject, name=name, now=now)


callable_module(__name__, web)

__all__ = ["WebChannel", "web"]
