"""``hitl.webhook(...)``: POSTs approval requests as JSON signed per Standard Webhooks, and accepts reviews POSTed back
to ``gate.webhooks()`` signed the same way. ``webhook-id`` is the review id, so a replayed request is a
duplicate and never a second transition; the timestamp must be inside a 5 minute window.

Inbound body: ``{"approval_id", "answer": "approve" | "deny", "by", "digest", "reason"?, "message"?, "edited_args"?}``
(optionally wrapped in ``{"data": ...}``). The reviewer is recorded as ``webhook:<channel name>:<by>``: the
signature authenticates the channel, never a person on another channel."""

from __future__ import annotations

import json
import math
import time
from typing import TYPE_CHECKING, Any, cast

from viewportai.core import iso_timestamp, new_id

from ._errors import HitlError
from ._http import Transport, default_transport, env, required
from ._types import Approval, Delivery, ReviewInput
from .approval._lifecycle import reviewer_named
from .channel import InboundRequest, InboundResponse, InboundReview, Rejected, Verified
from .crypto import DEFAULT_TOLERANCE_S, standard_webhook_headers, status_request_payload, verify_standard_webhook

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from .approval import ApprovalRequest


class WebhookReceiver:
    def __init__(self, channel: WebhookChannel) -> None:
        self._c = channel

    async def verify(self, request: InboundRequest, now: float) -> Verified | Rejected:
        if request.method != "POST":
            return Rejected(405, "hitl.method_not_allowed", "POST only")
        check = verify_standard_webhook(
            self._c.inbound_secret(), request.headers, request.body, now, self._c.tolerance_s
        )
        if not check.ok:
            return Rejected(401, check.code or "hitl.signature_invalid", check.reason or "")
        return Verified(request)

    # Status reads: signed like reviews (inbound secret) over ``GET approvals/<id>``; the answer is signed
    # with the outbound secret, so the reader knows it came from this gate.
    async def verify_status(self, request: InboundRequest, approval_id: str, now: float) -> Verified | Rejected:
        check = verify_standard_webhook(
            self._c.inbound_secret(), request.headers, status_request_payload(approval_id), now, self._c.tolerance_s
        )
        if not check.ok:
            return Rejected(401, check.code or "hitl.signature_invalid", check.reason or "")
        return Verified(request)

    async def status_reply(self, status: Mapping[str, Any], verified: Verified) -> InboundResponse:
        now = self._c.now()
        body = json.dumps(
            {"type": "approval.status", "timestamp": iso_timestamp(now), "data": dict(status)}, separators=(",", ":")
        )
        headers = standard_webhook_headers(self._c.secret(), new_id("msg"), math.floor(now / 1000), body)
        return InboundResponse(200, body, {"content-type": "application/json", **headers})

    async def parse(self, verified: Verified) -> InboundReview | InboundResponse:
        try:
            body: object = json.loads(verified.request.body)
        except ValueError:
            return InboundResponse(400, "body is not JSON")
        b: object = body
        if isinstance(body, dict) and isinstance(cast("dict[str, Any]", body).get("data"), dict):
            b = cast("dict[str, Any]", body)["data"]
        if not isinstance(b, dict):
            return InboundResponse(400, "expected { approval_id, answer, by, digest }")
        d = cast("dict[str, Any]", b)
        if not isinstance(d.get("approval_id"), str) or d.get("answer") not in ("approve", "deny"):
            return InboundResponse(400, "expected { approval_id, answer, by, digest }")
        if not isinstance(d.get("by"), str) or not isinstance(d.get("digest"), str):
            return InboundResponse(400, "by and digest are required")
        # An empty or blank by would be the channel itself, not a person: refused.
        if not reviewer_named(f"webhook:{self._c.name}:{d['by']}"):
            return InboundResponse(400, "hitl.bad_request: by must name the reviewer")
        return InboundReview(
            approval_id=d["approval_id"],
            review=ReviewInput(
                id=f"{self._c.name}:{verified.request.header('webhook-id')}",
                answer=d["answer"],
                # The secret authenticates this channel, not a person: the sender's ``by`` is namespaced under it, so
                # a holder of the webhook secret can never answer as a ``slack:`` (or any other channel's) member.
                by=f"webhook:{self._c.name}:{d['by']}",
                digest=d["digest"],
                reason=d["reason"] if isinstance(d.get("reason"), str) else None,
                message=d["message"] if isinstance(d.get("message"), str) else None,
                edited_args=d.get("edited_args") if d["answer"] == "approve" else None,
            ),
        )


class WebhookChannel:
    """A receive-only webhook channel: reviews POSTed to ``gate.webhooks()``. ``webhook(url=...)`` returns a
    ``WebhookSender`` that also delivers requests."""

    def __init__(
        self,
        *,
        url: str | None = None,
        secret: str | None = None,
        name: str = "webhook",
        transport: Transport | None = None,
        now: Callable[[], float] | None = None,
        tolerance_s: float = DEFAULT_TOLERANCE_S,
        inbound_secret: str | None = None,
    ) -> None:
        self._inbound_secret = inbound_secret
        self.url = url
        self._secret = secret
        self._name = name
        self.transport: Transport = transport or default_transport
        self._now = now or (lambda: time.time() * 1000)
        self.tolerance_s = tolerance_s
        self._receiver = WebhookReceiver(self)

    kind = "webhook"
    """What kind of channel this is (the ``shared_secret_quorum`` load check)."""

    @property
    def name(self) -> str:
        return self._name

    def inbound_secret(self) -> str:
        """The secret inbound reviews must be signed with. Default: ``secret`` (or
        ``VIEWPORT_HITL_WEBHOOK_INBOUND_SECRET``). Separate it so a receiver of your outbound requests cannot sign
        answers."""
        return self._inbound_secret or env("VIEWPORT_HITL_WEBHOOK_INBOUND_SECRET") or self.secret()

    def secret(self) -> str:
        return required(
            self._secret or env("VIEWPORT_HITL_WEBHOOK_SECRET"), "Webhook secret", "VIEWPORT_HITL_WEBHOOK_SECRET"
        )

    async def _post(self, kind: str, data: object) -> str:
        if not self.url:
            raise HitlError("hitl.channel_failed", f'webhook channel "{self._name}" has no url to deliver to')
        msg_id = new_id("msg")
        now = self._now()
        body = json.dumps({"type": kind, "timestamp": iso_timestamp(now), "data": data}, separators=(",", ":"))
        headers = standard_webhook_headers(self.secret(), msg_id, math.floor(now / 1000), body)
        res = await self.transport("POST", self.url, {"content-type": "application/json", **headers}, body)
        if not res.ok:
            raise HitlError("hitl.channel_failed", f"webhook {self.url} answered {res.status}")
        return msg_id

    def receiver(self) -> WebhookReceiver:
        return self._receiver

    def now(self) -> float:
        return self._now()


class WebhookSender(WebhookChannel):
    """A webhook channel that POSTs requests (and decisions) to ``url``."""

    async def deliver(self, request: ApprovalRequest) -> str | None:
        return await self._post("approval.requested", request.to_json())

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


def webhook(
    *,
    url: str | None = None,
    secret: str | None = None,
    name: str = "webhook",
    transport: Transport | None = None,
    now: Callable[[], float] | None = None,
    tolerance_s: float = DEFAULT_TOLERANCE_S,
    inbound_secret: str | None = None,
) -> WebhookChannel | WebhookSender:
    """``hitl.webhook(url=..., secret=...)``. The secret defaults to ``VIEWPORT_HITL_WEBHOOK_SECRET``."""
    cls = WebhookSender if url else WebhookChannel
    return cls(
        url=url,
        secret=secret,
        name=name,
        transport=transport,
        now=now,
        tolerance_s=tolerance_s,
        inbound_secret=inbound_secret,
    )


__all__ = ["WebhookChannel", "WebhookReceiver", "WebhookSender", "webhook"]
