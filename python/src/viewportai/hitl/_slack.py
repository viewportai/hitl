"""``hitl.slack(...)``: approvals as Block Kit cards with Approve / Deny buttons. Answers arrive as
``block_actions`` at ``gate.webhooks()``, verified with Slack's v0 signature over the raw body (5 minute window,
constant-time compare). The reviewer identity is ``<channel name>:<user_id>`` (default ``slack:<user_id>``) from
the verified payload. The card is updated
in place when the approval is decided."""

from __future__ import annotations

import contextlib
import json
import re
from typing import TYPE_CHECKING, Any, Final, Literal, cast
from urllib.parse import parse_qs

from ._digest import short_digest
from ._errors import HitlError
from ._http import Transport, default_transport, env, render_args, required
from ._types import Approval, Delivery, ReviewInput
from .approval._lifecycle import reviewer_named
from .approval._request import escape_invisible, hidden_line
from .channel import InboundRequest, InboundResponse, InboundReview, Rejected, RespondResult, Verified
from .crypto import verify_slack

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .approval import ApprovalRequest

ACTION_APPROVE: Final = "viewport_hitl_approve"
ACTION_DENY: Final = "viewport_hitl_deny"


def escape_mrkdwn(text: str) -> str:
    """Escape Slack mrkdwn control characters so model-written text cannot inject links, mentions or formatting."""
    return escape_invisible(text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _escape_code(text: str) -> str:
    return escape_mrkdwn(text).replace("`", "\N{MODIFIER LETTER GRAVE ACCENT}")


_TEXT_MAX = 3000
"""Slack's limit for a section's or context element's text."""


def _utf16_len(text: str) -> int:
    """Length in UTF-16 units, as Slack and JavaScript count it: an astral character counts as 2, so a card never goes
    over Slack's limit."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


TOO_LONG = "Too long to review here; answer from another channel"
"""Shown instead of Approve when the card cannot show every key of the args."""


def cap_mrkdwn(escaped: str, limit: int) -> str:
    """Cut already escaped mrkdwn to ``limit`` characters without splitting an entity (``&lt;``), marking the cut with
    an ellipsis. Escaping first and cutting after keeps the result within Slack's limit whatever the input expands
    to."""
    if len(escaped) <= limit:
        return escaped
    cut = limit - 1
    amp = escaped.rfind("&", 0, cut + 1)
    if amp != -1 and amp > cut - 6 and escaped.find(";", amp) >= cut:
        cut = amp
    return f"{escaped[:cut]}\N{HORIZONTAL ELLIPSIS}"


def request_blocks(r: ApprovalRequest, max_args_chars: int = 2500) -> list[dict[str, Any]]:
    """The Block Kit card for a request. Exported for previews and tests."""
    # Every key is always shown, long values cut per field; the escaped text must fit one section.
    rendered = render_args(r.args, max_args_chars, lambda t: _utf16_len(_escape_code(t)) <= _TEXT_MAX - 6)
    args = rendered.text

    def value(x: str) -> str:
        # The button binds the approver: a click counts only for the approver this card was sent for.
        return json.dumps({"a": r.approval_id, "d": r.digest, "x": x, "p": r.approver}, separators=(",", ":"))

    meta = (
        f"Rules: {', '.join(r.rules) or '-'} | Risk: {r.risk} | Expires: {r.expires_at}"
        f"{f' | For: {r.requester}' if r.requester else ''} | Digest: {short_digest(r.digest)}"
    )
    return [
        {"type": "header", "text": {"type": "plain_text", "text": f"Approval needed: {r.tool}"[:150], "emoji": False}},
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": cap_mrkdwn(f"*Why:* {escape_mrkdwn(r.reason or 'Policy requires approval')}", _TEXT_MAX),
            },
        },
        *(
            [
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": cap_mrkdwn(f":warning: *{escape_mrkdwn(hidden)}*", _TEXT_MAX)},
                }
            ]
            if (hidden := hidden_line(r.hidden))
            else []
        ),
        {"type": "context", "elements": [{"type": "mrkdwn", "text": cap_mrkdwn(escape_mrkdwn(meta), _TEXT_MAX)}]},
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"```{cap_mrkdwn(_escape_code(args), _TEXT_MAX - 6)}```"},
        },
        # A card that cannot show every key offers no Approve: the request stays pending for other channels.
        *([] if rendered.fits else [{"type": "context", "elements": [{"type": "mrkdwn", "text": TOO_LONG}]}]),
        {
            "type": "actions",
            "block_id": f"viewport_hitl:{r.approval_id}",
            "elements": [
                *(
                    [
                        {
                            "type": "button",
                            "action_id": ACTION_APPROVE,
                            "style": "primary",
                            "text": {"type": "plain_text", "text": "Approve"},
                            "value": value("approve"),
                        }
                    ]
                    if rendered.fits
                    else []
                ),
                {
                    "type": "button",
                    "action_id": ACTION_DENY,
                    "style": "danger",
                    "text": {"type": "plain_text", "text": "Deny"},
                    "value": value("deny"),
                },
            ],
        },
    ]


def _decided_blocks(a: Approval, name: str) -> list[dict[str, Any]]:
    own = f"{name}:"
    who = ""
    if a.decided_by:
        who = (
            f" by <@{re.sub(r'[^A-Za-z0-9]', '', a.decided_by[len(own) :])}>"
            if a.decided_by.startswith(own)
            else f" by {escape_mrkdwn(a.decided_by)}"
        )
    msg = f": {escape_mrkdwn(a.message)}" if a.message else ""
    return [
        {"type": "header", "text": {"type": "plain_text", "text": f"{a.status.capitalize()}: {a.action.tool}"[:150]}},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*{escape_mrkdwn(a.status)}*{who}{msg}"}},
        {
            "type": "context",
            "elements": [
                {"type": "mrkdwn", "text": escape_mrkdwn(f"{a.id} | Digest: {short_digest(a.target_digest)}")}
            ],
        },
    ]


def _payload(body: str) -> dict[str, Any] | None:
    raw = parse_qs(body).get("payload")
    if not raw:
        return None
    try:
        v: object = json.loads(raw[0])
    except ValueError:
        return None
    return cast("dict[str, Any]", v) if isinstance(v, dict) else None


class SlackReceiver:
    def __init__(self, channel: SlackChannel) -> None:
        self._c = channel

    async def verify(self, request: InboundRequest, now: float) -> Verified | Rejected:
        if request.method != "POST":
            return Rejected(405, "hitl.method_not_allowed", "POST only")
        check = verify_slack(self._c.signing_secret(), request.headers, request.body, now)
        if not check.ok:
            return Rejected(401, check.code or "hitl.signature_invalid", check.reason or "")
        return Verified(request)

    async def parse(self, verified: Verified) -> InboundReview | InboundResponse:
        body = verified.request.body
        if body.lstrip().startswith("{"):
            try:
                j: object = json.loads(body)
            except ValueError:
                return InboundResponse(400, "body is not JSON")
            if isinstance(j, dict):
                d = cast("dict[str, Any]", j)
                if d.get("type") == "url_verification" and isinstance(d.get("challenge"), str):
                    return InboundResponse(200, d["challenge"], {"content-type": "text/plain"})
        p = _payload(body)
        if p is None:
            return InboundResponse(400, "missing payload")
        raw_actions: object = p.get("actions")
        actions = cast("list[object]", raw_actions) if isinstance(raw_actions, list) else []
        action: dict[str, Any] | None = None
        for a in actions:
            if isinstance(a, dict) and cast("dict[str, Any]", a).get("action_id") in (ACTION_APPROVE, ACTION_DENY):
                action = cast("dict[str, Any]", a)
                break
        user_obj: object = p.get("user")
        user: object = cast("dict[str, Any]", user_obj).get("id") if isinstance(user_obj, dict) else None
        if (
            p.get("type") != "block_actions"
            or action is None
            or not isinstance(action.get("value"), str)
            or not isinstance(user, str)
            or not user
        ):
            return InboundResponse(200, "")
        if not reviewer_named(f"{self._c.name}:{user}"):
            return InboundResponse(400, "hitl.bad_request: by must name the reviewer")
        try:
            v: object = json.loads(action["value"])
        except ValueError:
            return InboundResponse(400, "bad action value")
        vd = cast("dict[str, Any]", v) if isinstance(v, dict) else {}
        if (
            not isinstance(vd.get("a"), str)
            or not isinstance(vd.get("d"), str)
            or vd.get("x") not in ("approve", "deny")
        ):
            return InboundResponse(400, "bad action value")
        # Cards from before approver binding carry no approver: refused, so a click never counts for the wrong one.
        if not isinstance(vd.get("p"), str) or not vd["p"]:
            return InboundResponse(400, "hitl.bad_request: this card is outdated; answer the new request")
        answer: Literal["approve", "deny"] = "approve" if action["action_id"] == ACTION_APPROVE else "deny"
        if answer != vd["x"]:
            return InboundResponse(400, "action mismatch")
        container: object = p.get("container")
        message_ts: object = (
            cast("dict[str, Any]", container).get("message_ts") if isinstance(container, dict) else None
        )
        ts: object = action.get("action_ts") or message_ts or vd["d"]
        return InboundReview(
            approval_id=vd["a"],
            approver=vd["p"],
            review=ReviewInput(
                id=f"{self._c.name}:{user}:{ts}",
                answer=answer,
                # Identities are namespaced by the receiving channel's name, so a click on slack_fin never counts as
                # slack.
                by=f"{self._c.name}:{user}",
                digest=vd["d"],
                message="Denied in Slack" if answer == "deny" else None,
            ),
        )

    async def reply(self, result: RespondResult, verified: Verified) -> InboundResponse:
        if result.status in ("accepted", "duplicate"):
            return InboundResponse(200, "")
        p = _payload(verified.request.body) or {}
        url = p.get("response_url")
        if result.status == "not_found":
            text = "This approval no longer exists."
        elif result.status == "conflict" and result.approval is not None:
            by = f" by {result.approval.decided_by}" if result.approval.decided_by else ""
            text = f"Already {result.approval.status}{by}."
        else:
            text = f"Your answer was not accepted: {result.message}"
        if isinstance(url, str) and url.startswith("https://hooks.slack.com/"):
            with contextlib.suppress(Exception):  # an ephemeral note is best effort
                await self._c.transport(
                    "POST",
                    url,
                    {"content-type": "application/json"},
                    json.dumps({"response_type": "ephemeral", "replace_original": False, "text": escape_mrkdwn(text)}),
                )
        return InboundResponse(200, "")


class SlackChannel:
    """The Slack channel."""

    def __init__(
        self,
        *,
        token: str | None = None,
        signing_secret: str | None = None,
        channel: str | None = None,
        name: str = "slack",
        transport: Transport | None = None,
        api_url: str = "https://slack.com/api",
        max_args_chars: int = 2500,
    ) -> None:
        self._token = token
        self._secret = signing_secret
        self._default_channel = channel
        self._name = name
        self.transport: Transport = transport or default_transport
        self._api = api_url.rstrip("/")
        self._max_args = max_args_chars
        self._receiver = SlackReceiver(self)

    @property
    def name(self) -> str:
        return self._name

    def token(self) -> str:
        return required(self._token or env("VIEWPORT_HITL_SLACK_TOKEN"), "Slack token", "VIEWPORT_HITL_SLACK_TOKEN")

    def signing_secret(self) -> str:
        return required(
            self._secret or env("VIEWPORT_HITL_SLACK_SIGNING_SECRET"),
            "Slack signing secret",
            "VIEWPORT_HITL_SLACK_SIGNING_SECRET",
        )

    async def _call(self, method: str, body: dict[str, Any]) -> dict[str, Any]:
        res = await self.transport(
            "POST",
            f"{self._api}/{method}",
            {"content-type": "application/json; charset=utf-8", "authorization": f"Bearer {self.token()}"},
            json.dumps(body),
        )
        out: object = res.json()
        data = cast("dict[str, Any]", out) if isinstance(out, dict) else {}
        if not res.ok or data.get("ok") is not True:
            raise HitlError("hitl.channel_failed", f"Slack {method} failed: {data.get('error', res.status)}")
        return data

    async def deliver(self, request: ApprovalRequest) -> str | None:
        channel = request.to or self._default_channel
        if not channel:
            raise HitlError(
                "hitl.channel_failed",
                f'No Slack destination for approver "{request.approver}": set to: or slack(channel=...)',
            )
        blocks = request_blocks(request, self._max_args)
        if request.links:
            links = " | ".join(f"<{v}|{k}>" for k, v in request.links.items())
            blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": links}]})
        out = await self._call(
            "chat.postMessage", {"channel": channel, "text": f"Approval needed: {request.tool}", "blocks": blocks}
        )
        return f"{out.get('channel', channel)}:{out.get('ts', '')}"

    async def update(self, approval: Approval, deliveries: Sequence[Delivery]) -> None:
        for d in deliveries:
            if not d.ref:
                continue
            channel, _, ts = d.ref.rpartition(":")
            await self._call(
                "chat.update",
                {
                    "channel": channel,
                    "ts": ts,
                    "text": f"{approval.status}: {approval.action.tool}",
                    "blocks": _decided_blocks(approval, self._name),
                },
            )

    def receiver(self) -> SlackReceiver:
        return self._receiver


def slack(
    *,
    token: str | None = None,
    signing_secret: str | None = None,
    channel: str | None = None,
    name: str = "slack",
    transport: Transport | None = None,
    api_url: str = "https://slack.com/api",
    max_args_chars: int = 2500,
) -> SlackChannel:
    """``hitl.slack(token=..., signing_secret=...)``. Defaults come from ``VIEWPORT_HITL_SLACK_TOKEN`` and
    ``VIEWPORT_HITL_SLACK_SIGNING_SECRET``."""
    return SlackChannel(
        token=token,
        signing_secret=signing_secret,
        channel=channel,
        name=name,
        transport=transport,
        api_url=api_url,
        max_args_chars=max_args_chars,
    )


__all__ = ["ACTION_APPROVE", "ACTION_DENY", "SlackChannel", "escape_mrkdwn", "request_blocks", "slack"]
