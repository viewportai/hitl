"""A campaign send to customers needs two people: marketing approves on a Slack card, compliance approves from its
own service through a signed webhook. Both answers arrive as signed requests at gate.webhooks(); a forged one is
rejected. Slack and the compliance service are fakes that record what they receive: no network, no keys."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from viewportai.core import ToolContext

from viewportai import hitl
from viewportai.hitl.crypto import standard_webhook_headers, verify_standard_webhook
from viewportai.hitl.testing import FakeClock, slack_request

if TYPE_CHECKING:
    from collections.abc import Mapping

POLICY = Path(__file__).parent / "policies" / "campaigns.yaml"
SLACK_SIGNING_SECRET = "slack-signing-secret"  # from your Slack app settings
OUTBOUND_SECRET = "whsec_Y29tcGxpYW5jZS1zaGFyZWQtc2VjcmV0"  # signs what the gate sends to compliance
INBOUND_SECRET = "whsec_Y29tcGxpYW5jZS1hbnN3ZXJzLW9ubHk="  # signs compliance's answers, nothing else


@dataclass
class Response:
    status: int
    text: str

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def json(self) -> Any:  # noqa: ANN401 - JSON
        return json.loads(self.text)


class Recorder:
    """Records every outbound HTTP call. Slack's API answers ``{"ok": true}``."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, str], str]] = []

    async def __call__(self, method: str, url: str, headers: Mapping[str, str], body: str) -> Response:
        self.calls.append((url, dict(headers), body))
        return Response(200, json.dumps({"ok": True, "channel": "C0CAMPAIGNS", "ts": "1764064800.000100"}))


slack_api = Recorder()
compliance = Recorder()

# region gate
clock = FakeClock("2026-11-25T10:00:00Z")
gate = hitl.Gate(
    POLICY,
    mode="suspend",  # a web app: never block a request waiting for a human
    clock=clock,
    channels=[
        hitl.slack(token="xox" + "b-your-bot-token", signing_secret=SLACK_SIGNING_SECRET, transport=slack_api),
        hitl.webhook(
            name="compliance",
            url="https://compliance.example/hitl",
            secret=OUTBOUND_SECRET,
            inbound_secret=INBOUND_SECRET,  # a receiver of the requests cannot sign answers
            transport=compliance,
            now=clock.now,
        ),
    ],
)


@gate
async def send_campaign(campaign: str, audience: str) -> str:
    return f"Sent {campaign} to {audience}"


# Mount this at /hitl in your ASGI app: Slack buttons and webhook replies land here.
webhooks = gate.webhooks(base_path="/hitl")
# endregion


async def main() -> None:
    # region ask
    call = ToolContext(call_id="call_1")  # the model's tool call id: the same call resumes later
    args = {"campaign": "spring-sale", "audience": "all-customers"}
    try:
        await send_campaign.tool.execute(args, call)
        raise AssertionError("a customer send must wait for approval")
    except hitl.ApprovalPending as pending:
        approval = pending.approval  # pending: a Slack card and a webhook are out
    # endregion

    # What Slack received: a Block Kit card with Approve and Deny buttons, posted to the approver's channel.
    url, _, body = slack_api.calls[0]
    card = json.loads(body)
    assert url == "https://slack.com/api/chat.postMessage"
    assert card["channel"] == "#campaign-approvals"
    assert [b["action_id"] for b in card["blocks"][-1]["elements"]] == ["viewport_hitl_approve", "viewport_hitl_deny"]

    # region compliance-receives
    # The compliance service verifies the request before trusting it (Standard Webhooks, over the raw body).
    _, headers, raw = compliance.calls[0]
    check = verify_standard_webhook(OUTBOUND_SECRET, headers, raw, clock.now())
    event = json.loads(raw)  # {"type": "approval.requested", "data": {"approval_id", "digest", "args", ...}}
    # endregion
    assert check.ok
    assert event["type"] == "approval.requested"
    assert event["data"]["approval_id"] == approval.id
    assert event["data"]["args"] == args

    # region slack-answers
    # Maya presses Approve. Slack signs the callback with your signing secret (simulated here by slack_request).
    click = slack_request(
        signing_secret=SLACK_SIGNING_SECRET,
        approval_id=approval.id,
        digest=approval.action_digest,
        user_id="UMAYA",
        now=clock.now(),
        path="/hitl/slack",
        approver="marketing",  # the card was sent for this approver; the click counts only for it
    )
    slack_reply = await webhooks.dispatch(click)  # 200; marketing is satisfied, compliance is not yet
    # endregion
    assert slack_reply.status == 200
    still = await gate.get(approval.id)
    assert still is not None
    assert still.status == "pending"

    # region forged
    # Someone who does not hold the secret tries to approve. Rejected before the body is read as a review.
    forged_body = json.dumps(
        {
            "approval_id": approval.id,
            "answer": "approve",
            "by": "bot",
            "digest": approval.action_digest,
        }
    )
    wrong_secret = "whsec_bm90LXRoZS1zZWNyZXQ="
    forged_headers = standard_webhook_headers(wrong_secret, "msg_forged", int(clock.now() // 1000), forged_body)
    forged = await webhooks.handle("POST", "/hitl/compliance", forged_headers, forged_body)
    # endregion
    assert forged.status == 401
    still = await gate.get(approval.id)
    assert still is not None
    assert still.status == "pending"

    # region outbound-cannot-answer
    # Anyone who sees the gate's requests (a log, a proxy) holds the outbound secret. It cannot sign an answer.
    outbound = standard_webhook_headers(OUTBOUND_SECRET, "msg_outbound", int(clock.now() // 1000), forged_body)
    replayed_secret = await webhooks.handle("POST", "/hitl/compliance", outbound, forged_body)
    print(f"answer signed with the outbound secret: HTTP {replayed_secret.status}")  # ...: HTTP 401
    # endregion
    assert replayed_secret.status == 401

    # region compliance-answers
    # The compliance service approves: the same body, signed with the inbound secret. webhook-id makes it idempotent.
    answer = json.dumps(
        {
            "approval_id": event["data"]["approval_id"],
            "answer": "approve",
            "by": "bot",
            "digest": event["data"]["digest"],
        }
    )
    signed = standard_webhook_headers(INBOUND_SECRET, "msg_compliance_1", int(clock.now() // 1000), answer)
    reply = await webhooks.handle("POST", "/hitl/compliance", signed, answer)
    print(f"compliance answer: HTTP {reply.status}, {json.loads(reply.body)['approval_status']}")
    # compliance answer: HTTP 200, approved
    # endregion
    assert json.loads(reply.body) == {"status": "accepted", "approval_status": "approved"}
    replay = await webhooks.handle("POST", "/hitl/compliance", signed, answer)
    assert json.loads(replay.body)["status"] == "duplicate", "a replayed webhook never counts twice"

    # region send
    sent = await send_campaign.tool.execute(args, call)
    # endregion
    assert sent == "Sent spring-sale to all-customers"
    done = await gate.get(approval.id)
    assert done is not None
    assert done.status == "approved"
    assert done.consumed_at
    assert [r.by for r in done.reviews] == ["slack:UMAYA", "webhook:compliance:bot"]
    # The Slack card was updated in place, and the compliance service heard the outcome.
    assert slack_api.calls[-1][0] == "https://slack.com/api/chat.update"
    assert json.loads(compliance.calls[-1][2])["type"] == "approval.decided"

    # The same call again is refused: the approval was single use.
    try:
        await send_campaign.tool.execute(args, call)
        raise AssertionError("an approval is single use")
    except hitl.ActionDenied as refused:
        assert refused.code == "hitl.denied"

    # Internal test sends never ask anyone.
    test = await send_campaign.tool.execute({"campaign": "spring-sale", "audience": "internal"}, ToolContext("call_2"))
    assert test == "Sent spring-sale to internal"

    print("marketing-send: ok")


asyncio.run(main())
