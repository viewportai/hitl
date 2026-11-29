"""Approvals answered in Viewport Console. The gate posts HMAC-signed requests (card numbers redacted); Console
answers with Ed25519-signed reviews that only Console can produce; a review forged with the delivery secret is
refused. Status is pulled both ways: Console reads an approval's status from the gate, and the gate pulls an answer
whose webhook never arrived. A fake Console (a key pair and a recorder) stands in for the real one: no network.
Needs the ``sign`` extra (``uv sync --inexact --project python --extra sign``; ``make setup`` installs every extra)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from viewportai import hitl
from viewportai.hitl.channel import HttpResponse, InboundRequest
from viewportai.hitl.crypto import (
    ed25519_public_key_text,
    ed25519_webhook_headers,
    standard_webhook_headers,
    status_request_payload,
    verify_standard_webhook,
)
from viewportai.hitl.testing import FakeClock

if TYPE_CHECKING:
    from collections.abc import Mapping

POLICY = Path(__file__).parent / "policies" / "payments.yaml"
DELIVERY_SECRET = "whsec_ZGVsaXZlcnktc2VjcmV0LWZvci1oc3JjLTE="
clock = FakeClock("2026-11-25T10:00:00Z")


class FakeConsole:
    """Holds Console's Ed25519 private key, records what the gate sends, and answers status reads."""

    def __init__(self) -> None:
        self.key = Ed25519PrivateKey.generate()
        self.public_key = ed25519_public_key_text(self.key.public_key())
        self.received: list[tuple[str, str, dict[str, str], str]] = []
        self.answers: dict[str, list[dict[str, Any]]] = {}  # reviews Console holds, by approval id

    def sign(self, payload: str, msg_id: str) -> dict[str, str]:
        return ed25519_webhook_headers(self.key, msg_id, int(clock.now() // 1000), payload)

    async def transport(self, method: str, url: str, headers: Mapping[str, str], body: str) -> HttpResponse:
        self.received.append((method, url, dict(headers), body))
        if method == "GET":  # the gate pulls status: answer with what Console holds, signed by Console
            approval_id = url.rsplit("/", 1)[-1]
            data = {"approval_id": approval_id, "reviews": self.answers.get(approval_id, [])}
            text = json.dumps({"type": "approval.status", "data": data})
            return HttpResponse(200, text, self.sign(text, f"msg_status_{approval_id}"))
        return HttpResponse(200, "")

    def review(self, approval_id: str, digest: str, msg_id: str, **extra: Any) -> InboundRequest:  # noqa: ANN401
        """An `approval.review` POST to the gate, signed with Console's private key."""
        data = {"approval_id": approval_id, "answer": "approve", "by": "dana", "digest": digest, **extra}
        text = json.dumps({"type": "approval.review", "data": data})
        return InboundRequest("POST", "/hitl/console", self.sign(text, msg_id), text)


fake = FakeConsole()
# In production this one setting comes from the environment: VIEWPORT_HITL_CONSOLE_URL.
CONSOLE_URL = f"https://hsrc_1:{quote(DELIVERY_SECRET, safe='')}@console.example/base?k={quote(fake.public_key)}"

# region gate
gate = hitl.Gate(
    POLICY,
    channels=[hitl.console(url=CONSOLE_URL, transport=fake.transport, now=clock.now)],
    redact=lambda args, _action: {**args, "card": "****"} if "card" in args else args,  # before anyone sees args
    clock=clock,
)
webhooks = gate.webhooks(base_path="/hitl")  # Console's reviews and status reads land here
# endregion


async def ask(tool: str, args: dict[str, Any], call_id: str) -> hitl.Approval:
    auth = await gate.authorize({"tool": tool, "args": args, "call_id": call_id}, wait=False)
    assert auth.approval is not None
    return auth.approval


async def main() -> None:
    # region deliver
    refund = await ask("issue_refund", {"order_id": "A-7", "amount": 900, "card": "4111111111111111"}, "call_1")

    method, url, headers, body = fake.received[0]  # what Console received
    assert verify_standard_webhook(DELIVERY_SECRET, headers, body, clock.now()).ok  # HMAC, the delivery secret
    request = json.loads(body)["data"]
    print(f"redacted: {request['redacted']}, card shown as {request['args']['card']}")
    # redacted: True, card shown as ****
    # endregion
    assert (method, url) == ("POST", "https://console.example/base/hooks/hitl/hsrc_1")

    # region review
    answer = fake.review(refund.id, refund.action_digest, "msg_review_1")  # signed with Console's private key
    reply = await webhooks.dispatch(answer)
    approved = await gate.get(refund.id)
    assert approved is not None
    print(f"review: HTTP {reply.status}, {approved.status} by {approved.decided_by}")
    # review: HTTP 200, approved by console:dana
    # endregion
    assert (approved.status, approved.decided_by) == ("approved", "console:dana")

    # region forged
    # The delivery secret is in the app's environment, so it must not be able to answer: a review signed with it
    # (HMAC instead of Console's Ed25519 key) is refused before it is read.
    second = await ask("issue_refund", {"order_id": "A-8", "amount": 300, "card": "4111111111111111"}, "call_2")
    text = json.dumps(
        {
            "type": "approval.review",
            "data": {"approval_id": second.id, "answer": "approve", "by": "dana", "digest": second.action_digest},
        }
    )
    forged = standard_webhook_headers(DELIVERY_SECRET, "msg_forged", int(clock.now() // 1000), text)
    refused = await webhooks.dispatch(InboundRequest("POST", "/hitl/console", forged, text))
    print(f"forged review: HTTP {refused.status}")  # forged review: HTTP 401
    # endregion
    assert refused.status == 401
    still = await gate.get(second.id)
    assert still is not None
    assert still.status == "pending"

    # region redacted-edits
    # Dana cannot see the card, so she may not rewrite a refund's args...
    edit = fake.review(second.id, second.action_digest, "msg_edit", edited_args={"order_id": "A-8", "amount": 30})
    refused_edit = json.loads((await webhooks.dispatch(edit)).body)
    print(f"refund edit: {refused_edit['status']} ({refused_edit['code']})")
    # refund edit: rejected (hitl.edits_redacted)
    # ...unless the rule opts in with `edits: redacted`, as card updates do.
    card = await ask("update_card", {"customer_id": "C-1", "card": "4111111111111111", "limit": 500}, "call_3")
    lower_limit = {"customer_id": "C-1", "card": "4111111111111111", "limit": 300}
    ok = fake.review(card.id, card.action_digest, "msg_edit_card", edited_args=lower_limit)
    accepted = json.loads((await webhooks.dispatch(ok)).body)
    print(f"card edit: {accepted['status']}, approval {accepted['approval_status']}")
    # card edit: accepted, approval approved
    # endregion
    assert (refused_edit["status"], refused_edit["code"]) == ("rejected", "hitl.edits_redacted")
    card_after = await gate.get(card.id)
    assert card_after is not None
    assert (card_after.status, card_after.granted_args) == ("approved", lower_limit)

    # region console-reads-status
    # Console asks the gate for an approval's status: an Ed25519-signed GET; the reply is signed with the delivery
    # secret and carries the lifecycle, never the args.
    path = f"/hitl/console/approvals/{second.id}"
    read = await webhooks.dispatch(InboundRequest("GET", path, fake.sign(status_request_payload(second.id), "m1"), ""))
    assert verify_standard_webhook(DELIVERY_SECRET, read.headers, read.body, clock.now()).ok
    print(f"status read by Console: {json.loads(read.body)['data']['status']}")  # status read by Console: pending
    # endregion
    assert "4111" not in read.body

    # region gate-pulls-status
    # Dana answered in Console, but the webhook never arrived. sweep() (and a waiting call) pulls it: the reply
    # must be signed by Console and about this approval.
    fake.answers[second.id] = [
        {"id": "msg_lost", "answer": "approve", "by": "dana", "digest": second.action_digest},
    ]
    pulled = await gate.sweep()
    recovered = await gate.get(second.id)
    assert recovered is not None
    print(f"pulled from Console: {pulled}, approval {recovered.status}")  # pulled from Console: 1, approval approved
    # endregion
    assert (pulled, recovered.status) == (1, "approved")

    print("console-review: ok")


asyncio.run(main())
