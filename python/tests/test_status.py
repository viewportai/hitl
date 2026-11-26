"""Status pull both ways (Console H7): signed status reads at gate.webhooks() and Channel.status."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any

from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl
from viewportai.hitl._http import HttpResponse
from viewportai.hitl.channel import InboundRequest, StatusQuery
from viewportai.hitl.crypto import verify_standard_webhook
from viewportai.hitl.slack import slack
from viewportai.hitl.testing import status_request
from viewportai.hitl.webhook import webhook

from .helpers import T0, Inbox, until

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

POLICY: dict[str, Any] = {
    "approvers": {"ops": {"channel": "webhook"}, "other": {"channel": "inbox"}},
    "rules": {
        "big": {"ask": "issue_refund", "when": {"args": {"amount": {"gt": 50}}}, "approver": "ops"},
        "del": {"ask": "delete_user", "approver": "other"},
    },
}


def _setup() -> tuple[hitl.Gate, FakeClock, hitl.WebhookApp]:
    clock = FakeClock(T0)

    async def transport(method: str, url: str, headers: Mapping[str, str], body: str) -> HttpResponse:
        return HttpResponse(200, "{}")

    wh = webhook(
        url="https://ops.test/in",
        secret="out-secret",
        inbound_secret="in-secret",
        now=clock.now,
        transport=transport,
    )
    gate = hitl.Gate(POLICY, clock=clock, ids=SequentialIds(), channels=[wh, Inbox()])
    return gate, clock, gate.webhooks(base_path="/hitl")


async def test_serves_the_lifecycle_never_args_signed_with_the_outbound_secret() -> None:
    gate, clock, app = _setup()
    p = await gate.authorize(
        {"tool": "issue_refund", "args": {"amount": 900, "card": "4111"}, "call_id": "c1"}, wait=False
    )
    assert p.approval is not None
    aid = p.approval.id
    res = await app.dispatch(status_request(secret="in-secret", approval_id=aid, now=clock.now()))
    assert res.status == 200
    assert "4111" not in res.body
    doc = json.loads(res.body)
    assert doc["type"] == "approval.status"
    data = doc["data"]
    assert (data["approval_id"], data["status"], data["tool"]) == (aid, "pending", "issue_refund")
    assert data["requirements"] == [{"approver": "ops", "quorum": 1, "satisfied": False}]
    assert verify_standard_webhook("out-secret", res.headers, res.body, clock.now()).ok


async def test_unauthenticated_forged_replayed_or_stale_reads_get_401_and_no_data() -> None:
    gate, clock, app = _setup()
    a = await gate.authorize({"tool": "issue_refund", "args": {"amount": 900}, "call_id": "c1"}, wait=False)
    b = await gate.authorize({"tool": "issue_refund", "args": {"amount": 901}, "call_id": "c2"}, wait=False)
    assert a.approval is not None and b.approval is not None
    aid = a.approval.id
    bare = await app.dispatch(InboundRequest("GET", f"/hitl/webhook/approvals/{aid}", {}, ""))
    assert bare.status == 401 and aid not in bare.body
    wrong = await app.dispatch(status_request(secret="out-secret", approval_id=aid, now=clock.now()))
    assert wrong.status == 401
    signed = status_request(secret="in-secret", approval_id=aid, now=clock.now())
    replay = InboundRequest("GET", f"/hitl/webhook/approvals/{b.approval.id}", signed.headers, "")
    assert (await app.dispatch(replay)).status == 401
    stale = await app.dispatch(status_request(secret="in-secret", approval_id=aid, now=clock.now() - 600_000))
    assert stale.status == 401


async def test_404_for_approvals_never_delivered_here_unknown_ids_and_channels_without_status() -> None:
    gate, clock, app = _setup()
    other = await gate.authorize({"tool": "delete_user", "call_id": "d1"}, wait=False)
    assert other.approval is not None
    not_mine = await app.dispatch(status_request(secret="in-secret", approval_id=other.approval.id, now=clock.now()))
    assert not_mine.status == 404
    unknown = await app.dispatch(status_request(secret="in-secret", approval_id="apr_nope", now=clock.now()))
    assert unknown.status == 404
    g2 = hitl.Gate(POLICY, channels=[slack(token="x", signing_secret="s", channel="C1")])
    r = await g2.webhooks().dispatch(InboundRequest("GET", "/slack/approvals/apr_1", {}, ""))
    assert r.status == 404


class PullChannel:
    """Holds answers the gate never received (a lost callback) and serves them on status pull."""

    name = "remote"

    def __init__(self) -> None:
        self.held: dict[str, list[hitl.ReviewInput]] = {}
        self.queries: list[StatusQuery] = []
        self.fail = False

    async def deliver(self, request: Any) -> str | None:
        return "r1"

    async def status(self, query: StatusQuery) -> Sequence[hitl.ReviewInput]:
        self.queries.append(query)
        if self.fail:
            raise ConnectionError("remote down")
        return self.held.get(query.approval_id, [])


async def test_the_wait_loop_pulls_on_the_clock_and_a_review_applies_once() -> None:
    clock = FakeClock(T0)
    ch = PullChannel()
    gate = hitl.Gate(
        {"x": "ask"}, clock=clock, ids=SequentialIds(), channels=[ch], default_channel="remote", poll_ms=(1000, 1000)
    )
    p = asyncio.ensure_future(gate.authorize({"tool": "x", "call_id": "c1"}))
    await until(lambda: clock.pending, "the waiter on the clock")
    a = await gate.get("apr_1")
    assert a is not None
    ch.held[a.id] = [
        hitl.ReviewInput(answer="deny", by="remote:x"),
        hitl.approve(by="remote:dana").model_copy(update={"id": "remote:msg_1"}),
    ]
    for _ in range(40):
        if p.done():
            break
        clock.advance(1000)
        for _ in range(30):
            await asyncio.sleep(0)
    assert p.done(), "the status pull never decided the approval"
    auth = await p
    assert auth.status == "approved"
    assert ch.queries[0].delivery.channel == "remote"
    dup = await gate.respond(a.id, hitl.approve(by="remote:dana").model_copy(update={"id": "remote:msg_1"}))
    assert dup.status == "duplicate"
    got = await gate.get(a.id)
    assert got is not None and len(got.reviews) == 1


async def test_sweep_pulls_for_pending_approvals_and_failures_change_nothing() -> None:
    ch = PullChannel()
    gate = hitl.Gate({"x": "ask"}, ids=SequentialIds(), channels=[ch], default_channel="remote")
    p = await gate.authorize({"tool": "x", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    aid = p.approval.id
    ch.fail = True
    assert await gate.sweep() == 0
    got = await gate.get(aid)
    assert got is not None and got.status == "pending"
    ch.fail = False
    ch.held[aid] = [hitl.approve(by="remote:dana").model_copy(update={"id": "remote:msg_2"})]
    assert await gate.sweep() == 1
    got = await gate.get(aid)
    assert got is not None and got.status == "approved"
