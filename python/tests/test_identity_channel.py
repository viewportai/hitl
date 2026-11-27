"""Reviewer eligibility by the channel that authenticated the identity (``webhook:<channel>:<by>``)."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING

from viewportai import hitl
from viewportai.hitl._http import HttpResponse
from viewportai.hitl._webhook import webhook
from viewportai.hitl.approval import identity_channel
from viewportai.hitl.testing import webhook_request

from .helpers import Inbox, gate_with

if TYPE_CHECKING:
    from collections.abc import Mapping

    import pytest


def _hook() -> hitl.Channel:
    async def transport(method: str, url: str, headers: Mapping[str, str], body: str) -> HttpResponse:
        return HttpResponse(200, "{}")

    return webhook(name="ops-hook", secret="out", inbound_secret="in", url="https://ops.test", transport=transport)


def test_parses_the_authenticating_channel() -> None:
    assert identity_channel("webhook:ops:dana") == "ops"
    assert identity_channel("webhook:ops:slack:U1") == "ops"
    assert identity_channel("webhook:dana") == "webhook"
    assert identity_channel("webhook::x") == "webhook"
    assert identity_channel("console:token:ci") == "console"
    assert identity_channel("dana") == ""
    assert identity_channel(":x") == ""


async def test_zero_config_webhook_gate_accepts_the_webhooks_reviews() -> None:
    gate, clock = gate_with({"x": "ask"}, channels=[_hook()])
    p = await gate.authorize({"tool": "x", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    body = {"approval_id": p.approval.id, "answer": "approve", "by": "dana", "digest": p.approval.action_digest}
    res = await gate.webhooks().dispatch(
        webhook_request(secret="in", body=body, now=clock.now(), path="/hitl/ops-hook")
    )
    out = json.loads(res.body)
    assert (out["status"], out["approval_status"]) == ("accepted", "approved")
    got = await gate.get(p.approval.id)
    assert got is not None and got.decided_by == "webhook:ops-hook:dana"


async def test_a_slack_identity_sent_through_a_webhook_is_not_a_slack_member() -> None:
    policy = {"approvers": {"finance": {"channel": "slack"}}, "rules": {"r": {"ask": "x", "approver": "finance"}}}
    gate, clock = gate_with(policy, channels=[Inbox("slack"), _hook()])
    p = await gate.authorize({"tool": "x", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    body = {"approval_id": p.approval.id, "answer": "approve", "by": "slack:U1", "digest": p.approval.action_digest}
    res = await gate.webhooks().dispatch(
        webhook_request(secret="in", body=body, now=clock.now(), path="/hitl/ops-hook")
    )
    out = json.loads(res.body)
    assert (out["status"], out["code"]) == ("rejected", "hitl.not_a_member")
    # Unnamespaced ids from code never count by channel either.
    assert (await gate.respond(p.approval.id, {"answer": "approve", "by": "dana"})).status == "rejected"
    assert (await gate.respond(p.approval.id, {"answer": "approve", "by": "slack:U1"})).status == "accepted"


async def test_a_raising_reviewer_logs_one_line_and_the_traceback_only_at_debug(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def reviewer(ref: hitl.ApproverRef, identity: str, approval: hitl.Approval) -> bool:
        raise RuntimeError("directory down")

    policy = {
        "approvers": {"ops": {"channel": "inbox", "members": {"permission": "approve"}}},
        "rules": {"r": {"ask": "x", "approver": "ops"}},
    }
    gate, _ = gate_with(policy, channels=[Inbox()], reviewer=reviewer)
    p = await gate.authorize({"tool": "x", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    with caplog.at_level(logging.WARNING, logger="viewportai.hitl"):
        r = await gate.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    assert r.status == "rejected"
    warnings = [x for x in caplog.records if "reviewer raised" in x.getMessage()]
    assert len(warnings) == 1 and warnings[0].exc_info is None
    assert "RuntimeError" in warnings[0].getMessage()
