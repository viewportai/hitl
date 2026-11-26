"""Review round 2, N6: one shared-secret webhook channel is one person."""

from __future__ import annotations

import pytest

from viewportai import hitl
from viewportai.hitl.approval._lifecycle import person_of
from viewportai.hitl.webhook import webhook

from .helpers import Inbox, gate_with


def _review(by: str, identity: str | None = None) -> hitl.Review:
    return hitl.Review(id="r", answer="approve", by=by, digest="d", identity=identity)


def test_person_of_maps_a_webhook_sender_to_its_channel() -> None:
    assert person_of(_review("webhook:ops:alice")) == "webhook:ops"
    assert person_of(_review("webhook:webhook:bob", "x")) == "webhook:webhook"
    assert person_of(_review("webhook:dana")) == "webhook:dana"
    assert person_of(_review("slack:U1", "dana")) == "dana"


async def test_two_webhook_senders_count_once_toward_two_approvers() -> None:
    gate, _ = gate_with(
        {
            "approvers": {"a": {"channel": "hooks"}, "b": {"channel": "hooks"}},
            "rules": {"r": {"ask": "x", "approver": ["a", "b"]}},
        },
        channels=[Inbox("hooks")],
    )
    p = await gate.authorize({"tool": "x", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="webhook:hooks:alice"))
    await gate.respond(p.approval.id, hitl.approve(by="webhook:hooks:bob"))
    got = await gate.get(p.approval.id)
    assert got is not None and got.status == "pending"


def test_a_rule_level_quorum_over_a_webhook_approver_is_a_load_error() -> None:
    """R6: a named approver, and the default approver, on a webhook channel."""
    hooks = webhook(name="hooks", secret="s", url="https://hooks.test")
    with pytest.raises(hitl.PolicyError) as err:
        gate_with(
            {"approvers": {"ops": {"channel": "hooks"}}, "rules": {"r": {"ask": "x", "approver": "ops", "quorum": 2}}},
            channels=[hooks],
        )
    assert [(i.code, i.path) for i in err.value.issues] == [("shared_secret_quorum", "rules.r.quorum")]
    with pytest.raises(hitl.PolicyError) as err2:
        gate_with({"rules": {"r": {"ask": "x", "quorum": 2}}}, channels=[hooks])
    assert [i.code for i in err2.value.issues] == ["shared_secret_quorum"]
    gate_with({"rules": {"r": {"ask": "x", "quorum": 2}}}, channels=[Inbox("people")], default_channel="people")
