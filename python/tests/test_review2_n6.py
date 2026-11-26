"""Review round 2, N6: one shared-secret webhook channel is one person."""

from __future__ import annotations

from viewportai import hitl
from viewportai.hitl.approval._lifecycle import person_of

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
