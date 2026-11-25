# Untyped data in tests (policies are untyped documents):
# unknown-type reports are off, every other strict check stays on.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false
# pyright: reportUnknownVariableType=false, reportUnknownLambdaType=false
"""Host reviewer eligibility (DESIGN D3)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import pytest

from viewportai import hitl

from .helpers import Inbox, gate_with

if TYPE_CHECKING:
    from viewportai.hitl import ApproverRef

ACTION = {"tool": "refund", "args": {"amount": 900}, "call_id": "c1", "actor": {"id": "user:req"}}


def policy(members: Any) -> dict[str, Any]:
    return {
        "approvers": {"finance": {"channel": "inbox", "members": members}},
        "rules": {"r": {"ask": "refund", "approver": "finance"}},
    }


async def pending(gate: hitl.Gate, action: dict[str, Any] = ACTION) -> hitl.Approval:
    a = await gate.authorize(action, wait=False)
    assert a.approval is not None
    return a.approval


async def test_permission_members_are_decided_by_the_host() -> None:
    calls: list[tuple[str, str | None, str]] = []

    def reviewer(approver: ApproverRef, identity: str, approval: hitl.Approval) -> bool:
        calls.append((approver.name, approver.permission, identity))
        return identity == "slack:UDANA"

    gate, _ = gate_with(policy({"permission": "refunds.approve"}), channels=[Inbox()], reviewer=reviewer)
    ap = await pending(gate)
    no = await gate.respond(ap.id, hitl.approve(by="slack:UMALLORY"))
    assert no.status == "rejected" and no.code == "hitl.not_a_member"
    ok = await gate.respond(ap.id, hitl.approve(by="slack:UDANA"))
    assert ok.status == "accepted" and ok.approval is not None and ok.approval.status == "approved"
    assert ok.approval.reviews[-1].eligible_for == ("finance",)
    assert calls == [("finance", "refunds.approve", "slack:UMALLORY"), ("finance", "refunds.approve", "slack:UDANA")]


async def test_a_list_needs_membership_and_the_hosts_yes() -> None:
    async def reviewer(approver: ApproverRef, identity: str, approval: hitl.Approval) -> bool:
        assert approver.members == ("inbox:dana", "inbox:bob")
        return identity == "inbox:dana"

    gate, _ = gate_with(policy(["inbox:dana", "inbox:bob"]), channels=[Inbox()], reviewer=reviewer)
    ap = await pending(gate)
    assert (await gate.respond(ap.id, hitl.approve(by="inbox:eve"))).code == "hitl.not_a_member"
    assert (await gate.respond(ap.id, hitl.approve(by="inbox:bob"))).code == "hitl.not_a_member"
    assert (await gate.respond(ap.id, hitl.approve(by="inbox:dana"))).status == "accepted"


def test_a_permission_without_a_reviewer_is_a_policy_error() -> None:
    with pytest.raises(hitl.PolicyError) as e:
        hitl.Gate(policy({"permission": "refunds.approve"}))
    assert e.value.issues[0].code == "reviewer_required"
    assert e.value.issues[0].path == "approvers.finance.members.permission"
    with pytest.raises(hitl.PolicyError) as bad:
        hitl.Gate(policy({"permission": ""}), reviewer=lambda *a: True)
    assert bad.value.issues[0].path == "approvers.finance.members.permission"
    with pytest.raises(hitl.PolicyError):
        hitl.Gate(policy({"permission": "x", "role": "y"}), reviewer=lambda *a: True)


async def test_reviewer_errors_and_timeouts_reject() -> None:
    def broken(approver: ApproverRef, identity: str, approval: hitl.Approval) -> bool:
        raise RuntimeError("directory down")

    gate, _ = gate_with(policy({"permission": "p"}), channels=[Inbox()], reviewer=broken)
    ap = await pending(gate)
    assert (await gate.respond(ap.id, hitl.approve(by="slack:UDANA"))).code == "hitl.not_a_member"

    never = asyncio.Event()

    async def slow(approver: ApproverRef, identity: str, approval: hitl.Approval) -> bool:
        await never.wait()
        return True

    gate2, clock = gate_with(policy({"permission": "p"}), channels=[Inbox()], reviewer=slow, reviewer_timeout_ms=1000)
    ap2 = await pending(gate2)
    task = asyncio.ensure_future(gate2.respond(ap2.id, hitl.approve(by="slack:UDANA")))
    for _ in range(1000):
        if clock.pending:
            break
        await asyncio.sleep(0)
    clock.advance(1000)
    assert (await asyncio.wait_for(task, 2)).code == "hitl.not_a_member"

    gate3, _ = gate_with(policy({"permission": "p"}), channels=[Inbox()], reviewer=lambda *a: "yes")
    ap3 = await pending(gate3)
    assert (await gate3.respond(ap3.id, hitl.approve(by="slack:UDANA"))).code == "hitl.not_a_member"


async def test_self_approval_and_digest_run_before_the_reviewer() -> None:
    asked: list[str] = []

    def reviewer(approver: ApproverRef, identity: str, approval: hitl.Approval) -> bool:
        asked.append(identity)
        return True

    gate, _ = gate_with(
        policy({"permission": "p"}),
        channels=[Inbox()],
        reviewer=reviewer,
        identities={"slack:UREQ": "person:req", "user:req": "person:req"},
    )
    ap = await pending(gate)
    assert (await gate.respond(ap.id, hitl.approve(by="slack:UREQ"))).code == "hitl.self_approval"
    bad = await gate.respond(ap.id, hitl.approve(by="slack:UDANA", digest="sha256:" + "0" * 64))
    assert bad.code == "hitl.digest_mismatch"
    assert asked == []


async def test_trusted_resume_payloads_skip_the_reviewer() -> None:
    gate, _ = gate_with(policy({"permission": "p"}), channels=[Inbox()], reviewer=lambda *a: False)
    ap = await pending(gate)
    r = await gate.respond(ap.id, hitl.approve(by="langgraph:resume"), trusted=True)
    assert r.status == "accepted" and r.approval is not None and r.approval.status == "approved"


async def test_quorum_counts_only_host_approved_people() -> None:
    doc = {
        "approvers": {"ops": {"channel": "inbox", "members": {"permission": "deploy"}, "quorum": 2}},
        "rules": {"d": {"ask": "deploy", "approver": "ops"}},
    }
    gate, _ = gate_with(doc, channels=[Inbox()], reviewer=lambda a, who, ap: who != "inbox:intern")
    ap = await pending(gate, {"tool": "deploy", "call_id": "d1"})
    assert (await gate.respond(ap.id, hitl.approve(by="inbox:intern"))).code == "hitl.not_a_member"
    first = await gate.respond(ap.id, hitl.approve(by="inbox:a"))
    assert first.approval is not None and first.approval.status == "pending"
    second = await gate.respond(ap.id, hitl.approve(by="inbox:b"))
    assert second.approval is not None and second.approval.status == "approved"
