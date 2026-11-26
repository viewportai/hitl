# pyright: reportUnknownLambdaType=false
"""Redacted approval requests; edits over redacted args need ``edits: redacted`` (Console H6)."""

from __future__ import annotations

from typing import Any

import pytest

from viewportai import hitl

from .helpers import Inbox, gate_with


def _policy(edits: object) -> dict[str, Any]:
    return {"rules": {"large": {"ask": "issue_refund", "when": {"args": {"amount": {"gt": 50}}}, "edits": edits}}}


ACTION = {"tool": "issue_refund", "args": {"amount": 900, "card": "4111111111111111"}, "call_id": "c1"}


def _mask(args: Any, _: hitl.Action) -> Any:
    return {**args, "card": "****"}


async def test_edits_over_redacted_args_are_refused_and_recorded() -> None:
    inbox = Inbox()
    gate, _ = gate_with(_policy(True), channels=[inbox], redact=_mask, receipts=True)
    p = await gate.authorize(ACTION, wait=False)
    assert p.approval is not None
    assert (p.approval.redacted, p.approval.edits) == (True, False)
    req = inbox.requests[0]
    assert (req.redacted, req.edits, req.args["card"]) == (True, False, "****")
    r = await gate.respond(p.approval.id, hitl.approve(by="inbox:dana", edited_args={"amount": 40, "card": "****"}))
    assert (r.status, r.code) == ("rejected", "hitl.edits_redacted")
    got = await gate.get(p.approval.id)
    assert got is not None and got.status == "pending"
    receipts: Any = gate.store.receipts
    assert "hitl.edits_redacted" in [x.get("code") async for x in receipts.read()]
    assert (await gate.respond(p.approval.id, hitl.approve(by="inbox:dana"))).status == "accepted"


async def test_edits_redacted_opts_in_and_an_unchanged_redaction_is_not_redacted() -> None:
    gate, _ = gate_with(_policy("redacted"), channels=[Inbox()], redact=_mask)
    p = await gate.authorize(ACTION, wait=False)
    assert p.approval is not None
    assert (p.approval.redacted, p.approval.edits) == (True, True)
    r = await gate.respond(
        p.approval.id, hitl.approve(by="inbox:dana", edited_args={"amount": 40, "card": "4111111111111111"})
    )
    assert r.status == "accepted"
    out = (await gate.evaluate(ACTION)).to_json()
    assert (out["edits"], out["edits_redacted"]) == (True, True)

    same, _ = gate_with(_policy(True), channels=[Inbox()], redact=lambda a, _: a)
    q = await same.authorize(ACTION, wait=False)
    assert q.approval is not None
    assert (q.approval.redacted, q.approval.edits) == (False, True)
    assert "edits_redacted" not in (await same.evaluate(ACTION)).to_json()


async def test_a_raising_redact_hook_withholds_the_args_and_counts_as_redacted() -> None:
    def boom(_: Any, __: hitl.Action) -> Any:
        raise RuntimeError("boom")

    gate, _ = gate_with(_policy(True), channels=[Inbox()], redact=boom)
    p = await gate.authorize(ACTION, wait=False)
    assert p.approval is not None
    assert (p.approval.redacted, p.approval.edits, p.approval.action.args) == (True, False, "[redacted]")


def test_edits_must_be_true_false_or_redacted() -> None:
    with pytest.raises(hitl.PolicyError, match="true, false or redacted"):
        hitl.Policy.from_object(_policy("sometimes"))
    rule = hitl.Policy.from_object(_policy("redacted")).rules[0]
    assert (rule.edits, rule.edits_redacted) == (True, True)
