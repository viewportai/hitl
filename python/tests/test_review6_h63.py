"""Review round 6, H6-3: freeze_args reveals SecretStr for the digest (and keeps its path for masking); values JSON
cannot represent are hitl.invalid_args, never coerced."""

from __future__ import annotations

import datetime
from typing import Annotated

import pytest
from pydantic import AfterValidator, SecretBytes, SecretStr
from viewportai.core import ToolContext, tool

from viewportai import hitl
from viewportai.hitl._digest import freeze_args

from .helpers import Inbox, gate_with


def test_secret_str_is_revealed_for_the_digest_and_its_path_kept() -> None:
    a = freeze_args({"card": {"number": SecretStr("4111")}, "pins": [SecretStr("1"), "x"]})
    b = freeze_args({"card": {"number": "4111"}, "pins": ["1", "x"]})
    assert a.digest == b.digest
    assert a.secret_paths == ("$.args.card.number", "$.args.pins[0]")
    assert (
        freeze_args({"card": {"number": SecretStr("5500")}}).digest != freeze_args({"card": {"number": "4111"}}).digest
    )


@pytest.mark.parametrize("value", [SecretBytes(b"x"), b"raw", datetime.date(2026, 11, 25), {1, 2}])
def test_values_json_cannot_represent_are_invalid_args(value: object) -> None:
    with pytest.raises(hitl.HitlError) as err:
        freeze_args({"v": value})
    assert err.value.code == "hitl.invalid_args"


async def test_a_secret_str_arg_is_masked_when_shown_and_bound_when_digested() -> None:
    inbox = Inbox()
    gate, _ = gate_with({"pay": "ask"}, channels=[inbox], default_channel="inbox")
    p = await gate.authorize(
        {"tool": "pay", "args": {"card": {"number": SecretStr("4111")}}, "call_id": "c1"}, wait=False
    )
    assert p.approval is not None
    shown = inbox.requests[0].args
    assert shown["card"]["number"].startswith("[redacted hmac:")
    assert p.approval.args_digest == freeze_args({"card": {"number": "4111"}}).digest


async def test_gate_wrap_refuses_an_edit_its_validator_would_change() -> None:
    """H6-3 (as TS 37c9607): an approver's edit must survive the tool's validation unchanged (hitl.args_unstable)."""
    ran: list[str] = []

    @tool
    def note(memo: Annotated[str, AfterValidator(lambda m: f"{m}!")]) -> str:
        """Note."""
        ran.append(memo)
        return "ok"

    gate, _ = gate_with(
        {"approvers": {"f": {"channel": "inbox"}}, "rules": {"r": {"ask": "note", "approver": "f", "edits": True}}},
        channels=[Inbox()],
    )
    wrapped = gate.wrap(note)
    ctx = ToolContext(call_id="c1", attributes={"hitl": {"adapter": "x", "scope": "s", "wait": False}})
    with pytest.raises(hitl.ApprovalPending):
        await wrapped.execute({"memo": "rent"}, ctx)
    [a] = [x async for x in gate.pending()]
    await gate.respond(a.id, hitl.approve(by="inbox:dana", edited_args={"memo": "deposit"}))
    with pytest.raises(hitl.HitlError) as err:
        await wrapped.execute({"memo": "rent"}, ctx)
    assert err.value.code == "hitl.args_unstable"
    assert ran == []
