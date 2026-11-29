"""Freeze_args reveals SecretStr for the digest (and keeps its path for masking); values JSON
cannot represent are hitl.invalid_args, never coerced."""

from __future__ import annotations

import datetime
import json
from typing import Annotated, Any

import pytest
from pydantic import AfterValidator, SecretBytes, SecretStr
from viewportai.core import SpecError, ToolCallEvent, ToolContext, tool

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


async def test_a_tool_whose_validator_changes_its_args_is_refused_before_anything_is_asked() -> None:
    """A validator that changes its own output: core refuses the tool at the call (core.tool_args_unstable), so no
    approval is asked and nothing runs, edited or not."""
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
    with pytest.raises(SpecError) as err:
        await wrapped.execute({"memo": "rent"}, ctx)
    assert err.value.code == "core.tool_args_unstable"
    assert [x async for x in gate.pending()] == []
    assert ran == []


# ---------------------------------------------------------------- what you approve is what runs (core substitution)


def _edits_policy() -> dict[str, object]:
    return {"approvers": {"f": {"channel": "inbox"}}, "rules": {"r": {"ask": "note", "approver": "f", "edits": True}}}


_CTX = ToolContext(call_id="c1", attributes={"hitl": {"adapter": "x", "scope": "s", "wait": False}})


async def test_an_edited_approval_runs_and_records_the_edited_args_with_their_substitution() -> None:
    from viewportai.core import trace

    ran: list[str] = []

    @tool
    def note(memo: str) -> str:
        """Note."""
        ran.append(memo)
        return "ok"

    gate, _ = gate_with(_edits_policy(), channels=[Inbox()])
    wrapped = gate.wrap(note)
    with pytest.raises(hitl.ApprovalPending):
        await wrapped.execute({"memo": "rent"}, _CTX)
    [a] = [x async for x in gate.pending()]
    await gate.respond(a.id, hitl.approve(by="inbox:dana", edited_args={"memo": "deposit"}))
    async with trace() as t:
        assert await wrapped.execute({"memo": "rent"}, _CTX) == "ok"
    assert ran == ["deposit"]
    [call] = [e for e in t.trajectory.events if isinstance(e, ToolCallEvent)]
    assert call.args == {"memo": "deposit"}
    attrs = call.attributes or {}
    assert attrs.get("viewport.args.substituted_by") == "hitl"
    assert str(attrs.get("viewport.args.requested_digest", "")).startswith("sha256:")


async def test_an_unedited_approval_records_no_substitution() -> None:
    from viewportai.core import trace

    @tool
    def note(memo: str) -> str:
        """Note."""
        return "ok"

    gate, _ = gate_with(_edits_policy(), channels=[Inbox()])
    wrapped = gate.wrap(note)
    with pytest.raises(hitl.ApprovalPending):
        await wrapped.execute({"memo": "rent"}, _CTX)
    [a] = [x async for x in gate.pending()]
    await gate.respond(a.id, hitl.approve(by="inbox:dana"))
    async with trace() as t:
        assert await wrapped.execute({"memo": "rent"}, _CTX) == "ok"
    [call] = [e for e in t.trajectory.events if isinstance(e, ToolCallEvent)]
    assert call.args == {"memo": "rent"}
    assert "viewport.args.substituted_by" not in (call.attributes or {})


def _bang_deposits(m: str) -> str:
    """Non-idempotent only for edits starting with "dep": deposit -> deposit! -> deposit!! (the request, rent, is
    stable)."""
    return f"{m}!" if m.startswith("dep") else m


async def test_an_edit_whose_validation_is_not_idempotent_never_runs() -> None:
    ran: list[str] = []

    @tool
    def note(memo: Annotated[str, AfterValidator(_bang_deposits)]) -> str:
        """Note."""
        ran.append(memo)
        return "ok"

    gate, _ = gate_with(_edits_policy(), channels=[Inbox()])
    wrapped = gate.wrap(note)
    with pytest.raises(hitl.ApprovalPending):
        await wrapped.execute({"memo": "rent"}, _CTX)
    [a] = [x async for x in gate.pending()]
    await gate.respond(a.id, hitl.approve(by="inbox:dana", edited_args={"memo": "deposit"}))
    with pytest.raises(SpecError) as err:
        await wrapped.execute({"memo": "rent"}, _CTX)
    assert err.value.code in ("core.tool_args_unstable", "core.tool_args_invalid")
    assert ran == []


async def test_an_edit_that_validation_turns_into_other_args_is_refused_as_a_digest_mismatch() -> None:
    ran: list[str] = []

    @tool
    def note(memo: Annotated[str, AfterValidator(lambda m: m.strip())]) -> str:
        """Note."""
        ran.append(memo)
        return "ok"

    gate, _ = gate_with(_edits_policy(), channels=[Inbox()])
    wrapped = gate.wrap(note)
    with pytest.raises(hitl.ApprovalPending):
        await wrapped.execute({"memo": "rent"}, _CTX)
    [a] = [x async for x in gate.pending()]
    # The approver approved " deposit " (with spaces); validation would run "deposit": not what was approved.
    await gate.respond(a.id, hitl.approve(by="inbox:dana", edited_args={"memo": " deposit "}))
    with pytest.raises(hitl.HitlError) as err:
        await wrapped.execute({"memo": "rent"}, _CTX)
    assert err.value.code == "hitl.digest_mismatch"
    assert ran == []


async def test_a_redacted_approval_still_runs_with_its_real_args() -> None:
    ran: list[str] = []

    @tool
    def pay(card: str, amount: int) -> str:
        """Pay."""
        ran.append(card)
        return "ok"

    policy = {
        "approvers": {"f": {"channel": "inbox"}},
        "rules": {"r": {"ask": "pay", "approver": "f"}},
        "secrets": {"pay": ["$.args.card"]},
    }
    inbox = Inbox()
    gate, _ = gate_with(policy, channels=[inbox])
    wrapped = gate.wrap(pay)
    with pytest.raises(hitl.ApprovalPending):
        await wrapped.execute({"card": "4111111111111111", "amount": 5}, _CTX)
    assert "4111" not in str(inbox.requests[0].args)
    [a] = [x async for x in gate.pending()]
    await gate.respond(a.id, hitl.approve(by="inbox:dana"))
    assert await wrapped.execute({"card": "4111111111111111", "amount": 5}, _CTX) == "ok"
    assert ran == ["4111111111111111"]


async def test_a_plain_def_gated_tool_is_never_run_in_place_under_a_running_loop() -> None:
    """The approval wait belongs to the event loop: calling the gated core tool synchronously inside a running loop
    is refused by name (core.tool_sync_in_loop), never run past the wait."""
    ran: list[str] = []

    @tool
    def note(memo: str) -> str:
        """Note."""
        ran.append(memo)
        return "ok"

    gate, _ = gate_with(_edits_policy(), channels=[Inbox()])
    wrapped = gate.wrap(note)
    with pytest.raises(Exception) as err:
        wrapped(memo="rent")  # type: ignore[call-arg]
    assert getattr(err.value, "code", None) == "core.tool_sync_in_loop"
    assert "hitl" in str(err.value)
    assert ran == []


# ---------------------------------------------------------------- an edit never runs a redaction marker

_RUNTIME_SECRET = "s3cr3t-runtime-value-0123"
_EDITS_REDACTED: dict[str, object] = {
    "approvers": {"f": {"channel": "inbox"}},
    "rules": {"r": {"ask": "call_api", "approver": "f", "edits": "redacted"}},
}


@tool
def call_api(payload: dict[str, Any], note: str) -> str:
    """Call an API."""
    return f"called with {payload['token']}"


async def _pending_call_with_a_runtime_secret() -> tuple[hitl.Gate, hitl.MemoryStore, Any, hitl.Approval]:
    store = hitl.MemoryStore()
    gate, _ = gate_with(_EDITS_REDACTED, channels=[Inbox()], store=store, receipts=True)
    wrapped = gate.wrap(call_api)
    with pytest.raises(hitl.ApprovalPending):
        await wrapped.execute(_secret_args(), _CTX)
    [a] = [x async for x in gate.pending()]
    return gate, store, wrapped, a


def _secret_args() -> dict[str, Any]:
    return {"payload": {"token": SecretStr(_RUNTIME_SECRET), "n": 1}, "note": "a"}


async def test_an_edit_that_still_holds_a_redaction_marker_is_refused_and_the_approval_stays_pending() -> None:
    gate, store, _, a = await _pending_call_with_a_runtime_secret()
    shown: dict[str, Any] = dict(a.action.args or {})
    r = await gate.respond(a.id, hitl.approve(by="inbox:dana", edited_args={**shown, "note": "b"}))
    assert (r.status, r.code) == ("rejected", "hitl.edit_touches_redacted")
    assert r.message == "This edit still contains a redacted value; approve without editing, or deny"
    still = await gate.get(a.id)
    assert still is not None and still.status == "pending" and still.consumed_at is None
    # The runtime secret is never stored: not in the approval record, not in the receipts.
    stored = [x.to_json() for x in (await store.list()).items]
    assert _RUNTIME_SECRET not in json.dumps(stored)
    receipts = [rc async for rc in store.receipts.read()]
    assert receipts and _RUNTIME_SECRET not in json.dumps(receipts)


async def test_an_edit_that_replaces_the_marker_with_a_real_value_is_accepted() -> None:
    gate, _, wrapped, a = await _pending_call_with_a_runtime_secret()
    edited = {"payload": {"token": "a-new-token", "n": 1}, "note": "b"}
    r = await gate.respond(a.id, hitl.approve(by="inbox:dana", edited_args=edited))
    assert r.status == "accepted"
    assert await wrapped.execute(_secret_args(), _CTX) == "called with a-new-token"


async def test_granted_args_holding_a_marker_never_run() -> None:
    """Defense in depth: an approval whose granted args hold a marker (written around the lifecycle) is refused at
    consume, before anything runs."""
    _, store, wrapped, a = await _pending_call_with_a_runtime_secret()
    marked = dict(a.action.args or {})
    forged = a.evolve(
        version=a.version + 1,
        status="approved",
        decided_at=a.requested_at,
        decided_by="inbox:dana",
        granted_args=marked,
        requirements=[req.model_copy(update={"satisfied": True}) for req in a.requirements],
    )
    assert not isinstance(await store.update(forged, a.version), hitl.Conflict)
    with pytest.raises(hitl.ActionDenied) as denied:
        await wrapped.execute(_secret_args(), _CTX)
    assert denied.value.authorization.code == "hitl.edit_touches_redacted"


async def test_the_terminal_re_asks_after_an_edit_that_still_holds_a_marker() -> None:
    import io

    request = hitl.ApprovalRequest.model_validate(
        {
            "approval_id": "apr_1",
            "tool": "call_api",
            "args": {"token": "[redacted hmac:0123456789ab]", "note": "a"},
            "args_digest": "sha256:" + "1" * 64,
            "digest": "sha256:" + "2" * 64,
            "risk": 0,
            "rules": ["r"],
            "reason": "r",
            "requester": None,
            "tenant": None,
            "expires_at": "2026-11-25T11:00:00.000Z",
            "approver": "f",
            "to": None,
            "edits": True,
        }
    )
    out = io.StringIO()
    channel = hitl.terminal(input=io.StringIO("e\nd\nno\n"), output=out, tty=True, editor=lambda s: s)
    review = await channel.prompt(request)
    assert review is not None and review.answer == "deny"
    assert "This edit still contains a redacted value; approve without editing, or deny" in out.getvalue()
