"""Consume by approval id, approvals bound to one execution key, the stored-key trap, and reading an execution (the
twin of ts/test/consume-by-id.test.ts)."""

from __future__ import annotations

import re
from typing import Any

import pytest

from viewportai import hitl

from .helpers import Inbox, gate_with

POLICY: dict[str, Any] = {
    "approvers": {"ops": {"channel": "inbox"}},
    "rules": {"review": {"ask": "send", "approver": "ops"}},
}


def _gate(**extra: Any) -> hitl.Gate:
    gate, _ = gate_with({**POLICY, **extra}, channels=[Inbox()])
    return gate


def _send(**over: Any) -> dict[str, Any]:
    return {"tool": "send", "args": {"to": "a@example.com"}, **over}


async def _asked(gate: hitl.Gate, action: dict[str, Any], **options: Any) -> str:
    asked = await gate.authorize(action, wait=False, consume=False, **options)
    assert asked.approval is not None
    return asked.approval.id


# ---------------------------------------------------------------- gate.consume(approval_id)


async def test_consumes_an_approved_approval_by_id_reentrantly_and_another_key_is_already_used() -> None:
    gate = _gate()
    aid = await _asked(gate, _send(call_id="c1"))
    assert (await gate.consume(aid, execution_key="msg-1")).status == "pending"
    await gate.respond(aid, hitl.approve(by="inbox:ops"))
    a = await gate.consume(aid, execution_key="msg-1")
    assert a.status == "approved"
    assert a.args == {"to": "a@example.com"}
    again = await gate.consume(aid, execution_key="msg-1")
    assert again.status == "approved"
    assert again.execution_key == "msg-1"
    assert (await gate.consume(aid, execution_key="msg-2")).code == "hitl.already_used"
    await a.succeeded()


async def test_refuses_denied_approvals_other_tenants_ids_and_a_missing_key() -> None:
    gate = _gate()
    aid = await _asked(gate, _send(call_id="c1", tenant="t1"))
    with pytest.raises(hitl.HitlError) as e:
        await gate.consume(aid, execution_key="k")
    assert e.value.code == "hitl.not_found"
    with pytest.raises(hitl.HitlError) as e:
        await gate.consume(aid, execution_key="k", tenant="t2")
    assert e.value.code == "hitl.not_found"
    with pytest.raises(hitl.HitlError) as e:
        await gate.consume(aid, execution_key="", tenant="t1")
    assert e.value.code == "hitl.key_required"
    await gate.respond(aid, hitl.deny(by="inbox:ops", message="no"))
    assert (await gate.consume(aid, execution_key="k", tenant="t1")).status == "denied"


async def test_re_evaluates_the_current_policy_on_the_approved_args_edited_when_edited() -> None:
    gate = _gate(rules={"review": {"ask": "send", "approver": "ops", "edits": True}})
    aid = await _asked(gate, _send(call_id="c1"))
    await gate.respond(aid, hitl.approve(by="inbox:ops", edited_args={"to": "b@example.com"}))
    a = await gate.consume(aid, execution_key="k1")
    assert a.status == "approved"
    assert a.args == {"to": "b@example.com"}


async def test_needs_the_args_when_the_stored_ones_are_redacted_and_they_must_be_the_approved_ones() -> None:
    gate = _gate(secrets={"send": ["$.args.to"]})
    aid = await _asked(gate, _send(call_id="c1"))
    await gate.respond(aid, hitl.approve(by="inbox:ops"))
    with pytest.raises(hitl.HitlError) as e:
        await gate.consume(aid, execution_key="k1")
    assert e.value.code == "hitl.args_required"
    assert (await gate.consume(aid, execution_key="k1", args={"to": "evil@example.com"})).code == "hitl.digest_mismatch"
    a = await gate.consume(aid, execution_key="k2", args={"to": "a@example.com"})
    assert a.status == "approved"


def test_the_sync_api_consumes_and_reads_an_execution() -> None:
    gate = _gate()
    asked = gate.sync.authorize(_send(call_id="c1"), wait=False, consume=False)
    assert asked.approval is not None
    gate.sync.respond(asked.approval.id, hitl.approve(by="inbox:ops"))
    a = gate.sync.consume(asked.approval.id, execution_key="msg-1")
    assert a.status == "approved"
    gate.sync.settle("msg-1", ok=True)
    found = gate.sync.execution("msg-1")
    assert found is not None and found.settled_at is not None


# ---------------------------------------------------------------- approvals bound to one execution key


async def test_bind_execution_key_refuses_any_other_key_or_none_and_the_bound_key_consumes() -> None:
    gate = _gate()
    asked = await gate.authorize(_send(call_id="c1"), wait=False, consume=False, bind_execution_key="th:c1")
    assert asked.approval is not None
    assert asked.approval.bound_execution_key == "th:c1"
    aid = asked.approval.id
    await gate.respond(aid, hitl.approve(by="inbox:ops"))
    assert (await gate.consume(aid, execution_key="anything")).code == "hitl.execution_key_mismatch"
    other = await gate.authorize(_send(call_id="c1"), wait=False, execution_key="other")
    assert other.code == "hitl.execution_key_mismatch"
    assert (await gate.authorize(_send(call_id="c1"), wait=False)).code == "hitl.execution_key_mismatch"
    assert (await gate.consume(aid, execution_key="th:c1")).status == "approved"


async def test_execution_key_call_id_makes_the_call_id_the_key_and_binds_the_approval() -> None:
    gate = _gate()
    asked = await gate.authorize(_send(call_id="msg-7"), wait=False, execution_key="call_id")
    assert asked.approval is not None
    assert asked.approval.bound_execution_key == "callid:-:-:-:msg-7"
    await gate.respond(asked.approval.id, hitl.approve(by="inbox:ops"))
    mismatch = await gate.authorize(_send(call_id="msg-7"), wait=False, execution_key="anything")
    assert mismatch.code == "hitl.execution_key_mismatch"
    ok = await gate.authorize(_send(call_id="msg-7"), wait=False, execution_key="call_id")
    assert ok.status == "approved"
    assert ok.execution_key == "callid:-:-:-:msg-7"
    assert (await gate.authorize(_send(), wait=False, execution_key="call_id")).code == "hitl.key_required"


async def test_an_unbound_approval_records_no_bound_key_on_the_wire() -> None:
    gate = _gate()
    aid = await _asked(gate, _send(call_id="c1"))
    stored = await gate.get(aid)
    assert stored is not None
    assert "bound_execution_key" not in stored.to_json()


# ---------------------------------------------------------------- a stored idempotency key passed back as key


async def test_a_stored_idempotency_key_passed_back_finds_the_same_approval() -> None:
    gate = _gate()
    for action in (_send(call_id="c1"), _send()):
        first = await gate.authorize(
            action, wait=False, consume=False, key="langgraph:th:c1", adapter="langgraph", scope="th"
        )
        assert first.approval is not None
        stored = await gate.get(first.approval.id)
        assert stored is not None
        assert re.fullmatch(r"langgraph:th:c1:sha256:[0-9a-f]{64}", stored.idempotency_key)
        again = await gate.authorize(
            action, wait=False, consume=False, key=stored.idempotency_key, adapter="langgraph", scope="th"
        )
        assert again.approval is not None and again.approval.id == first.approval.id


# ---------------------------------------------------------------- gate.execution(key)


async def test_reads_an_execution_record_tenant_checked_for_an_idempotent_verify_after_settle() -> None:
    gate = _gate()
    aid = await _asked(gate, _send(call_id="c1", tenant="t1"))
    await gate.respond(aid, hitl.approve(by="inbox:ops"))
    a = await gate.consume(aid, execution_key="msg-1", tenant="t1")
    await gate.settle("msg-1", ok=True, tenant="t1")
    assert (await gate.consume(aid, execution_key="msg-1", tenant="t1")).code == "hitl.already_used"
    found = await gate.execution("msg-1", tenant="t1")
    assert found is not None and found.key == "msg-1" and found.approval_id == aid
    assert found.settled_at is not None
    assert await gate.execution("msg-1", tenant="t2") is None
    assert await gate.execution("msg-1") is None
    assert await gate.execution("nope", tenant="t1") is None
    assert a.status == "approved"


async def test_a_stale_bound_approval_re_asked_by_consume_by_id_keeps_its_binding() -> None:
    gate, clock = gate_with(
        {"approvers": {"ops": {"channel": "inbox", "timeout": "10m"}}, "rules": POLICY["rules"]}, channels=[Inbox()]
    )
    asked = await gate.authorize(_send(call_id="c1"), wait=False, consume=False, bind_execution_key="th:c1")
    assert asked.approval is not None
    await gate.respond(asked.approval.id, hitl.approve(by="inbox:ops"))
    clock.advance(11 * 60_000)  # approved but not used in time: consuming asks again
    again = await gate.consume(asked.approval.id, execution_key="th:c1")
    assert again.status == "pending"
    assert again.approval is not None and again.approval.id != asked.approval.id
    assert again.approval.bound_execution_key == "th:c1"


async def test_execution_key_call_id_is_leased_a_second_authorize_before_settle_is_in_progress() -> None:
    gate = _gate()
    act = {"tool": "send", "args": {"to": "a@x"}, "call_id": "toolu_1"}
    asked = await gate.authorize(act, wait=False, execution_key="call_id")
    assert asked.approval is not None
    await gate.respond(asked.approval.id, hitl.approve(by="inbox:ops"))
    first = await gate.authorize(act, wait=False, execution_key="call_id")
    second = await gate.authorize(act, wait=False, execution_key="call_id")
    assert (first.status, second.code) == ("approved", "hitl.execution_in_progress")
    await first.succeeded()
    assert (await gate.authorize(act, wait=False, execution_key="call_id")).code == "hitl.already_used"


async def test_execution_key_call_id_two_tenants_with_the_same_call_id_do_not_collide() -> None:
    gate = _gate()
    keys: list[str | None] = []
    for tenant in ("t1", "t2"):
        act = {"tool": "send", "args": {"to": "a@x"}, "call_id": "toolu_1", "tenant": tenant}
        asked = await gate.authorize(act, wait=False, execution_key="call_id")
        assert asked.approval is not None
        await gate.respond(asked.approval.id, hitl.approve(by="inbox:ops"))
        ok = await gate.authorize(act, wait=False, execution_key="call_id")
        assert ok.status == "approved"
        keys.append(ok.execution_key)
        await ok.succeeded()
    assert keys == ["callid:t1:-:-:toolu_1", "callid:t2:-:-:toolu_1"]


async def test_tenant_b_consuming_under_msg_1_never_blocks_tenant_a_s_msg_1() -> None:
    gate = _gate()
    ids: list[str] = []
    for tenant in ("t1", "t2"):
        aid = await _asked(gate, _send(call_id="c1", tenant=tenant))
        ids.append(aid)
        await gate.respond(aid, hitl.approve(by="inbox:ops"))
    b = await gate.consume(ids[1], execution_key="msg-1", tenant="t2")
    assert b.status == "approved"
    a = await gate.consume(ids[0], execution_key="msg-1", tenant="t1")
    assert a.status == "approved"
    for tenant, aid in (("t1", ids[0]), ("t2", ids[1])):
        found = await gate.execution("msg-1", tenant=tenant)
        assert found is not None and found.key == "msg-1" and found.approval_id == aid
    await a.succeeded()
    await b.succeeded()
    settled = await gate.execution("msg-1", tenant="t1")
    assert settled is not None and settled.settled_at is not None


async def test_an_execution_key_with_the_tenant_separator_is_refused() -> None:
    gate = _gate()
    refused = await gate.authorize(_send(call_id="c1"), wait=False, execution_key="k\u001ft2")
    assert refused.code == "hitl.key_required"
    aid = await _asked(gate, _send(call_id="c2"))
    with pytest.raises(hitl.HitlError) as e:
        await gate.consume(aid, execution_key="k\u001ft2")
    assert e.value.code == "hitl.key_required"
    assert await gate.execution("k\u001ft2") is None


# ---------------------------------------------------------------- a call-id key stays leased on every route

_ACT: dict[str, Any] = {"tool": "send", "args": {"to": "a@x"}, "call_id": "toolu_1"}


async def _approved_bound() -> tuple[hitl.Gate, str, str]:
    gate = _gate()
    p = await gate.authorize(_ACT, wait=False, execution_key="call_id")
    assert p.approval is not None and p.approval.bound_execution_key is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:ops"))
    return gate, p.approval.id, p.approval.bound_execution_key


async def test_consume_by_id_with_the_bound_string_twice_then_authorize_grants_once() -> None:
    gate, aid, bound = await _approved_bound()
    assert bound == "callid:-:-:-:toolu_1"
    first = await gate.consume(aid, execution_key=bound)
    second = await gate.consume(aid, execution_key=bound)
    third = await gate.authorize(_ACT, wait=False, execution_key="call_id")
    assert [first.status, second.code, third.code] == [
        "approved",
        "hitl.execution_in_progress",
        "hitl.execution_in_progress",
    ]
    await first.succeeded()


async def test_authorize_then_consume_by_id_with_the_bound_string_grants_once() -> None:
    gate, aid, bound = await _approved_bound()
    first = await gate.authorize(_ACT, wait=False, execution_key="call_id")
    second = await gate.consume(aid, execution_key=bound)
    assert [first.status, second.code] == ["approved", "hitl.execution_in_progress"]
    await first.succeeded()


async def test_a_caller_passed_callid_key_is_refused() -> None:
    gate, _, _ = await _approved_bound()
    r = await gate.authorize(_ACT, wait=False, execution_key="callid:-:-:-:toolu_1")
    assert r.code == "hitl.key_required"
    assert 'execution_key="call_id"' in r.decision.reason
