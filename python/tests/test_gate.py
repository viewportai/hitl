# Untyped data in tests (hooks are passed through **options):
# unknown-type reports are off, every other strict check stays on.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false
# pyright: reportUnknownVariableType=false, reportUnknownLambdaType=false

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from typing import TYPE_CHECKING, Any

import pytest
import viewportai.core as core
from viewportai.core import ToolContext, tool
from viewportai.core.testing import collect

from viewportai import hitl
from viewportai.hitl.policy import ToolSpec
from viewportai.hitl.testing import fake_gate

from .helpers import REFUNDS, Inbox, gate_with, until

if TYPE_CHECKING:
    from pathlib import Path

ACTION = {"tool": "issue_refund", "args": {"order_id": "A-1", "amount": 900}, "call_id": "toolu_1"}


# ---------------------------------------------------------------- construction


def test_gate_accepts_every_policy_form(tmp_path: Path) -> None:
    (tmp_path / "p.yaml").write_text("rules:\n  r: { allow: x }\n")
    assert hitl.Gate(str(tmp_path)).policy.rules[0].id == "r"
    assert hitl.Gate(tmp_path / "p.yaml").policy.files == (str(tmp_path / "p.yaml"),)
    assert hitl.Gate({"lookup_*": "allow"}).policy.rules[0].id == "lookup_*"
    p = hitl.Policy.parse("rules: { r: { deny: x } }")
    assert hitl.Gate(p).policy is p
    assert "Gate(" in repr(hitl.Gate(p))


def test_gate_default_loads_policies_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(hitl.PolicyError):
        hitl.Gate()
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "a.yaml").write_text("rules: { r: { allow: x } }\n")
    assert len(hitl.Gate().policy.rules) == 1


def test_unknown_scorer_is_a_load_error_only_when_scorers_given() -> None:
    doc = {"risk": ["pii"], "rules": {"r": {"allow": "x"}}}
    hitl.Gate(doc)
    with pytest.raises(hitl.PolicyError):
        hitl.Gate(doc, scorers={})


def test_receipts_true_needs_a_store_with_receipts() -> None:
    class Bare(hitl.MemoryStore):
        @property
        def receipts(self) -> Any:
            return None

    with pytest.raises(hitl.HitlError) as e:
        hitl.Gate({"x": "allow"}, store=Bare(), receipts=True)
    assert e.value.code == "hitl.receipts_unavailable"


# ---------------------------------------------------------------- evaluate and authorize


async def test_evaluate_and_policy_outcomes() -> None:
    gate, _ = gate_with(REFUNDS, channels=[Inbox()])
    d = await gate.evaluate({"tool": "issue_refund", "args": {"amount": 900}})
    assert d.effect == "ask" and d.needs_approval and d.rules == ("large-refunds",)
    assert (await gate.evaluate({"tool": "issue_refund", "args": {"amount": 1}})).allowed
    assert (await gate.evaluate({"tool": "nope"})).denied
    bad = await gate.evaluate({"tool": "issue_refund", "args": {"x": float("nan")}})
    assert bad.denied and "Invalid args" in bad.reason


async def test_allow_and_deny_are_values() -> None:
    gate, _ = gate_with(REFUNDS)
    a = await gate.authorize({"tool": "issue_refund", "args": {"amount": 5}})
    assert a.granted and a.status == "allowed" and bool(a) and a.consumed
    assert a.args == {"amount": 5}
    await a.succeeded()
    await a.succeeded()  # idempotent
    d = await gate.authorize({"tool": "delete_everything"})
    assert d.status == "denied" and not d.granted and d.message == "No rule matched; the default is deny"
    with pytest.raises(hitl.ActionDenied) as e:
        d.raise_for_status()
    assert e.value.code == "hitl.denied" and e.value.authorization is d
    assert d.to_json()["granted"] is False
    assert "denied" in repr(d)


async def test_invalid_action_and_review() -> None:
    gate, _ = gate_with(REFUNDS)
    with pytest.raises(hitl.HitlError) as e:
        await gate.authorize({"tool": ""})
    assert e.value.code == "hitl.action_invalid"
    with pytest.raises(hitl.HitlError):
        await gate.respond("apr_x", {"answer": "maybe", "by": "x:y"})
    with pytest.raises(hitl.HitlError):
        await gate.respond("apr_x", hitl.approve())


async def test_suspend_needs_a_key() -> None:
    gate, _ = gate_with(REFUNDS, mode="suspend")
    with pytest.raises(hitl.HitlError) as e:
        await gate.authorize({"tool": "issue_refund", "args": {"amount": 900}})
    assert e.value.code == "hitl.key_required"
    auth = await gate.authorize({"tool": "issue_refund", "args": {"amount": 900}}, key="job-7")
    assert auth.status == "denied" and auth.code == "hitl.no_approver"
    # An action the policy allows outright needs no key.
    assert (await gate.authorize({"tool": "issue_refund", "args": {"amount": 5}})).status == "allowed"


async def test_action_denied_carries_the_full_authorization() -> None:
    gate, _ = gate_with({"rules": {"no": {"deny": "x", "reason": "Never"}}})
    auth = await gate.authorize({"tool": "x"})
    with pytest.raises(hitl.ActionDenied) as e:
        auth.raise_for_status()
    assert e.value.authorization.decision.reason == "Never"


async def test_suspend_then_respond_then_resume() -> None:
    inbox = Inbox()
    decided: list[str] = []
    gate, _ = gate_with(REFUNDS, channels=[inbox], mode="suspend", on_decided=lambda a: decided.append(a.status))
    first = await gate.authorize(ACTION)
    assert first.status == "pending" and first.approval is not None
    with pytest.raises(hitl.ApprovalPending) as e:
        first.raise_for_status()
    assert e.value.approval.id == first.approval.id
    assert len(inbox.requests) == 1 and inbox.requests[0].to is None
    # Re-asking finds the same approval and never delivers twice.
    again = await gate.authorize(ACTION)
    assert again.approval is not None and again.approval.id == first.approval.id and len(inbox.requests) == 1
    assert [a.id async for a in gate.pending()] == [first.approval.id]
    r = await gate.respond(first.approval.id, hitl.approve(by="inbox:dana", id="r1"))
    assert r.status == "accepted" and r.decided and decided == ["approved"]
    assert inbox.updates and inbox.updates[0].status == "approved"
    resumed = await gate.authorize(ACTION)
    assert resumed.status == "approved" and resumed.consumed
    # Single use: the same approval cannot run twice.
    replay = await gate.authorize(ACTION)
    assert replay.status == "denied" and replay.code == "hitl.already_used"
    assert (await gate.respond(first.approval.id, hitl.approve(by="inbox:dana", id="r1"))).status == "duplicate"
    late = await gate.respond(first.approval.id, hitl.deny(by="inbox:bob", id="r2"))
    assert late.status == "conflict" and late.code == "hitl.already_decided"
    assert (await gate.respond("apr_missing", hitl.approve(by="inbox:dana"))).status == "not_found"


async def test_wait_mode_answered_from_another_task() -> None:
    inbox = Inbox()
    gate, _ = gate_with(REFUNDS, channels=[inbox], poll_ms=(5, 20))

    async def answer() -> None:
        while not inbox.requests:
            await asyncio.sleep(0.005)
        await gate.respond(inbox.requests[0].approval_id, hitl.deny(by="inbox:bob", message="amount looks wrong"))

    auth, _ = await asyncio.gather(gate.authorize(ACTION), answer())
    assert auth.status == "denied" and auth.message == "amount looks wrong"


async def test_wait_mode_expires_and_on_timeout_allow() -> None:
    inbox = Inbox()
    policy = {**REFUNDS, "approvers": {"finance": {"channel": "inbox", "timeout": "1s"}}}
    gate, clock = gate_with(policy, channels=[inbox], poll_ms=(5, 10))

    async def tick() -> None:
        while not inbox.requests:
            await asyncio.sleep(0.005)
        clock.advance(1001)

    auth, _ = await asyncio.gather(gate.authorize(ACTION), tick())
    assert auth.status == "expired" and "expired" in auth.message
    veto = {**REFUNDS, "approvers": {"finance": {"channel": "inbox", "timeout": "1s", "on_timeout": "allow"}}}
    gate2, clock2 = gate_with(veto, channels=[Inbox()], mode="suspend")
    p = await gate2.authorize(ACTION)
    assert p.pending
    clock2.advance(1001)
    assert (await gate2.sweep()) == 1
    assert (await gate2.authorize(ACTION)).status == "approved"


async def test_cancel_get_and_sweep() -> None:
    gate, clock = gate_with(REFUNDS, channels=[Inbox()], mode="suspend")
    p = await gate.authorize(ACTION)
    assert p.approval is not None
    c = await gate.cancel(p.approval.id, "user went away", by="user:1")
    assert c.status == "cancelled" and c.decided_by == "user:1"
    assert (await gate.cancel(p.approval.id, "again")).status == "cancelled"
    after = await gate.authorize(ACTION)
    assert after.status == "cancelled" and after.message == "user went away"
    with pytest.raises(hitl.HitlError) as e:
        await gate.cancel("apr_missing", "x")
    assert e.value.code == "hitl.not_found"
    assert await gate.get("apr_missing") is None
    q = await gate.authorize({**ACTION, "call_id": "toolu_2"})
    clock.advance(3_600_001)
    assert q.approval is not None
    assert await gate.sweep() == 1
    got = await gate.get(q.approval.id)
    assert got is not None and got.status == "expired"


async def test_code_approvers_chain_and_quorum() -> None:
    no = hitl.auto("no", lambda r: hitl.deny(message="nope"))
    yes = hitl.auto("yes", lambda r: hitl.approve(reason="fine"))
    skip = hitl.auto("skip", lambda r: hitl.escalate())

    @hitl.auto("async_yes")
    async def async_yes(r: hitl.ApprovalRequest) -> hitl.ReviewInput:
        return hitl.approve()

    junk = hitl.auto("junk", lambda r: "yes please")  # type: ignore[arg-type,return-value]
    policy = {
        "rules": {
            "a": {"ask": "a", "approver": "chained"},
            "b": {"ask": "b", "approver": "two"},
            "c": {"ask": "c", "approver": "junk"},
            "d": {"ask": "d", "approver": "everyone-skips"},
            "e": {"ask": "e", "approver": "vetoed"},
            "f": {"ask": "f", "approver": "short"},
        }
    }
    gate, _ = gate_with(
        policy,
        approvers=[
            hitl.chain("chained", skip, async_yes),
            hitl.quorum("two", 2, yes, async_yes, skip),
            junk,
            hitl.chain("everyone-skips", skip, skip),
            hitl.quorum("vetoed", 1, yes, no),
            hitl.quorum("short", 2, yes, skip),
        ],
    )
    assert (await gate.authorize({"tool": "a"})).status == "approved"
    b = await gate.authorize({"tool": "b"})
    assert b.status == "approved" and b.approval is not None and b.approval.decided_by == "auto:two"
    assert (await gate.authorize({"tool": "c"})).status == "denied"
    assert (await gate.authorize({"tool": "d"})).status == "denied"
    assert (await gate.authorize({"tool": "e"})).message == "nope"
    assert (await gate.authorize({"tool": "f"})).status == "denied"
    with pytest.raises(ValueError, match="quorum"):
        hitl.quorum("bad", 3, yes)


async def test_quorum_of_code_approvers_refuses_humans() -> None:
    inbox = Inbox()
    mixed = hitl.quorum("mixed", 1, hitl.human(inbox), hitl.auto("skip", lambda r: hitl.escalate()))
    gate, _ = gate_with({"rules": {"x": {"ask": "x", "approver": "mixed"}}}, approvers=[mixed], channels=[inbox])
    assert (await gate.authorize({"tool": "x"})).status == "denied"
    with_human = hitl.chain("ch", hitl.human("inbox"))
    gate2, _ = gate_with(
        {"rules": {"x": {"ask": "x", "approver": "ch"}}}, approvers=[with_human], channels=[inbox], mode="suspend"
    )
    assert with_human.kind == "human"
    assert (await gate2.authorize({"tool": "x", "call_id": "c"})).pending


async def test_channel_failure_denies_no_approver() -> None:
    inbox = Inbox()
    inbox.fail = True
    errors: list[str] = []
    gate, _ = gate_with(REFUNDS, channels=[inbox], mode="suspend", on_error=lambda e: errors.append(e.code))
    a = await gate.authorize(ACTION)
    assert a.status == "denied" and a.code == "hitl.no_approver"
    assert "hitl.channel_failed" in errors
    missing_channel = hitl.human("nowhere", name="finance")
    gate2, _ = gate_with(REFUNDS, approvers=[missing_channel], mode="suspend")
    assert (await gate2.authorize(ACTION)).code == "hitl.no_approver"


async def test_default_channel_resolution() -> None:
    inbox = Inbox()
    policy = {"rules": {"x": {"ask": "x"}}}
    gate, _ = gate_with(policy, channels=[inbox], mode="suspend")
    assert (await gate.authorize({"tool": "x", "call_id": "1"})).pending
    gate2, _ = gate_with(policy, channels=[inbox, Inbox("other")], mode="suspend")
    assert (await gate2.authorize({"tool": "x", "call_id": "1"})).code == "hitl.no_approver"
    gate3, _ = gate_with(policy, channels=[inbox, Inbox("other")], default_channel="other", mode="suspend")
    a = await gate3.authorize({"tool": "x", "call_id": "1"})
    assert a.pending and a.approval is not None
    ok = await gate3.respond(a.approval.id, hitl.approve(by="other:me"))
    assert ok.status == "accepted"


async def test_terminal_channel_is_zero_config(monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import sys

    monkeypatch.setattr(sys, "stdin", io.StringIO("a\nlooks fine\n"))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    gate, _ = gate_with({"rules": {"x": {"ask": "x"}}})
    a = await gate.authorize({"tool": "x"})
    assert a.status == "approved" and a.approval is not None
    assert a.approval.decided_by is not None and a.approval.decided_by.startswith("terminal:")
    assert "Approval needed: x" in out.getvalue()


# ---------------------------------------------------------------- edits, grants, limits, scorers


async def test_edits() -> None:
    policy = {
        "approvers": {"finance": {"channel": "inbox"}, "cfo": {"channel": "inbox", "members": ["inbox:cfo"]}},
        "rules": {
            "refunds": {"allow": "issue_refund"},
            "large": {
                "ask": "issue_refund",
                "when": {"args": {"amount": {"gt": 50}}},
                "approver": "finance",
                "edits": True,
            },
            "huge": {
                "ask": "issue_refund",
                "when": {"args": {"amount": {"gt": 1000}}},
                "approver": "cfo",
                "edits": True,
            },
            "never": {"deny": "issue_refund", "when": {"args": {"amount": {"gt": 10000}}}, "reason": "Too big"},
        },
    }
    gate, _ = gate_with(policy, channels=[Inbox()], mode="suspend")
    a = await gate.authorize({**ACTION, "call_id": "e1"})
    assert a.approval is not None
    r = await gate.respond(a.approval.id, hitl.approve(by="inbox:dana", edited_args={"order_id": "A-1", "amount": 60}))
    assert r.status == "accepted" and r.approval is not None and r.approval.granted_digest is not None
    done = await gate.authorize({**ACTION, "call_id": "e1"})
    assert done.status == "approved" and done.args == {"order_id": "A-1", "amount": 60}

    b = await gate.authorize({**ACTION, "call_id": "e2"})
    assert b.approval is not None
    up = await gate.respond(
        b.approval.id, hitl.approve(by="inbox:dana", edited_args={"order_id": "A-1", "amount": 5000})
    )
    assert up.approval is not None and up.approval.status == "pending"
    assert [r.approver for r in up.approval.requirements] == ["finance", "cfo"]
    fin = await gate.respond(b.approval.id, hitl.approve(by="inbox:cfo"))
    assert fin.approval is not None and fin.approval.status == "approved"

    c = await gate.authorize({**ACTION, "call_id": "e3"})
    assert c.approval is not None
    no = await gate.respond(c.approval.id, hitl.approve(by="inbox:dana", edited_args={"amount": 99999}))
    assert no.approval is not None and no.approval.status == "denied"
    assert "denied by policy: Too big" in (no.approval.message or "")

    d = await gate.authorize({**ACTION, "call_id": "e4"})
    assert d.approval is not None
    bad = await gate.respond(d.approval.id, hitl.approve(by="inbox:dana", edited_args={"x": float("inf")}))
    assert bad.status == "rejected" and bad.code == "hitl.invalid_args"


async def test_grants_remember_and_revoke() -> None:
    policy = {"approvers": {"ops": {"channel": "inbox"}}, "rules": {"deploy": {"ask": "deploy", "approver": "ops"}}}
    gate, _ = gate_with(policy, channels=[Inbox()], mode="suspend")
    act = {"tool": "deploy", "args": {"svc": "api"}, "context": {"session_id": "s1"}}
    a = await gate.authorize({**act, "call_id": "1"})
    assert a.approval is not None
    await gate.respond(a.approval.id, hitl.approve(by="inbox:dana", remember={"scope": "session", "match": "tool"}))
    assert (await gate.authorize({**act, "call_id": "1"})).granted
    later = await gate.authorize({**act, "call_id": "2"})
    assert later.status == "allowed" and later.decision.rules[0].startswith("grant:")
    grants = await gate.grants.list(act)
    assert len(grants) == 1
    assert await gate.grants.revoke(grants[0].id)
    assert (await gate.authorize({**act, "call_id": "3"})).pending
    # No key for the scope: nothing is remembered, the approval still stands.
    b = await gate.authorize({"tool": "deploy", "call_id": "4"})
    assert b.approval is not None
    await gate.respond(b.approval.id, hitl.approve(by="inbox:dana", remember={"scope": "thread"}))
    assert (await gate.authorize({"tool": "deploy", "call_id": "4"})).status == "approved"


async def test_limits_two_phase() -> None:
    policy = {
        "rules": {
            "refunds": {"allow": "issue_refund"},
            "budget": {
                "ask": "issue_refund",
                "limit": {"sum": "$.args.amount", "max": 100, "per": "1h", "by": "$.actor.id"},
            },
        }
    }
    gate, _ = gate_with(policy, approvers=[hitl.auto("default", lambda r: hitl.approve())])
    actor = {"id": "user:1"}
    a = await gate.authorize({"tool": "issue_refund", "args": {"amount": 60}, "actor": actor})
    assert a.status == "allowed"
    await a.succeeded()
    b = await gate.authorize({"tool": "issue_refund", "args": {"amount": 60}, "actor": actor})
    assert b.status == "approved" and b.decision.rules == ("budget",)
    await b.failed(RuntimeError("boom"))
    other = await gate.authorize({"tool": "issue_refund", "args": {"amount": 60}, "actor": {"id": "user:2"}})
    assert other.status == "allowed"


async def test_concurrent_allows_cannot_overspend() -> None:
    policy = {
        "rules": {
            "emails": {"allow": "send_email"},
            "rate": {"ask": "send_email", "limit": {"max": 3, "per": "1h"}},
        }
    }
    gate, _ = gate_with(policy)
    results = await asyncio.gather(*(gate.authorize({"tool": "send_email", "args": {"i": i}}) for i in range(10)))
    assert sum(r.status == "allowed" for r in results) <= 3
    assert all(r.status in ("allowed", "denied") for r in results)


async def test_scorers() -> None:
    policy = {
        "risk": ["sync", "async", "boom", "slow", "nan", "missing"],
        "rules": {"all": {"allow": "*"}, "risky": {"deny": "*", "when": {"risk": {"gte": 80}}}},
    }
    gate, _ = gate_with(policy, scorer_timeout_ms=20)
    gate.scorer("sync", lambda a: 1)

    @gate.scorer("async")
    async def _async_scorer(a: hitl.Action) -> int:
        return 2

    def boom(a: hitl.Action) -> int:
        raise RuntimeError("x")

    async def slow(a: hitl.Action) -> int:
        await asyncio.sleep(1)
        return 0

    gate.scorer("boom", boom).scorer("slow", slow).scorer("nan", lambda a: float("nan"))
    d = await gate.authorize({"tool": "x"})
    assert d.status == "denied" and d.decision.risk == 100
    calm, _ = gate_with({"risk": ["s"], "rules": {"all": {"allow": "*"}}}, scorers={"s": lambda a: 30})
    assert (await calm.authorize({"tool": "x"})).decision.risk == 30


async def test_identities_and_self_approval() -> None:
    policy = {"approvers": {"ops": {"channel": "inbox"}}, "rules": {"x": {"ask": "x", "approver": "ops"}}}

    async def by_function(p: str) -> str:
        return "person:dana" if p in ("inbox:dana", "user:dana") else p

    for resolver in ({"inbox:dana": "person:dana", "user:dana": "person:dana"}, by_function):
        gate, _ = gate_with(policy, channels=[Inbox()], mode="suspend", identities=resolver)
        a = await gate.authorize({"tool": "x", "call_id": "1", "actor": {"id": "user:dana"}})
        assert a.approval is not None
        r = await gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
        assert r.status == "rejected" and r.code == "hitl.self_approval"
        assert (await gate.respond(a.approval.id, hitl.approve(by="inbox:bob"))).status == "accepted"

    def broken(p: str) -> str:
        raise RuntimeError("down")

    gate, _ = gate_with(policy, channels=[Inbox()], mode="suspend", identities=broken)
    a = await gate.authorize({"tool": "x", "call_id": "1", "actor": {"id": "user:dana"}})
    assert a.approval is not None
    # A failing resolver never falls back to raw ids.
    r = await gate.respond(a.approval.id, hitl.approve(by="inbox:bob"))
    assert (r.status, r.code) == ("rejected", "hitl.identity_unavailable")


async def test_redact_and_deny_message_hooks(caplog: pytest.LogCaptureFixture) -> None:
    inbox = Inbox()
    gate, _ = gate_with(
        REFUNDS,
        channels=[inbox],
        mode="suspend",
        redact=lambda args, action: {**args, "order_id": "***"},
        deny_message=lambda auth: f"[{auth.status}] {auth.message}",
    )
    a = await gate.authorize(ACTION)
    assert a.approval is not None and a.approval.action.args["order_id"] == "***"
    assert inbox.requests[0].args["order_id"] == "***"
    # Digests cover the unredacted args: the real call still consumes the approval.
    await gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
    assert (await gate.authorize(ACTION)).granted
    assert (await gate.authorize({"tool": "nope", "call_id": "n"})).message.startswith("[denied]")

    def bad_redact(args: Any, action: hitl.Action) -> Any:
        raise RuntimeError("x")

    def bad_message(auth: hitl.Authorization) -> str:
        raise RuntimeError("x")

    gate2, _ = gate_with(REFUNDS, channels=[Inbox()], mode="suspend", redact=bad_redact, deny_message=bad_message)
    b = await gate2.authorize(ACTION)
    assert b.approval is not None and b.approval.action.args == "[redacted]"
    assert (await gate2.authorize({"tool": "nope", "call_id": "n"})).message == "No rule matched; the default is deny"


async def test_hooks_never_change_outcomes() -> None:
    def bad_hook(a: hitl.Approval) -> None:
        raise RuntimeError("x")

    def bad_error_hook(e: hitl.HitlError) -> None:
        raise RuntimeError("x")

    inbox = Inbox()
    inbox.fail = True
    gate, _ = gate_with(REFUNDS, channels=[inbox], mode="suspend", on_decided=bad_hook, on_error=bad_error_hook)
    assert (await gate.authorize(ACTION)).code == "hitl.no_approver"
    unsubscribe = gate.on_decided(lambda a: None)
    unsubscribe()
    unsubscribe()


async def test_reload_keeps_old_policy_on_error(tmp_path: Path) -> None:
    f = tmp_path / "p.yaml"
    f.write_text("rules: { r: { allow: x } }\n")
    gate = hitl.Gate(f)
    f.write_text("rules: { r: { deny: x } }\n")
    info = gate.reload()
    assert info.rules == 1 and gate.policy.rules[0].effect == "deny"
    f.write_text("rules: { r: { nope: x } }\n")
    with pytest.raises(hitl.PolicyError):
        gate.reload()
    assert gate.policy.rules[0].effect == "deny"


async def test_input_schema_rejects_bad_args() -> None:
    gate, _ = gate_with({"x": "allow"})
    schema = {"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]}
    a = await gate.authorize({"tool": "x", "args": {"n": "1"}}, input_schema=schema)
    assert a.code == "hitl.invalid_args"
    assert (await gate.authorize({"tool": "x", "args": {"n": 1}}, input_schema=schema)).granted
    assert (await gate.authorize({"tool": "x", "args": {}}, input_schema={"type": "nonsense"})).granted


# ---------------------------------------------------------------- tools


async def test_wrap_and_tool_context_options() -> None:
    @tool
    async def issue_refund(order_id: str, amount: float, ctx: ToolContext) -> str:
        return f"{order_id}:{amount:g}"

    gate, _ = gate_with(REFUNDS, channels=[Inbox()], mode="suspend")
    gated = gate.wrap(issue_refund, resource=lambda args: f"order:{args['order_id']}", context={"env": "test"})
    assert gate.wrap(gated) is gated
    assert hitl.gated_by(gated) is not None and hitl.gated_by(issue_refund) is None
    assert await gated.execute({"order_id": "A", "amount": 5}, ToolContext(call_id="toolu_8")) == "A:5"
    ctx = ToolContext(
        call_id="toolu_9", attributes={"hitl": {"actor": hitl.Actor(id="user:1"), "tenant": "acme", "wait": False}}
    )
    with pytest.raises(hitl.ApprovalPending) as e:
        await gated.execute({"order_id": "B", "amount": 500}, ctx)
    ap = e.value.approval
    assert ap.action.resource == "order:B" and ap.tenant == "acme" and ap.action.context == {"env": "test"}
    await gate.respond(ap.id, hitl.approve(by="inbox:dana"))
    assert await gated.execute({"order_id": "B", "amount": 500}, ctx) == "B:500"

    @tool
    async def failing(n: int) -> int:
        raise RuntimeError("tool broke")

    g2, _ = gate_with({"failing": "allow"})
    with pytest.raises(RuntimeError):
        await g2.wrap(failing).execute({"n": 1})


def test_decorator_forms_and_sync_gate() -> None:
    gate = hitl.Gate({"double": "allow", "named": "allow"})

    @gate
    def double(n: int) -> int:
        return n * 2

    @gate(name="named", description="Named tool")
    def other(n: int) -> int:
        return n

    assert double(2) == 4 and double.name == "double" and "gated" in repr(double)
    assert other.tool.name == "named" and other.tool.description == "Named tool"
    assert hitl.gated_by(double) is not None
    assert gate.sync.evaluate({"tool": "double"}).allowed
    assert gate.sync.authorize({"tool": "double"}).granted
    assert gate.sync.get("apr_x") is None
    assert gate.sync.pending() == []
    assert gate.sync.sweep() == 0


async def test_sync_gated_function_inside_a_running_loop() -> None:
    gate = hitl.Gate({"double": "allow"})

    @gate
    def double(n: int) -> int:
        return n * 2

    assert double(21) == 42


async def test_a_sync_gated_function_inside_a_running_loop_waits_for_an_approval_decided_by_another_task(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The gated sync call drives the tool's coroutine path (never a plain-def tool's own blocking call) on a worker
    loop; another task in this loop decides the approval, and the call returns the tool's value once."""
    events: list[Any] = []
    inbox = Inbox()
    gate, _ = gate_with(REFUNDS, channels=[inbox], sink=events.append)

    def blocking_call(*_: object, **__: object) -> object:
        raise AssertionError("a gated sync function must never run a plain-def tool's blocking call")

    monkeypatch.setattr(core.SyncFunctionTool, "__call__", blocking_call)

    @gate
    def issue_refund(order_id: str, amount: int) -> str:
        return f"refunded {amount} on {order_id}"

    def decide() -> None:  # another task, on its own thread and loop: this loop is blocked by the sync call
        deadline = time.monotonic() + 10
        while not inbox.requests:
            assert time.monotonic() < deadline, "no approval request"
            time.sleep(0.01)
        asyncio.run(gate.respond(inbox.requests[0].approval_id, hitl.approve(by="inbox:dana")))

    decider = threading.Thread(target=decide)
    decider.start()
    result = issue_refund("A-1", 900)  # a sync call from async code, inside this running loop
    decider.join(10)
    assert result == "refunded 900 on A-1"
    approvals = [e for e in events if getattr(e, "type", None) == "approval" or getattr(e, "kind", None) == "approval"]
    assert len(approvals) == 1


# ---------------------------------------------------------------- receipts and events


async def test_receipts_file_chain_verifies(tmp_path: Path) -> None:
    path = tmp_path / "receipts.jsonl"
    gate, _ = gate_with(REFUNDS, channels=[Inbox()], mode="suspend", receipts=path)
    ok = await gate.authorize({"tool": "issue_refund", "args": {"amount": 5}, "call_id": "small"})
    await ok.succeeded()
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    await gate.respond(a.approval.id, hitl.approve(by="inbox:mallory"))  # rejected: not a member
    await gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
    done = await gate.authorize(ACTION)
    await done.failed(ValueError("x"))
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    kinds = [r["kind"] for r in rows]
    assert kinds == [
        "decision",
        "executed",
        "decision",
        "approval_requested",
        "approval_response",
        "approval_response",
        "approval_decided",
        "decision",
        "decision",
        "executed",
    ]
    assert rows[4]["code"] == "hitl.not_a_member"
    assert rows[7]["phase"] == "authorize" and rows[8]["phase"] == "consume" and rows[9]["error_type"] == "ValueError"
    assert all("args" not in r["action"] for r in rows if "action" in r)
    v = await hitl.verify_receipts(hitl.file_receipts(path).read())
    assert v.ok and v.count == 10
    rows[2]["risk"] = 99
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    broken = await hitl.verify_receipts(hitl.file_receipts(path).read())
    assert not broken.ok and broken.error is not None and broken.error.seq == 3


async def test_store_receipts_and_events() -> None:
    sink = collect()
    gate, _ = gate_with(REFUNDS, receipts=True, sink=sink, approvers=[hitl.auto("finance", lambda r: hitl.approve())])
    await gate.authorize(ACTION)
    await gate.authorize({"tool": "nope"})
    await gate.authorize({"tool": "issue_refund", "args": {"amount": 1}}, consume=False)
    events = [e.model_dump(exclude_none=True) for e in sink.events]
    assert [e["status"] for e in events] == ["approved", "denied"]
    assert events[0]["decided_by"] == "auto:finance" and events[0]["call_id"] == "toolu_1" and "wait_ms" in events[0]
    assert events[1]["decided_by"] == "policy"
    store_receipts = gate.store.receipts
    assert store_receipts is not None
    v = await hitl.verify_receipts(store_receipts.read())
    assert v.ok and v.count >= 5


async def test_event_sink_failure_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    def bad_sink(event: object) -> None:
        raise RuntimeError("sink down")

    gate, _ = gate_with({"x": "allow"}, sink=bad_sink)
    with caplog.at_level(logging.WARNING, logger="viewportai.hitl"):
        assert (await gate.authorize({"tool": "x"})).granted
    assert "sink" in caplog.text


async def test_hook_mode_consume_false() -> None:
    gate, _ = gate_with(REFUNDS, approvers=[hitl.auto("finance", lambda r: hitl.approve())])
    hook = await gate.authorize(ACTION, consume=False)
    assert hook.status == "approved" and not hook.consumed
    run = await gate.authorize(ACTION)
    assert run.status == "approved" and run.consumed
    again = await gate.authorize(ACTION, consume=False)
    assert again.status == "approved"
    assert (await gate.authorize(ACTION)).code == "hitl.already_used"


def test_fake_gate_records() -> None:
    gate = fake_gate({"x": "ask"}, answer="deny")
    assert gate.sync.authorize({"tool": "x"}).status == "denied"
    assert gate.approvals.denied("x")


async def test_redeem_never_creates_and_reports_once() -> None:
    inbox = Inbox()
    sink = collect()
    policy = {
        "approvers": {"finance": {"channel": "inbox"}},
        "rules": {"close": {"ask": "close_account", "approver": "finance"}, "get": {"allow": "get_x"}},
    }
    gate, _ = gate_with(policy, channels=[inbox], sink=sink)
    action = {"tool": "close_account", "call_id": "r1", "args": {"id": "A"}}
    hook = await gate.authorize(action, wait=False, consume=False)
    assert hook.approval is not None
    await gate.respond(hook.approval.id, hitl.approve(by="inbox:u"))
    tampered = await gate.redeem({**action, "args": {"id": "B"}})
    assert tampered.status == "denied" and tampered.code == "hitl.not_approved"
    assert len(inbox.requests) == 1
    assert len((await gate.store.list()).items) == 1
    assert (await gate.redeem(action)).status == "approved"
    assert (await gate.redeem({"tool": "get_x", "call_id": "r2"})).status == "allowed"
    assert (await gate.redeem({"tool": "nope", "call_id": "r3"})).status == "denied"
    statuses = [e.model_dump()["status"] for e in sink.events if e.model_dump().get("call_id") == "r1"]
    assert statuses == ["pending", "denied", "approved"]


async def test_a_refusal_is_reported_once_across_hook_and_wrapper() -> None:
    sink = collect()
    gate, _ = gate_with({"x": "allow"}, sink=sink)
    await gate.authorize({"tool": "nope", "call_id": "x1"}, consume=False, adapter="a", scope="s")
    await gate.redeem({"tool": "nope", "call_id": "x1"}, adapter="a", scope="s")
    assert len(sink.events) == 1


async def test_approval_events_carry_the_tool_call_id() -> None:
    from viewportai.core import trace

    @tool
    async def lookup(n: int) -> int:
        return n

    gate, _ = gate_with({"lookup": "allow"})
    gated = gate.wrap(lookup)
    async with trace() as t:
        await gated.execute({"n": 1}, ToolContext(call_id="c1"))
    events = t.trajectory.events
    call = next(e for e in events if e.type == "tool_call")
    approval = next(e for e in events if e.type == "approval")
    assert approval.model_dump()["tool_call_id"] == call.id


async def test_pending_event_at_suspension_links_the_terminal_event() -> None:
    sink = collect()
    gate, _ = gate_with(REFUNDS, channels=[Inbox()], sink=sink)
    a = await gate.authorize(ACTION, wait=False)
    await gate.authorize(ACTION, wait=False)
    assert a.approval is not None
    await gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
    await gate.authorize(ACTION, wait=False)
    events = [e.model_dump(exclude_none=True) for e in sink.events]
    assert [(e["status"], e["approval_id"], e["decision"]) for e in events] == [
        ("pending", a.approval.id, "ask"),
        ("approved", a.approval.id, "ask"),
    ]
    assert "decided_by" not in events[0]


# ---------------------------------------------------------------- regressions from the adapter builds


async def test_a_decision_between_the_wait_read_and_the_subscription_is_not_lost() -> None:
    import inspect

    class Racy(hitl.MemoryStore):
        decide: Any = None

        async def get(self, approval_id: str) -> hitl.Approval | None:
            a = await super().get(approval_id)
            frames, f = [], inspect.currentframe()
            while f is not None:
                frames.append(f.f_code.co_name)
                f = f.f_back
            if self.decide is not None and "wait_for_decision" in frames:
                decide, self.decide = self.decide, None
                await decide()  # lands after the read, before the wait
            return a

    store = Racy()
    gate, _ = gate_with(REFUNDS, channels=[Inbox()], store=store)
    pending = await gate.authorize(ACTION, wait=False, consume=False)
    assert pending.approval is not None
    approval_id = pending.approval.id

    async def decide() -> None:
        await gate.respond(approval_id, hitl.approve(by="inbox:dana"))

    store.decide = decide
    # The fake clock never advances: only the watcher can wake the waiter.
    r = await asyncio.wait_for(gate.authorize(ACTION), 5)
    assert r.status == "approved"


EDITS_POLICY: dict[str, Any] = {
    "rules": {"large": {"ask": "issue_refund", "when": {"args": {"amount": {"gt": 10}}}, "edits": True}},
    "default": "allow",
}


async def test_redeem_with_the_approvers_edited_args_once() -> None:
    gate, _ = gate_with(EDITS_POLICY, channels=[Inbox()])
    action = {"tool": "issue_refund", "args": {"amount": 900}, "call_id": "c1"}
    pending = await gate.authorize(action, wait=False, consume=False, adapter="x", scope="s")
    assert pending.approval is not None
    await gate.respond(pending.approval.id, hitl.approve(by="inbox:dana", edited_args={"amount": 40}))
    edited = {**action, "args": {"amount": 40}}
    r = await gate.redeem(edited, adapter="x", scope="s")
    assert r.status == "approved"
    assert r.args == {"amount": 40}
    await r.succeeded()
    again = await gate.redeem(edited, adapter="x", scope="s")
    assert not again.granted and again.code == "hitl.already_used"


async def test_redeem_with_args_matching_neither_is_refused_and_creates_nothing() -> None:
    inbox = Inbox()
    gate, _ = gate_with(EDITS_POLICY, channels=[inbox])
    action = {"tool": "issue_refund", "args": {"amount": 900}, "call_id": "c1"}
    pending = await gate.authorize(action, wait=False, consume=False, adapter="x", scope="s")
    assert pending.approval is not None
    await gate.respond(pending.approval.id, hitl.approve(by="inbox:dana", edited_args={"amount": 40}))
    r = await gate.redeem({**action, "args": {"amount": 41}}, adapter="x", scope="s")
    assert r.code == "hitl.not_approved"
    # Another call's edit never redeems this one.
    other = await gate.redeem({**action, "call_id": "c2", "args": {"amount": 40}}, adapter="x", scope="s")
    assert other.code == "hitl.not_approved"
    assert len((await gate.store.list()).items) == 1
    assert len(inbox.requests) == 1
    orig = await gate.redeem(action, adapter="x", scope="s")
    assert orig.args == {"amount": 40}


async def test_redeem_with_edited_args_needs_a_store_with_prefix_lookup() -> None:
    class Plain(hitl.MemoryStore):
        find_by_key_prefix = None  # type: ignore[assignment]  # pyright: ignore[reportAssignmentType]

    gate, _ = gate_with(EDITS_POLICY, channels=[Inbox()], store=Plain())
    action = {"tool": "issue_refund", "args": {"amount": 900}, "call_id": "c1"}
    pending = await gate.authorize(action, wait=False, consume=False, adapter="x", scope="s")
    assert pending.approval is not None
    await gate.respond(pending.approval.id, hitl.approve(by="inbox:dana", edited_args={"amount": 40}))
    r = await gate.redeem({**action, "args": {"amount": 40}}, adapter="x", scope="s")
    assert r.code == "hitl.not_approved"


async def test_a_waiter_consumes_after_the_respond_receipts_land() -> None:
    inner = hitl.MemoryStore().receipts

    class Slow:
        async def append(self, receipt: Any, expected_head: str | None) -> Any:
            await asyncio.to_thread(lambda: None)  # a file or network write yields to other tasks
            return await inner.append(receipt, expected_head)

        async def head(self, chain: str | None = None) -> Any:
            await asyncio.to_thread(lambda: None)
            return await inner.head(chain)

        def read(self, from_seq: int = 1, *, chain: str | None = None, limit: int | None = None) -> Any:
            return inner.read(from_seq, chain=chain, limit=limit)

    inbox = Inbox()
    gate, _ = gate_with(REFUNDS, channels=[inbox], receipts=Slow())
    waiting = asyncio.ensure_future(gate.authorize(ACTION))
    # Each receipt write hops to a worker thread, which takes real time (more on a loaded CI runner): wait for the
    # delivery itself, with a deadline, instead of a fixed number of event loop turns.
    await until(lambda: inbox.requests, "the approval request to be delivered")
    await gate.respond(inbox.requests[0].approval_id, hitl.approve(by="inbox:dana"))
    auth = await waiting
    assert auth.status == "approved"
    await auth.succeeded()
    kinds = [r["kind"] async for r in inner.read()]
    assert kinds == [
        "decision",
        "approval_requested",
        "approval_response",
        "approval_decided",
        "decision",
        "executed",
    ], kinds


async def test_an_error_while_waiting_for_the_decision_propagates_unchanged() -> None:
    """Waiting for the outcome next to a prompt fails: that error is the caller's, never an approver failure that
    denies the request."""

    class Asking:
        name = "inbox"

        async def prompt(self, request: object) -> None:
            await asyncio.Event().wait()  # a person who never answers

    class Broken(RuntimeError):
        pass

    gate, _ = gate_with(REFUNDS, channels=[Asking()])

    async def wait_fails(env: object, approval_id: str) -> hitl.Approval:
        raise Broken("watch failed")

    gate._approvals.wait_for_decision = wait_fails  # type: ignore[method-assign]  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]
    with pytest.raises(Broken):
        await asyncio.wait_for(gate.authorize(ACTION), 5)
    pending = [a async for a in gate.pending()]
    assert [a.status for a in pending] == ["pending"]  # not denied as hitl.no_approver


async def test_a_misspelled_field_in_an_ask_condition_denies_instead_of_turning_the_gate_off() -> None:
    def policy(field: str) -> dict[str, Any]:
        return {
            "rules": {
                "refunds": {"allow": "issue_refund"},
                "large": {"ask": "issue_refund", "when": {"args": {field: {"gt": 50}}}, "approver": "finance"},
            },
            "approvers": {"finance": {"channel": "inbox"}},
        }

    gate, _ = gate_with(policy("amout"), channels=[Inbox()], mode="suspend")

    @gate
    async def issue_refund(order_id: str, amount: float) -> str:
        return f"refunded {amount}"

    with pytest.raises(hitl.ActionDenied) as e:
        await issue_refund("A-1", 900)
    auth = e.value.authorization
    assert auth.code == "hitl.policy_invalid"
    assert auth.decision.reason == "rule large: args.amout is not a field of issue_refund; did you mean amount?"

    right, _ = gate_with(policy("amount"), channels=[Inbox()], mode="suspend")

    @right
    async def issue_refund_ok(order_id: str, amount: float) -> str:
        return f"refunded {amount}"

    pending = await right.authorize(
        {"tool": "issue_refund", "args": {"order_id": "A-1", "amount": 900}, "call_id": "c1"},
        input_schema=issue_refund_ok.tool.input_schema,
    )
    assert pending.status == "pending"
    assert (await right.authorize({"tool": "issue_refund", "args": {"order_id": "A", "amount": 5}})).status == "allowed"

    tools = [ToolSpec(name="issue_refund", input_schema=issue_refund.tool.input_schema)]
    findings = hitl.lint_policy(hitl.Policy.from_object(policy("amout")), tools=tools)
    assert ("error", "dead_path") in {(f.level, f.code) for f in findings}
