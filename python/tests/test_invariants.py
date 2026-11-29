# Untyped data in tests (invariants are untyped policy documents):
# unknown-type reports are off, every other strict check stays on.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false
# pyright: reportUnknownVariableType=false, reportUnknownLambdaType=false
"""Invariants at runtime (the twin of ts/test/invariants.test.ts)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl
from viewportai.hitl.invariants import check_invariants, parse_invariants

from .helpers import Inbox

T0 = "2026-11-25T10:00:00.000Z"


def thread(call: str, **extra: Any) -> dict[str, Any]:
    return {"call_id": call, "context": {"thread_id": "t1"}, **extra}


def gate_with(docs: list[Any], **options: Any) -> tuple[hitl.Gate, FakeClock, hitl.MemoryStore]:
    clock = FakeClock(T0)
    store = hitl.MemoryStore()
    gate = hitl.Gate(
        {"rules": {"everything": {"allow": "*"}}, "invariants": docs},
        store=store,
        clock=clock,
        ids=SequentialIds(),
        **options,
    )
    return gate, clock, store


async def test_own_approvals_satisfy_approval_selectors_and_explain_names_the_invariant() -> None:
    gate, _, _ = gate_with(
        [
            {
                "name": "approval before send",
                "each": {"tool": "send"},
                "after": {"approval": {"tool": "send", "status": ["approved", "allowed"]}},
                "same": "$.call_id",
            }
        ]
    )
    assert (await gate.authorize({"tool": "send", **thread("c1")})).status == "allowed"
    d = await gate.evaluate({"tool": "send", **thread("c2")})
    assert "invariant:approval before send" in d.explain()
    strict, _, _ = gate_with(
        [{"name": "a", "each": {"tool": "send"}, "after": {"approval": {"status": "approved"}}, "same": "$.call_id"}],
        invariants=hitl.InvariantOptions(own_approvals=False),
    )
    assert (await strict.authorize({"tool": "send", **thread("c1")})).status == "denied"


async def test_fails_closed_without_a_scope_key_an_unresolved_by_or_facts() -> None:
    gate, _, _ = gate_with(
        [
            {"name": "one charge", "each": {"tool": "charge"}, "limit": {"max": 1, "by": "$.args.booking"}},
            {"name": "after lookup", "each": {"tool": "refund"}, "after": {"tool": "lookup"}, "same": "$.args.order"},
        ]
    )
    no_scope = await gate.authorize({"tool": "charge", "args": {"booking": "B"}})
    assert no_scope.decision.rules == ("invariant:one charge",)
    unresolved = await gate.authorize({"tool": "charge", **thread("c1")})
    assert "$.args.booking resolves nothing" in unresolved.decision.reason
    assert (await gate.authorize({"tool": "refund", "args": {"order": "O"}})).status == "denied"
    pure = hitl.Policy.from_object(
        {"invariants": [{"name": "n", "each": {"tool": "x"}, "limit": {"max": 5}}], "rules": {"x": "allow"}}
    )
    assert pure.evaluate({"tool": "x"}).effect == "deny"


async def test_limit_invariants_reserve_so_concurrent_calls_cannot_overshoot() -> None:
    gate, _, _ = gate_with([{"name": "three sends", "each": {"tool": "send"}, "limit": {"max": 3}}])
    results = await asyncio.gather(*(gate.authorize({"tool": "send", **thread(f"c{i}")}) for i in range(10)))
    assert sum(r.granted for r in results) == 3
    for r in results:
        await r.succeeded()
    assert (await gate.authorize({"tool": "send", **thread("late")})).status == "denied"


async def test_sum_limits_and_failed_calls_release() -> None:
    gate, _, _ = gate_with(
        [{"name": "budget", "each": {"tool": "refund"}, "limit": {"max": 100, "sum": "$.args.amount"}}]
    )
    a = await gate.authorize({"tool": "refund", "args": {"amount": 80}, **thread("r1")})
    await a.failed(RuntimeError("boom"))  # released: it never happened
    b = await gate.authorize({"tool": "refund", "args": {"amount": 90}, **thread("r2")})
    assert b.granted
    await b.succeeded()
    over = await gate.authorize({"tool": "refund", "args": {"amount": 20}, **thread("r3")})
    assert over.status == "denied" and "would be 110 of at most 100" in over.decision.reason
    bad = await gate.authorize({"tool": "refund", "args": {"amount": "5"}, **thread("r4")})
    assert bad.status == "denied" and "not a non-negative number" in bad.decision.reason


async def test_per_windows_follow_the_injected_clock() -> None:
    gate, clock, _ = gate_with(
        [{"name": "one export per day", "each": {"tool": "export"}, "limit": {"max": 1, "per": "24h"}}]
    )
    await (await gate.authorize({"tool": "export", **thread("e1")})).succeeded()
    clock.advance(23 * 3_600_000)
    assert (await gate.authorize({"tool": "export", **thread("e2")})).status == "denied"
    clock.advance(3_600_000)
    # The window start is inclusive (now - per <= at): exactly 24h later e1 still counts.
    assert (await gate.authorize({"tool": "export", **thread("e3")})).status == "denied"
    clock.advance(1)
    assert (await gate.authorize({"tool": "export", **thread("e4")})).status == "allowed"


async def test_effect_ask_lets_a_human_approve_the_call_over_the_limit() -> None:
    gate, _, _ = gate_with(
        [{"name": "one export", "each": {"tool": "export"}, "limit": {"max": 1}, "effect": "ask"}],
        channels=[Inbox("terminal")],
    )
    await (await gate.authorize({"tool": "export", **thread("e1")})).succeeded()
    p = await gate.authorize({"tool": "export", **thread("e2")}, wait=False)
    assert p.status == "pending" and p.decision.rules == ("invariant:one export",)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="terminal:dana"))
    assert (await gate.authorize({"tool": "export", **thread("e2")}, wait=False)).status == "approved"


async def test_history_is_bounded_per_scope_and_keeps_only_referenced_args() -> None:
    gate, _, store = gate_with(
        [{"name": "after lookup", "each": {"tool": "refund"}, "after": {"tool": "lookup"}, "same": "$.args.order"}],
        invariants=hitl.InvariantOptions(max_entries=2),
    )
    for o in ("O1", "O2", "O3"):
        await (await gate.authorize({"tool": "lookup", "args": {"order": o, "secret": "x"}, **thread(o)})).succeeded()
    history = await store.read_history("-|thread:t1")
    assert [h.event["args"]["order"] for h in history] == ["O2", "O3"]
    assert "secret" not in str([h.to_json() for h in history])
    assert (await gate.authorize({"tool": "refund", "args": {"order": "O1"}, **thread("r1")})).status == "denied"
    assert (await gate.authorize({"tool": "refund", "args": {"order": "O3"}, **thread("r2")})).status == "allowed"


async def test_history_retention_follows_the_clock() -> None:
    gate, clock, store = gate_with(
        [{"name": "after lookup", "each": {"tool": "refund"}, "after": {"tool": "lookup"}, "same": "$.args.order"}],
        invariants=hitl.InvariantOptions(retention="1h"),
    )
    await (await gate.authorize({"tool": "lookup", "args": {"order": "O1"}, **thread("l1")})).succeeded()
    clock.advance(2 * 3_600_000)
    await (await gate.authorize({"tool": "lookup", "args": {"order": "O2"}, **thread("l2")})).succeeded()
    assert [h.event["args"]["order"] for h in await store.read_history("-|thread:t1")] == ["O2"]


async def test_consume_rechecks_with_fresh_history() -> None:
    gate = hitl.Gate(
        {
            "rules": {"pay": {"ask": "pay"}, "other": {"allow": "*"}},
            "invariants": [
                {
                    "name": "no pay after cancel",
                    "each": {"tool": "pay"},
                    "not_after": {"tool": "cancel"},
                    "same": "$.args.b",
                }
            ],
        },
        clock=FakeClock(T0),
        channels=[Inbox("terminal")],
    )
    p = await gate.authorize({"tool": "pay", "args": {"b": "B1"}, **thread("p1")}, wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="terminal:dana"))
    await (await gate.authorize({"tool": "cancel", "args": {"b": "B1"}, **thread("x1")})).succeeded()
    run = await gate.authorize({"tool": "pay", "args": {"b": "B1"}, **thread("p1")}, wait=False)
    assert run.status == "denied" and "invariant:no pay after cancel" in run.decision.rules


async def test_history_failures_are_reported_never_raised() -> None:
    class Broken(hitl.MemoryStore):
        async def append_history(self, *a: Any, **k: Any) -> None:
            raise OSError("disk full")

    errors: list[str] = []
    gate = hitl.Gate(
        {
            "rules": {"x": "allow"},
            "invariants": [{"name": "n", "each": {"tool": "y"}, "after": {"tool": "x"}, "same": "$.call_id"}],
        },
        store=Broken(),
        on_error=lambda e: errors.append(e.code),
    )
    auth = await gate.authorize({"tool": "x", **thread("c")})
    await auth.succeeded()
    await gate.idle()  # retries in the background, then reports it lost
    assert auth.granted and "hitl.history_lost" in errors


async def test_never_selectors_tenants_and_event_selectors() -> None:
    policy = hitl.Policy.from_object(
        {
            "rules": {"all": {"allow": "*"}},
            "invariants": [
                {"name": "no hard delete", "never": {"tool": "delete", "args": {"hard": True}}},
                {"name": "typed", "never": {"tool": "pay", "args": {"amount": {"gt": 10}}}},
            ],
        }
    )
    assert policy.evaluate({"tool": "delete", "args": {"hard": False}}).allowed
    assert policy.evaluate({"tool": "delete", "args": {"hard": True}}).denied
    undecidable = policy.evaluate({"tool": "pay", "args": {"amount": "20"}})
    assert undecidable.denied and "undecidable" in undecidable.reason
    inv = parse_invariants(
        [{"name": "e", "each": {"event": "tool_call", "where": {"tool_name": "x"}}, "after": {"tool": "y"}}]
    )
    results = check_invariants(inv, hitl.Action(tool="x"))
    assert results[0].status == "violated"
    tenant = parse_invariants([{"name": "t", "never": {"tool": "x"}}])[0].for_tenant("acme")
    assert check_invariants([tenant], hitl.Action(tool="x"))[0].status == "not_applicable"
    assert check_invariants([tenant], hitl.Action(tool="x", tenant="acme"))[0].status == "violated"


async def test_ask_invariant_on_an_ask_rule_adds_a_requirement() -> None:
    policy = hitl.Policy.from_object(
        {
            "approvers": {"default": {"channel": "terminal", "timeout": "10m"}},
            "rules": {"big": {"ask": "pay", "timeout": "1h"}},
            "invariants": [{"name": "watch", "never": {"tool": "pay"}, "effect": "ask"}],
        }
    )
    d = policy.evaluate({"tool": "pay"})
    assert d.effect == "ask" and d.rules == ("big", "invariant:watch") and d.timeout_ms == 600_000
    # Both route to the default approver, so they merge into one requirement.
    assert [(r.rule, r.rules) for r in d.requirements] == [("big", ("big", "invariant:watch"))]
    denied = hitl.Policy.from_object(
        {"rules": {"x": {"deny": "pay"}}, "invariants": [{"name": "n", "never": {"tool": "pay"}}]}
    )
    assert denied.evaluate({"tool": "pay"}).rules == ("x", "invariant:n")


def test_load_errors_and_lint_warnings() -> None:
    with pytest.raises(hitl.PolicyError) as e:
        hitl.Policy.from_object({"invariants": [{"name": "r", "each": {"tool": "a"}, "followed_by": {"tool": "b"}}]})
    assert e.value.issues[0].code == "invariant_not_enforceable"
    p = hitl.Policy.from_object(
        {"invariants": [{"name": "loose", "each": {"tool": "send"}, "after": {"approval": {"status": "approved"}}}]}
    )
    assert "invariant.uncorrelated" in [f.code for f in hitl.lint_policy(p)]
    with pytest.raises(hitl.PolicyError):
        hitl.Policy.from_object({"invariants": "nope"})
    parse_invariants(
        [{"name": "f", "each": {"tool": "a"}, "followed_by": {"tool": "b", "within": "1h"}, "same": ["$.call_id"]}]
    )


@pytest.mark.parametrize(
    ("spec", "code"),
    [
        ({"name": "x", "never": 1}, "type"),
        ({"name": "x", "never": {"nothing": 1}}, "selector_invalid"),
        ({"name": "x", "never": {"tool": "a", "ok": "yes"}}, "type"),
        ({"name": "x", "never": {"tool": []}}, "type"),
        ({"name": "x", "never": {"tool": "a", "args": {"gt": 1, "x": 1}}}, "mixed_keys"),
        ({"name": "x", "never": {"approval": 1}}, "type"),
        ({"name": "x", "never": {"approval": {"zz": 1}}}, "unknown_key"),
        ({"name": "x", "never": {"approval": {}, "zz": 1}}, "unknown_key"),
        ({"name": "x", "never": {"event": ""}}, "type"),
        ({"name": "x", "never": {"event": "e", "ok": True}}, "ok_not_allowed"),
        ({"name": "x", "never": {"event": "e", "zz": 1}}, "unknown_key"),
        ({"name": "x", "never": {"tool": "a"}, "each": {"tool": "a"}}, "unexpected"),
        ({"name": "x", "each": {"tool": "a"}, "limit": 1}, "type"),
        ({"name": "x", "each": {"tool": "a"}, "limit": {"max": 1.5}}, "type"),
        ({"name": "x", "each": {"tool": "a"}, "limit": {"max": 1, "zz": 1}}, "unknown_key"),
        ({"name": "x", "each": {"tool": "a"}, "limit": {"max": 1, "sum": "nope"}}, "path_invalid"),
        ({"name": "x", "each": {"tool": "a"}, "limit": {"max": 1}, "same": "$.x"}, "unexpected"),
        ({"name": "x", "each": {"tool": "a"}, "after": {"tool": "b"}, "same": {}}, "type"),
        ({"name": "x", "each": {"tool": "a"}, "after": {"tool": "b"}, "effect": "maybe"}, "enum"),
        ({"name": "x", "each": {"tool": "a"}, "followed_by": {"tool": "b", "within": "soon"}}, "duration_invalid"),
        ({"never": {"tool": "a"}}, "required"),
        ({"name": "x", "zz": 1, "never": {"tool": "a"}}, "unknown_key"),
        (1, "type"),
    ],
)
def test_invalid_invariants(spec: Any, code: str) -> None:
    with pytest.raises(hitl.PolicyError) as e:
        hitl.Policy.from_object({"invariants": [spec]})
    assert code in [i.code for i in e.value.issues]


async def test_history_store_contract_on_sqlite(tmp_path: Any) -> None:
    gate = hitl.Gate(
        {
            "rules": {"x": "allow", "y": "allow"},
            "invariants": [{"name": "n", "each": {"tool": "y"}, "after": {"tool": "x"}, "same": "$.args.k"}],
        },
        store=hitl.sqlite(tmp_path / "h.sqlite"),
    )
    await (await gate.authorize({"tool": "x", "args": {"k": 1}, **thread("a")})).succeeded()
    assert (await gate.authorize({"tool": "y", "args": {"k": 1}, **thread("b")})).granted
    assert (await gate.authorize({"tool": "y", "args": {"k": 2}, **thread("c")})).status == "denied"


# ---------------------------------------------------------------- same: $.call_id against approvals (core rule)


def _corr(kind: str, same: Any = "$.call_id") -> Any:
    return parse_invariants(
        [
            {
                "name": "i",
                "each": {"tool": "send"},
                kind: {"approval": {"tool": "send", "status": "approved"}},
                "same": same,
            }
        ]
    )


def _send(**over: Any) -> hitl.Action:
    return hitl.Action.model_validate({"tool": "send", "args": {"to": "a"}, **over})


def _approval(**over: Any) -> dict[str, Any]:
    return {"type": "approval", "tool_name": "send", "status": "approved", **over}


def _status(invs: Any, action: hitl.Action, history: list[Any], **extra: Any) -> str:
    from viewportai.hitl.invariants import InvariantFacts

    return check_invariants(invs, action, InvariantFacts(history={"thread": history}, **extra))[0].status


def test_tool_call_id_correlates_with_the_guarded_event_id() -> None:
    after = _corr("after")
    assert _status(after, _send(), [_approval(tool_call_id="t1")], tool_call_id="t1") == "pass"
    assert _status(after, _send(), [_approval(tool_call_id="t1")], tool_call_id="t2") == "violated"
    assert _status(after, _send(), [_approval(tool_call_id="t1")]) == "violated"
    assert _status(after, _send(), [], tool_call_id="t9", self_status="approved") == "pass"
    # An approval with a call_id never matches a call without one by order.
    assert _status(after, _send(), [_approval(call_id="c1")]) == "violated"


def test_not_after_uses_the_same_correlation_and_other_paths_fail_closed() -> None:
    not_after = _corr("not_after")
    assert _status(not_after, _send(call_id="c1"), [_approval(call_id="c1")]) == "violated"
    assert _status(not_after, _send(call_id="c1"), [_approval(call_id="c2")]) == "pass"
    both = _corr("after", ["$.call_id", "$.args.to"])
    assert _status(both, _send(), [_approval(args={"to": "a"})]) == "pass"
    assert _status(both, _send(), [_approval(args={"to": "b"})]) == "violated"
    assert _status(both, _send(args={}), [_approval(args={"to": "a"})]) == "violated"


def test_an_earlier_event_that_might_match_counts_for_not_after_and_satisfies_no_after() -> None:
    def typed(kind: str) -> Any:
        return parse_invariants(
            [
                {
                    "name": "i",
                    "each": {"tool": "send"},
                    kind: {"tool": "check", "args": {"score": {"gt": 5}}},
                    "same": "$.args.to",
                }
            ]
        )

    def event(score: object) -> dict[str, Any]:
        return {"type": "tool_call", "tool_name": "check", "args": {"to": "a", "score": score}}

    assert _status(typed("not_after"), _send(), [event("9")]) == "violated"
    assert _status(typed("not_after"), _send(), [event(1)]) == "pass"
    assert _status(typed("after"), _send(), [event("9")]) == "violated"
    assert _status(typed("after"), _send(), [event(9)]) == "pass"


def test_an_undecidable_tool_name_in_history_counts_for_not_after_and_satisfies_no_after() -> None:
    def typed(kind: str) -> Any:
        return parse_invariants([{"name": "i", "each": {"tool": "send"}, kind: {"tool": "fs/secrets/*"}}])

    for name in ("../fs/secrets/read", "fs/secrets/read\u0000"):
        event = {"type": "tool_call", "tool_name": name}
        assert _status(typed("not_after"), _send(), [event]) == "violated", name
        assert _status(typed("after"), _send(), [event]) == "violated", name
    sure = {"type": "tool_call", "tool_name": "fs/secrets/read"}
    assert _status(typed("after"), _send(), [sure]) == "pass"
    assert _status(typed("not_after"), _send(), [{"type": "tool_call", "tool_name": "fs/public/read"}]) == "pass"


def test_a_field_pattern_used_as_an_operator_names_the_likely_operator() -> None:
    p = hitl.Policy.from_object({"rules": {"r": {"ask": "pay", "when": {"args": {"to": {"in": ["evil"]}}}}}})
    assert "did you mean any_of" in p.evaluate({"tool": "pay", "args": {"to": "evil"}}).reason


def test_calls_correlated_by_id_do_not_consume_id_less_approvals() -> None:
    history = [
        _approval(),
        _approval(call_id="c1"),
        {"type": "tool_call", "tool_name": "send", "call_id": "c1", "ok": True},
    ]
    assert _status(_corr("after"), _send(), history) == "pass"


async def test_runtime_without_a_framework_call_id_needs_an_approval_per_call() -> None:
    """A plain gated tool in a core trace: each call needs its own approval, matched by its tool_call event id."""
    from viewportai.core import ToolContext, tool, trace

    store = hitl.MemoryStore()
    asked = [0]

    def answer(_: Any) -> hitl.ReviewInput:
        asked[0] += 1
        return hitl.approve()

    gate = hitl.Gate(
        {
            "rules": {"sends": {"allow": "send"}},
            "invariants": [
                {
                    "name": "approve each send",
                    "each": {"tool": "send"},
                    "after": {"approval": {"tool": "send", "status": "approved"}},
                    "same": "$.call_id",
                    "effect": "ask",
                }
            ],
        },
        store=store,
        ids=SequentialIds(),
        context={"thread_id": "t"},
        approvers=[hitl.auto("default", answer)],
    )

    @tool
    async def send() -> str:
        """Send."""
        return "sent"

    gated = gate.wrap(send)
    async with trace() as t:
        await gated.execute({}, ToolContext())
        await gated.execute({}, ToolContext())
    assert asked[0] == 2
    spans = [e.id for e in t.trajectory.events if e.type == "tool_call"]
    history = [h.event for h in await store.read_history("-|thread:t")]
    approvals = [e for e in history if e["type"] == "approval"]
    assert [e.get("tool_call_id") for e in approvals] == spans
    assert all("call_id" not in e for e in approvals)
    assert [e.get("id") for e in history if e["type"] == "tool_call"] == spans
