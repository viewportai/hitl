"""Secrets hitl declares never reach core's recorded tool_call events in plaintext: schema markers (``writeOnly``,
``x-viewport-secret``, ``format: password``: core masks them) and policy ``secrets:``, static or tenant-resolved (the
gate marks them with ``call.mask`` before anything is decided), through ``@gate`` and ``gate.wrap`` of a prebuilt
tool, for the pending call and the approved run. The tool itself always gets the real value."""

from __future__ import annotations

import asyncio
import contextlib
import time
from typing import Annotated, Any, cast

import pytest
from pydantic import Field
from viewportai.core import ToolContext, ViewportError, trace
from viewportai.core import tool as core_tool

from viewportai import hitl
from viewportai.hitl._gate._redaction import all_arg_paths, arg_paths_of
from viewportai.hitl.policy import Policy

from .helpers import Inbox

CARD = "4111111111111111"
GOT: list[str] = []


async def pay_write_only(card: Annotated[str, Field(json_schema_extra={"writeOnly": True})], amount: int) -> str:
    """Pay."""
    GOT.append(card)
    return "paid"


async def pay_secret_marker(
    card: Annotated[str, Field(json_schema_extra={"x-viewport-secret": True})], amount: int
) -> str:
    """Pay."""
    GOT.append(card)
    return "paid"


async def pay_password_format(
    card: Annotated[str, Field(json_schema_extra={"format": "password"})], amount: int
) -> str:
    """Pay."""
    GOT.append(card)
    return "paid"


async def pay_plain(card: str, amount: int) -> str:
    """Pay."""
    GOT.append(card)
    return "paid"


ASK: dict[str, Any] = {"rules": {"r": {"ask": "*"}}}
ASK_SECRETS: dict[str, Any] = {"rules": {"r": {"ask": "*"}}, "secrets": {"*": ["$.args.card"]}}

CASES: dict[str, tuple[Any, dict[str, Any], bool]] = {
    "writeOnly": (pay_write_only, ASK, False),
    "x-viewport-secret": (pay_secret_marker, ASK, False),
    "format: password": (pay_password_format, ASK, False),
    "static policy secrets": (pay_plain, ASK_SECRETS, False),
    "tenant-resolved policy secrets": (pay_plain, ASK_SECRETS, True),
}


def _gate(policy: dict[str, Any], tenant_resolved: bool, **options: Any) -> hitl.Gate:
    options = {"channels": [Inbox()], "default_channel": "inbox", **options}
    if tenant_resolved:
        return hitl.Gate(policy_resolver=lambda tenant: policy if tenant == "acme" else {"rules": {}}, **options)
    return hitl.Gate(policy, **options)


def _ctx(tenant_resolved: bool) -> ToolContext:
    return ToolContext(call_id="c1", attributes={"hitl": {"tenant": "acme"}} if tenant_resolved else {})


async def _recorded(run: Any) -> str:
    async with trace() as t:
        with contextlib.suppress(ViewportError):
            await run()
    return "\n".join(e.model_dump_json() for e in t.trajectory.events)


async def _approve(gate: hitl.Gate, tenant: str | None) -> None:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        pending = [a async for a in gate.pending(tenant=tenant)]
        if pending:
            await gate.respond(pending[0].id, hitl.approve(by="inbox:dana"))
            return
        await asyncio.sleep(0.001)
    raise AssertionError("no approval was requested")


def _runner(route: str, gate: hitl.Gate, fn: Any, tenant_resolved: bool, *, suspend: bool = False) -> Any:
    args = {"card": CARD, "amount": 5}
    if route == "@gate":
        gated = cast("Any", gate(fn))
        if tenant_resolved or suspend:  # a tenant and a call_id travel in the call context: the gated tool takes it
            return lambda: gated.tool.execute(args, _ctx(tenant_resolved))
        return lambda: gated(**args)
    wrapped = gate.wrap(core_tool(fn))
    return lambda: wrapped.execute(args, _ctx(tenant_resolved))


@pytest.mark.parametrize("route", ["@gate", "gate.wrap"])
@pytest.mark.parametrize("case", sorted(CASES))
async def test_a_declared_secret_is_never_recorded_in_plaintext(route: str, case: str) -> None:
    fn, policy, tenant_resolved = CASES[case]
    GOT.clear()

    pending = await _recorded(
        _runner(route, _gate(policy, tenant_resolved, mode="suspend"), fn, tenant_resolved, suspend=True)
    )
    assert "hitl.approval_pending" in pending
    assert CARD not in pending
    assert GOT == []

    gate = _gate(policy, tenant_resolved)
    run = _runner(route, gate, fn, tenant_resolved)

    async def approved() -> None:
        await asyncio.gather(run(), _approve(gate, "acme" if tenant_resolved else None))

    ran = await _recorded(approved)
    assert '"result":"paid"' in ran
    assert CARD not in ran
    assert '"amount":5' in ran  # only the secret is masked
    assert GOT == [CARD]  # the tool gets the real value


async def test_a_refused_call_is_masked_too() -> None:
    gate = hitl.Gate({"rules": {"r": {"deny": "*"}}, "secrets": {"*": ["$.args.card"]}})
    wrapped = gate.wrap(core_tool(pay_plain))
    recorded = await _recorded(lambda: wrapped.execute({"card": CARD, "amount": 5}, _ctx(False)))
    assert "hitl.denied" in recorded
    assert CARD not in recorded


async def pay_nested(payment: dict[str, Any], items: list[dict[str, Any]], memo: str) -> str:
    """Pay."""
    GOT.append(payment["card"]["number"])
    return "paid"


NESTED: dict[str, Any] = {
    "payment": {"card": {"number": CARD, "it's\\odd": "odd-leaf-7731"}},
    "items": [{"note": "note-leaf-5521"}],
    "memo": "memo-leaf-9043",
}
LEAVES = (CARD, "odd-leaf-7731", "note-leaf-5521", "memo-leaf-9043")


async def test_an_unresolvable_tenant_policy_masks_every_nested_leaf_and_nothing_runs() -> None:
    def resolver(_tenant: str | None) -> Any:
        raise LookupError("down")

    GOT.clear()
    wrapped = hitl.Gate(policy_resolver=resolver).wrap(core_tool(pay_nested))
    recorded = await _recorded(lambda: wrapped.execute(NESTED, _ctx(True)))
    assert '"tool_call"' in recorded
    assert "hitl.denied" in recorded
    assert "[redacted hmac:" in recorded
    for leaf in LEAVES:
        assert leaf not in recorded
    assert GOT == []


async def test_a_secrets_path_core_refuses_masks_everything_asks_no_one_and_nothing_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused_path(_self: Policy, _tool: str) -> list[str]:
        return ["$.args.payment["]

    monkeypatch.setattr(Policy, "secret_paths", refused_path)
    GOT.clear()
    inbox = Inbox()
    gate = hitl.Gate({"rules": {"r": {"ask": "*"}}}, channels=[inbox], default_channel="inbox")
    wrapped = gate.wrap(core_tool(pay_nested))
    async with trace() as t:
        with pytest.raises(ViewportError) as err:
            await wrapped.execute(NESTED, _ctx(False))
    assert err.value.code == "core.path_invalid"
    recorded = "\n".join(e.model_dump_json() for e in t.trajectory.events)
    assert "[redacted hmac:" in recorded
    for leaf in LEAVES:
        assert leaf not in recorded
    assert inbox.requests == []
    assert [a async for a in gate.pending()] == []
    assert GOT == []


async def test_a_secrets_path_over_all_args_masks_every_key_and_keeps_the_others() -> None:
    GOT.clear()
    policy = {"rules": {"r": {"allow": "*"}}, "secrets": {"*": ["$.args", "$.args.memo"]}}
    wrapped = hitl.Gate(policy).wrap(core_tool(pay_nested))
    recorded = await _recorded(lambda: wrapped.execute(NESTED, _ctx(False)))
    assert '"result":"paid"' in recorded
    for leaf in LEAVES:
        assert leaf not in recorded
    assert GOT == [CARD]


def test_policy_paths_map_onto_the_args() -> None:
    paths = [
        "$.args.card",
        "$['args'].pin",
        '$["args"][0]',
        "$.*.token",
        "$[*]",
        "$..secret",
        "$.context.user",
        "$.args.card",
        "$.argsx.y",
        "$.*x",
        "$.args",
    ]
    assert arg_paths_of(paths) == ["$.card", "$.pin", "$[0]", "$.token", "$", "$..secret"]
    assert arg_paths_of([]) == []


def test_all_arg_paths_escape_keys_and_index_lists() -> None:
    assert all_arg_paths({"card": 1, "it's\\odd": 2}) == ["$['card']", "$['it\\'s\\\\odd']"]
    assert all_arg_paths([1, 2]) == ["$[0]", "$[1]"]
    assert all_arg_paths({}) == []
    assert all_arg_paths([]) == []
    assert all_arg_paths(None) == []
    assert all_arg_paths("text") == []
