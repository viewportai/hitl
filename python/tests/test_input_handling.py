"""Input handling: byte-bounded webhook bodies, args null, JCS limit partitions, per-call attributes."""

from __future__ import annotations

import pytest
from viewportai.core import ToolContext, tool

from viewportai import hitl
from viewportai.hitl._webhook import webhook

from .helpers import Inbox, gate_with


async def test_webhooks_bound_bodies_in_bytes() -> None:
    gate, _ = gate_with({"x": "ask"}, channels=[webhook(secret="s")])
    app = gate.webhooks(max_body_bytes=10)
    assert (await app.handle("POST", "/webhook", {}, "éééééé")).status == 413
    assert (await app.handle("POST", "/webhook", {}, "ééééé")).status != 413


async def test_args_null_is_no_args() -> None:
    gate, _ = gate_with({"x": "ask"}, channels=[Inbox()], default_channel="inbox")
    a = await gate.authorize({"tool": "x", "args": None, "call_id": "c1"}, wait=False)
    b = await gate.authorize({"tool": "x", "call_id": "c1"}, wait=False)
    assert a.approval is not None and b.approval is not None
    assert a.approval.id == b.approval.id
    assert a.approval.action.args == {}


async def test_limit_by_partitions_serialize_with_jcs() -> None:
    gate, _ = gate_with(
        {
            "rules": {
                "sends": {"allow": "send"},
                "cap": {"deny": "send", "limit": {"max": 1, "per": "1h", "by": "$.args.to"}},
            }
        }
    )
    first = await gate.authorize({"tool": "send", "args": {"to": {"a": 1, "b": 2}}, "call_id": "c1"})
    await first.succeeded()
    second = await gate.authorize({"tool": "send", "args": {"to": {"b": 2, "a": 1}}, "call_id": "c2"})
    assert second.status == "denied"


async def test_wrap_ignores_consume_and_key_in_per_call_attributes() -> None:
    gate, _ = gate_with({"x": "allow"})

    @tool
    async def x() -> str:
        """X."""
        return "ran"

    wrapped = gate.wrap(x)
    ctx = ToolContext(attributes={"hitl": {"consume": False, "execution_key": "forced", "key": "k"}})
    assert await wrapped.execute({}, ctx) == "ran"
    with pytest.raises(hitl.HitlError) as e:
        await gate.settle("forced", ok=True)
    assert e.value.code == "hitl.unknown_execution"
