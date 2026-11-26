"""Review Low items: byte-bounded bodies, args null, JCS partitions, per-call attributes, lost history."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from viewportai.core import ToolContext, tool
from viewportai.core.testing import FakeClock

from viewportai import hitl
from viewportai.hitl.webhook import webhook

from .helpers import T0, Inbox, gate_with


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


async def test_history_append_is_retried_then_reported_lost() -> None:
    clock = FakeClock(T0)
    failures = [10]

    class Flaky(hitl.MemoryStore):
        async def append_history(self, entry: Any, **o: Any) -> None:
            if failures[0] > 0:
                failures[0] -= 1
                raise OSError("disk full")
            await super().append_history(entry, **o)

    errors: list[hitl.HitlError] = []
    events: list[Any] = []
    gate = hitl.Gate(
        {
            "rules": {"sends": {"allow": "send"}},
            "invariants": [
                {"name": "once", "each": {"tool": "send"}, "not_after": {"tool": "send"}, "same": "$.args.to"}
            ],
        },
        store=Flaky(),
        clock=clock,
        context={"thread_id": "t"},
        on_error=errors.append,
        sink=events.append,
    )

    async def drive(n: int, step: float) -> None:
        for _ in range(n):
            for _ in range(20):
                await asyncio.sleep(0)
            clock.advance(step)

    a = await gate.authorize({"tool": "send", "args": {"to": "x"}, "call_id": "c1"})
    await a.succeeded()
    await drive(10, 1000)
    await gate.idle()
    assert "hitl.history_lost" in [e.code for e in errors]
    lost = next(e for e in errors if e.code == "hitl.history_lost")
    assert lost.details is not None and lost.details["tool"] == "send"
    types = [e.type if hasattr(e, "type") else e.get("type") for e in events]
    assert "hitl.history_lost" in types

    failures[0] = 1
    errors.clear()
    b = await gate.authorize({"tool": "send", "args": {"to": "y"}, "call_id": "c2"})
    await b.succeeded()
    await drive(1, 100)
    await gate.idle()
    assert errors == []
