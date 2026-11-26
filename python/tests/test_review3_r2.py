"""Review round 3, R2: one failed renewal does not end keep-alive (repro c2)."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from viewportai.core import ToolContext, tool
from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl

from .helpers import T0, Inbox


class Glitchy(hitl.MemoryStore):
    """The first renewal (a takeover with ``expired=False``) fails like a dropped connection."""

    glitches = 1

    async def takeover_execution(
        self, key: str, expected_owner: str | None, owner: str, lease_ms: float, *, now: float, expired: bool
    ) -> hitl.Execution | None:
        if not expired and self.glitches > 0:
            self.glitches -= 1
            raise ConnectionResetError("ECONNRESET")
        return await super().takeover_execution(key, expected_owner, owner, lease_ms, now=now, expired=expired)


async def _flush() -> None:
    for _ in range(50):
        await asyncio.sleep(0)
    await asyncio.sleep(0.002)


async def test_an_econnreset_on_the_first_renew_is_retried_and_the_refund_runs_once() -> None:
    clock = FakeClock(T0)
    store = Glitchy()
    policy: dict[str, Any] = {
        "approvers": {"finance": {"channel": "inbox"}},
        "rules": {"r": {"ask": "issue_refund", "approver": "finance"}},
    }
    gate = hitl.Gate(policy, store=store, clock=clock, ids=SequentialIds(), channels=[Inbox()])
    refunds = [0]
    release = asyncio.Event()

    @tool
    async def issue_refund() -> str:
        """Refund."""
        refunds[0] += 1
        await release.wait()
        return "ok"

    wrapped = gate.wrap(issue_refund)
    ctx = ToolContext(call_id="call_1", attributes={"hitl": {"adapter": "x", "scope": "conv-1"}})
    p = await gate.authorize(
        {"tool": "issue_refund", "args": {}, "call_id": "call_1"},
        wait=False,
        adapter="x",
        scope="conv-1",
        consume=False,
    )
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    first = asyncio.ensure_future(wrapped.execute({}, ctx))
    # Eight minutes in 20 s steps, so retries and renewals run on the fake clock.
    for _ in range(0, 480, 20):
        await _flush()
        clock.advance(20_000)
    await _flush()
    with pytest.raises(hitl.ActionDenied, match="already executing"):
        await wrapped.execute({}, ctx)
    release.set()
    assert await first == "ok"
    assert refunds[0] == 1
    assert store.glitches == 0
    await gate.idle()
