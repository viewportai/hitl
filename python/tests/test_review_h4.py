"""Review H4: an identities resolver failure rejects the review, never falls back to raw ids (repro a5)."""

from __future__ import annotations

import asyncio
from typing import Any

from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl

from .helpers import T0, Inbox

POLICY: dict[str, Any] = {
    "approvers": {"finance": {"channel": "slack"}},
    "rules": {"r": {"ask": "issue_refund", "approver": "finance"}},
}
DIRECTORY = {"slack:UDANA": "dana", "user:42": "dana"}


async def _answer(identities: Any, clock: FakeClock | None = None) -> tuple[hitl.Gate, str, FakeClock]:
    clock = clock or FakeClock(T0)
    gate = hitl.Gate(
        POLICY,
        clock=clock,
        ids=SequentialIds(),
        channels=[Inbox("slack")],
        identities=identities,
        identities_timeout_ms=1000,
        receipts=True,
    )
    p = await gate.authorize(
        {"tool": "issue_refund", "args": {"amount": 9}, "call_id": "c1", "actor": {"id": "user:42"}}, wait=False
    )
    assert p.approval is not None
    return gate, p.approval.id, clock


async def test_a_working_resolver_catches_self_approval() -> None:
    async def resolve(p: str) -> str | None:
        return DIRECTORY.get(p)

    gate, aid, _ = await _answer(resolve)
    r = await gate.respond(aid, hitl.approve(by="slack:UDANA"))
    assert (r.status, r.code) == ("rejected", "hitl.self_approval")


async def test_raises_returns_no_string_or_times_out_rejects() -> None:
    def raises(p: str) -> str | None:
        if p.startswith("slack:"):
            raise ConnectionError("ldap down")
        return DIRECTORY.get(p)

    async def none_for_reviewer(p: str) -> str | None:
        return None if p.startswith("slack:") else DIRECTORY.get(p)

    async def not_a_string(p: str) -> Any:
        return 42 if p == "user:42" else "dana"

    for fn in (raises, none_for_reviewer, not_a_string):
        gate, aid, _ = await _answer(fn)
        r = await gate.respond(aid, hitl.approve(by="slack:UDANA"))
        assert (r.status, r.code) == ("rejected", "hitl.identity_unavailable"), fn.__name__
        got = await gate.get(aid)
        assert got is not None and got.status == "pending"
        receipts: Any = gate.store.receipts
        assert "hitl.identity_unavailable" in [x.get("code") async for x in receipts.read()]

    async def hangs(p: str) -> str | None:
        if p.startswith("slack:"):
            await asyncio.Event().wait()
        return DIRECTORY.get(p)

    gate, aid, clock = await _answer(hangs)
    pending = asyncio.ensure_future(gate.respond(aid, hitl.approve(by="slack:UDANA")))
    for _ in range(100):
        if clock.pending:
            break
        await asyncio.sleep(0)
    clock.advance(1000)
    r = await pending
    assert (r.status, r.code) == ("rejected", "hitl.identity_unavailable")


async def test_a_mapping_without_an_entry_compares_the_raw_id() -> None:
    gate, aid, _ = await _answer({"user:42": "dana"})
    assert (await gate.respond(aid, hitl.approve(by="slack:UBOB"))).status == "accepted"
