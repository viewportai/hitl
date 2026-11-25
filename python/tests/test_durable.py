"""Durable execution (DESIGN D1): re-entrant consume under execution keys, cross-process settle, sweep."""

from __future__ import annotations

import os
import time
from typing import TYPE_CHECKING

import pytest

from viewportai import hitl
from viewportai.hitl.testing import DURABLE_CONTRACT_CHECKS, durable_contract

from .helpers import REFUNDS, Inbox, gate_with

if TYPE_CHECKING:
    from pathlib import Path

DSN = os.environ.get("VIEWPORT_HITL_TEST_POSTGRES_DSN")


async def test_durable_contract_memory() -> None:
    await durable_contract()
    assert len(DURABLE_CONTRACT_CHECKS) == 7


async def test_durable_contract_sqlite(tmp_path: Path) -> None:
    n = iter(range(100))
    await durable_contract(make_store=lambda: hitl.sqlite(tmp_path / f"d{next(n)}.sqlite"))


@pytest.mark.skipif(DSN is None, reason="VIEWPORT_HITL_TEST_POSTGRES_DSN is not set")
async def test_durable_contract_postgres() -> None:
    from viewportai.hitl.postgres import PostgresStore

    async def drop(store: hitl.HitlStore) -> None:
        assert isinstance(store, PostgresStore)
        await store.drop_tables()

    n = iter(range(100))
    await durable_contract(
        make_store=lambda: hitl.postgres(DSN or "", prefix=f"hitl_d{time.time_ns() % 10**9}_{next(n)}_"), cleanup=drop
    )


async def test_adapters_derive_a_deterministic_execution_key() -> None:
    gate, _ = gate_with({"send": "allow"}, receipts=True)
    action = {"tool": "send", "call_id": "toolu_1", "args": {"to": "a"}}
    a = await gate.authorize(action, adapter="langgraph", scope="t-9")
    assert a.execution_key is not None and a.execution_key.startswith("langgraph:t-9:toolu_1:sha256:")
    again = await gate.redeem(action, adapter="langgraph", scope="t-9")
    assert again.granted and again.execution_key == a.execution_key
    await again.succeeded()
    await a.succeeded()  # the same key: idempotent across Authorizations
    assert (await gate.redeem(action, adapter="langgraph", scope="t-9")).code == "hitl.already_used"
    plain = await gate.authorize({"tool": "send"})
    assert plain.execution_key is not None and plain.execution_key.startswith("exe_")


async def test_settle_reaches_the_executed_receipt_and_history() -> None:
    gate, _ = gate_with(
        {
            "rules": {"all": {"allow": "*"}},
            "invariants": [{"name": "n", "each": {"tool": "refund"}, "after": {"tool": "lookup"}, "same": "$.args.o"}],
        },
        receipts=True,
    )
    lookup = await gate.authorize(
        {"tool": "lookup", "args": {"o": 1}, "context": {"thread_id": "t"}}, execution_key="L"
    )
    assert (await gate.settle("L", ok=True)).changed
    assert lookup.execution_key == "L"
    refund = await gate.authorize({"tool": "refund", "args": {"o": 1}, "context": {"thread_id": "t"}})
    assert refund.granted
    store_receipts = gate.store.receipts
    assert store_receipts is not None
    executed = [r async for r in store_receipts.read() if r["kind"] == "executed"]
    assert executed[0]["execution_key"] == "L" and executed[0]["ok"] is True


async def test_approval_records_its_execution_key() -> None:
    gate, _ = gate_with(REFUNDS, channels=[Inbox()], mode="suspend")
    action = {"tool": "issue_refund", "args": {"amount": 900}, "call_id": "c1"}
    p = await gate.authorize(action)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    run = await gate.authorize(action, execution_key="exec-1")
    assert run.granted and run.approval is not None and run.approval.extra("execution_key") == "exec-1"
