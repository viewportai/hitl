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
    # A derived key is leased (C1): a second consume while the first is live is refused, retryable.
    again = await gate.redeem(action, adapter="langgraph", scope="t-9")
    assert (again.granted, again.code, again.retryable) == (False, "hitl.execution_in_progress", True)
    await a.succeeded()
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


# ---------------------------------------------------------------- sync hosts (gate.sync)

_SETTLE_IN_ANOTHER_PROCESS = """
import json, sys
from viewportai import hitl
gate = hitl.Gate({"issue_refund": "ask"}, store=hitl.sqlite(sys.argv[1]), receipts=False)
first = gate.sync.settle(sys.argv[2], ok=True)
again = gate.sync.settle(sys.argv[2], ok=True)
print(json.dumps([first.changed, again.changed]))
"""


def test_a_sync_host_consumes_in_one_process_and_settles_in_another(tmp_path: Path) -> None:
    import json
    import subprocess
    import sys

    db = tmp_path / "hitl.sqlite"
    policy = {"approvers": {"ops": {"channel": "inbox"}}, "rules": {"r": {"ask": "issue_refund", "approver": "ops"}}}
    host = hitl.Gate(policy, store=hitl.sqlite(db), channels=[Inbox()])
    action = {"tool": "issue_refund", "call_id": "job_1", "args": {"amount": 900}}
    hook = host.sync.authorize(action, wait=False, consume=False, adapter="worker", scope="q")
    assert hook.pending and hook.approval is not None
    assert [a.id for a in host.sync.pending()] == [hook.approval.id]
    host.sync.respond(hook.approval.id, hitl.approve(by="inbox:dana"))
    # A durable host passes its own execution key (a workflow step id): it settles by key from any process.
    # Keys the gate derives are leased and owner-bound instead (review N2).
    auth = host.sync.redeem(action, adapter="worker", scope="q", execution_key="wf-1:step-1")
    assert auth.status == "approved" and auth.execution_key == "wf-1:step-1"

    out = subprocess.run(
        [sys.executable, "-c", _SETTLE_IN_ANOTHER_PROCESS, str(db), auth.execution_key],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    assert json.loads(out.stdout) == [True, False]

    # A fresh gate on the same store sees it settled; the redeem is spent; sweep has nothing to release.
    fresh = hitl.Gate(policy, store=hitl.sqlite(db), channels=[Inbox()])
    again = fresh.sync.settle(auth.execution_key, ok=True)
    assert again.changed is False and again.execution.settled_at is not None
    assert (
        fresh.sync.redeem(action, adapter="worker", scope="q", execution_key="wf-1:step-1").code == "hitl.already_used"
    )
    assert fresh.sync.sweep() == 0
    with pytest.raises(hitl.HitlError) as e:
        fresh.sync.settle("worker:q:missing", ok=True)
    assert e.value.code == "hitl.unknown_execution"


def test_sync_forms_cover_every_async_gate_operation() -> None:
    import inspect

    async_ops = {
        n
        for n, _ in inspect.getmembers(hitl.Gate, inspect.iscoroutinefunction)
        if not n.startswith("_") and n != "review"  # review: the Reviewer protocol hook, not a host operation
    } | {"pending"}  # an async iterator
    missing = {n for n in async_ops if not hasattr(hitl.SyncGate, n)}
    assert missing == set(), f"gate.sync lacks {sorted(missing)}"

    gate, _ = gate_with(REFUNDS, channels=[Inbox()])
    auth = gate.sync.authorize({"tool": "issue_refund", "args": {"order_id": "A", "amount": 5}})
    assert auth.granted
    gate.sync.succeeded(auth)
    failed = gate.sync.authorize({"tool": "issue_refund", "args": {"order_id": "B", "amount": 5}})
    gate.sync.failed(failed, RuntimeError("boom"))
    assert gate.sync.grants.list({"tool": "issue_refund"}) == []
    assert gate.sync.grants.revoke("grt_missing") is False
