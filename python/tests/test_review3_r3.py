"""Review round 3, R3: waiters share one LISTEN connection per Postgres store, so more waiters than pool connections
all complete and the server never sees one listening connection per waiter (repro c5)."""

from __future__ import annotations

import asyncio
import os
import time
from typing import Any

import pytest

from viewportai import hitl

from .helpers import Inbox

DSN = os.environ.get("VIEWPORT_HITL_TEST_POSTGRES_DSN")
POLICY: dict[str, Any] = {
    "approvers": {"finance": {"channel": "inbox"}},
    "rules": {"r": {"ask": "pay", "approver": "finance"}},
}


@pytest.mark.skipif(DSN is None, reason="VIEWPORT_HITL_TEST_POSTGRES_DSN is not set")
async def test_twelve_waiters_with_a_pool_of_ten_share_one_listener_and_all_complete() -> None:
    import psycopg

    assert DSN is not None
    dsn = DSN
    tag = f"r3_{os.getpid()}_{time.time_ns() % 10**6}"
    prefix = f"hitl_{tag}_"

    async def connect() -> Any:
        return await psycopg.AsyncConnection.connect(dsn, autocommit=True, application_name=tag)

    worker = hitl.postgres(DSN, prefix=prefix, max_connections=10, connect=connect)
    web = hitl.postgres(DSN, prefix=prefix)
    gw = hitl.Gate(POLICY, store=worker, channels=[Inbox()])
    gr = hitl.Gate(POLICY, store=web, channels=[Inbox()])
    n = 12
    try:
        waits = [
            asyncio.ensure_future(gw.authorize({"tool": "pay", "args": {"i": i}, "call_id": f"w-{i}"}, wait=True))
            for i in range(n)
        ]
        pending: list[hitl.Approval] = []
        for _ in range(200):
            pending = [a async for a in gr.pending()]
            if len(pending) == n:
                break
            await asyncio.sleep(0.02)
        assert len(pending) == n
        await asyncio.sleep(0.2)
        async with await psycopg.AsyncConnection.connect(DSN, autocommit=True) as probe:
            row = await (
                await probe.execute(
                    "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s AND query ILIKE 'LISTEN%%'",
                    (tag,),
                )
            ).fetchone()
        assert row is not None and row[0] == 1, f"{row[0] if row else None} listening connections, expected 1"
        for a in pending:
            await gr.respond(a.id, hitl.approve(by="inbox:dana"))
        done = await asyncio.wait_for(asyncio.gather(*waits), 8)
        assert [d.status for d in done] == ["approved"] * n
    finally:
        await web.drop_tables()
        await worker.close()
        await web.close()


@pytest.mark.skipif(DSN is None, reason="VIEWPORT_HITL_TEST_POSTGRES_DSN is not set")
async def test_a_dropped_listener_reconnects_and_the_waiter_still_completes() -> None:
    import psycopg

    assert DSN is not None
    dsn = DSN
    tag = f"r3b_{os.getpid()}_{time.time_ns() % 10**6}"

    async def connect() -> Any:
        return await psycopg.AsyncConnection.connect(dsn, autocommit=True, application_name=tag)

    store = hitl.postgres(dsn, prefix=f"hitl_{tag}_", connect=connect)
    gate = hitl.Gate(POLICY, store=store, channels=[Inbox()])
    try:
        wait = asyncio.ensure_future(gate.authorize({"tool": "pay", "args": {}, "call_id": "w"}, wait=True))
        pending: list[hitl.Approval] = []
        for _ in range(200):
            pending = [a async for a in gate.pending()]
            if pending:
                break
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.2)
        async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as probe:
            await probe.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE application_name = %s AND query ILIKE 'LISTEN%%'",
                (tag,),
            )
        await gate.respond(pending[0].id, hitl.approve(by="inbox:dana"))
        done = await asyncio.wait_for(wait, 8)
        assert done.status == "approved"
    finally:
        await store.drop_tables()
        await store.close()
