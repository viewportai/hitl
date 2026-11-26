"""Review round 2, N3: lease expiry is judged on the database clock, so a gate with a skewed clock cannot take over."""

from __future__ import annotations

import os
import time
from typing import Any

import pytest
from viewportai.core.testing import FakeClock

from viewportai import hitl

DSN = os.environ.get("VIEWPORT_HITL_TEST_POSTGRES_DSN")


@pytest.mark.skipif(DSN is None, reason="VIEWPORT_HITL_TEST_POSTGRES_DSN is not set")
async def test_a_gate_ten_minutes_ahead_cannot_take_over_a_live_lease_on_postgres() -> None:
    assert DSN is not None
    store = hitl.postgres(DSN, prefix=f"hitl_n3{os.getpid()}_")
    try:
        now = time.time() * 1000
        a = hitl.Gate({"send": "allow"}, store=store, clock=FakeClock(now))
        skewed = hitl.Gate({"send": "allow"}, store=store, clock=FakeClock(now + 10 * 60_000))
        action: dict[str, Any] = {"tool": "send", "args": {}, "call_id": "c1"}
        first = await a.authorize(action, adapter="x")
        assert first.granted and first.execution_key is not None
        second = await skewed.authorize(action, adapter="x")
        assert second.code == "hitl.execution_in_progress"
        got = await store.get_execution(first.execution_key)
        assert got is not None and got.lease_until is not None
        assert abs(got.lease_until - (time.time() * 1000 + 5 * 60_000)) < 60_000
    finally:
        await store.drop_tables()
        await store.close()
