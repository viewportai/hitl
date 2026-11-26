"""Limit windows count events stamped in the future (fail closed under clock skew). Agreed rule: an event counts when
|at - now| <= per, and events stamped after now count at any distance."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from viewportai.core.testing import FakeClock

from viewportai import hitl

if TYPE_CHECKING:
    from pathlib import Path

T = 1795608000000.0  # 2026-11-25T12:00:00.000Z


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
async def test_rule_limit_and_invariant_limit_count_future_stamped_events(kind: str, tmp_path: Path) -> None:
    clock = FakeClock(T + 30_000)
    store: hitl.HitlStore = hitl.MemoryStore() if kind == "memory" else hitl.sqlite(tmp_path / "skew.sqlite")
    gate = hitl.Gate(
        {
            "rules": {"sends": {"allow": ["send", "ship"]}, "cap": {"deny": "send", "limit": {"max": 1, "per": "1h"}}},
            "invariants": [{"name": "one ship", "each": {"tool": "ship"}, "limit": {"max": 1, "per": "1h"}}],
        },
        store=store,
        clock=clock,
        context={"thread_id": "t"},
    )
    # A process whose clock runs 30 s ahead records one send and one ship.
    await (await gate.authorize({"tool": "send", "args": {}, "call_id": "a"})).succeeded()
    await (await gate.authorize({"tool": "ship", "args": {}, "call_id": "b"})).succeeded()
    # Back on the true time, both are still counted against max 1 per 1h.
    clock.set(T)
    assert (await gate.authorize({"tool": "send", "args": {}, "call_id": "c"})).status == "denied"
    assert (await gate.authorize({"tool": "ship", "args": {}, "call_id": "d"})).status == "denied"
    # And a full window later they are gone.
    clock.set(T + 30_000 + 3_600_001)
    assert (await gate.authorize({"tool": "send", "args": {}, "call_id": "e"})).status == "allowed"
    await store.close()
