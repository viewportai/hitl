"""Review round 3 (Python): a blocking sync tool on the event loop must not starve the lease keep-alive. On the system
clock renewals run on the gate's background thread, so a replay from another process while the tool blocks is refused
instead of taking the lease over and running the effect twice."""

from __future__ import annotations

import threading
import time
from typing import TYPE_CHECKING

from viewportai.core import ToolContext, tool

from viewportai import hitl

if TYPE_CHECKING:
    from pathlib import Path


async def test_a_blocking_sync_tool_keeps_its_lease_and_a_replay_is_refused(tmp_path: Path) -> None:
    db = tmp_path / "lease.sqlite"
    gate = hitl.Gate({"refund": "allow"}, store=hitl.sqlite(db), execution_lease="300ms")
    runs = [0]

    @tool
    def refund(amount: int) -> str:
        """Refund."""
        runs[0] += 1
        time.sleep(1.2)  # blocks the event loop, as a sync tool under an async agent does
        return "ok"

    wrapped = gate.wrap(refund)
    ctx = ToolContext(call_id="c1", attributes={"hitl": {"adapter": "x", "scope": "s"}})
    replay: list[str | None] = []

    def other_process() -> None:
        time.sleep(0.8)  # well past the 300 ms lease, while the tool still runs
        other = hitl.Gate({"refund": "allow"}, store=hitl.sqlite(db), execution_lease="300ms")
        auth = other.sync.authorize({"tool": "refund", "args": {"amount": 1}, "call_id": "c1"}, adapter="x", scope="s")
        replay.append(auth.code)

    t = threading.Thread(target=other_process)
    t.start()
    assert await wrapped.execute({"amount": 1}, ctx) == "ok"
    t.join()
    assert replay == ["hitl.execution_in_progress"]
    assert runs[0] == 1
