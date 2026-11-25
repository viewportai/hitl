"""Durable runtimes (DBOS, Temporal, LangGraph) run a step at least once and may recover it in another process. Here
three "processes" (three gates on one SQLite file) send one invoice: the first consumes and crashes before the effect,
the second recovers with the same execution key and crashes before settling, the third settles. The daily limit counts
the invoice once and exactly one `executed` receipt is written. A consume nobody settles is released by sweep() after
the reservation TTL."""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from typing import Any

from viewportai import hitl
from viewportai.hitl.testing import FakeClock

POLICY = Path(__file__).parent / "policies" / "invoices.yaml"
DB = Path(tempfile.mkdtemp(prefix="hitl-durable-")) / "hitl.sqlite"
clock = FakeClock("2026-11-25T10:00:00Z")  # time goes on across "processes"
sent: list[str] = []


# region process
def process_start() -> hitl.Gate:
    """One process: a fresh gate on the shared SQLite file, with receipts in the same file."""
    return hitl.Gate(POLICY, store=hitl.sqlite(DB), receipts=True, clock=clock)


invoice = {"tool": "send_invoice", "args": {"invoice_id": "INV-7"}, "call_id": "call_1"}
key = "workflow-42:step-3"  # your runtime's stable step identity
# endregion


async def main() -> None:
    # region crash-before-effect
    first = await process_start().authorize(invoice, execution_key=key)
    print(first.status, first.execution_key)  # allowed workflow-42:step-3
    # ...the process dies here, before the invoice goes out.
    # endregion
    assert first.status == "allowed"

    # region recover
    second = await process_start().authorize(invoice, execution_key=key)  # the step runs again
    print(second.status, second.consumed)  # allowed True: the same grant, nothing reserved twice
    sent.append("INV-7")  # the effect happens
    # ...and this process dies before it can settle.
    # endregion
    assert second.granted
    assert second.execution_key == key

    # region settle
    third = process_start()
    settled = await third.settle(key, ok=True)  # from any process that shares the store
    again = await third.settle(key, ok=True)  # a retried settle is a no-op
    print(settled.changed, again.changed)  # True False
    # endregion
    assert (settled.changed, again.changed) == (True, False)
    assert sent == ["INV-7"]

    # region mismatch
    # The same key with different args is refused: a key names exactly one action.
    other = await process_start().authorize({**invoice, "args": {"invoice_id": "INV-8"}}, execution_key=key)
    print(other.status, other.code)  # denied hitl.execution_key_mismatch
    # endregion
    assert other.code == "hitl.execution_key_mismatch"

    # region sweep
    # A second invoice is consumed and its process vanishes for good: nobody ever settles it.
    orphan = await process_start().authorize(
        {"tool": "send_invoice", "args": {"invoice_id": "INV-9"}, "call_id": "call_2"},
        execution_key="workflow-43:step-1",
    )
    clock.advance(16 * 60_000)  # past the 15 minute reservation TTL
    released = await process_start().sweep()  # releases it and records executed with hitl.unsettled
    # endregion
    assert orphan.granted
    assert released >= 1

    # Exactly-once accounting: INV-7 counted once and the orphan was released, so one more invoice fits today.
    gate = process_start()
    fits = await gate.authorize({"tool": "send_invoice", "args": {"invoice_id": "INV-10"}, "call_id": "call_3"})
    await fits.succeeded()
    over = await gate.authorize({"tool": "send_invoice", "args": {"invoice_id": "INV-11"}, "call_id": "call_4"})
    assert fits.status == "allowed"
    assert (over.status, over.message) == ("denied", "At most two invoices a day")

    # One executed receipt per execution, the orphan marked unsettled, and the chain verifies.
    store = hitl.sqlite(DB)
    assert store.receipts is not None
    receipts: list[Any] = [r async for r in store.receipts.read()]
    executed = [(r["execution_key"], r["ok"], r.get("error_type")) for r in receipts if r["kind"] == "executed"]
    assert executed == [
        ("workflow-42:step-3", True, None),
        ("workflow-43:step-1", False, "hitl.unsettled"),
        (fits.execution_key, True, None),
    ], executed
    assert (await hitl.verify_receipts(receipts)).ok

    print("durable-settle: ok")


asyncio.run(main())
