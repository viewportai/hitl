"""Refunds over $50 need a human. The agent's call waits while a person on the support desk approves it through
gate.respond, then every step is checked in the hash-chained receipts file, in code and with the CLI."""

from __future__ import annotations

import asyncio
import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from viewportai import hitl
from viewportai.hitl.testing import FakeClock

POLICY = Path(__file__).parent / "policies" / "refunds.yaml"
SCRATCH = Path(tempfile.mkdtemp(prefix="hitl-refunds-"))
RECEIPTS = SCRATCH / "receipts.jsonl"
if not os.environ.get("KEEP_RECEIPTS"):  # KEEP_RECEIPTS=1 keeps the file to try the CLI on it
    atexit.register(shutil.rmtree, SCRATCH, ignore_errors=True)


# region desk
class SupportDesk:
    """Your own channel: every approval request becomes a ticket on the support desk."""

    name = "support-desk"

    def __init__(self) -> None:
        self.tickets: asyncio.Queue[hitl.ApprovalRequest] = asyncio.Queue()

    async def deliver(self, request: hitl.ApprovalRequest) -> str:
        self.tickets.put_nowait(request)
        return f"ticket-{self.tickets.qsize()}"
# endregion


# region gate
desk = SupportDesk()
gate = hitl.Gate(
    POLICY,
    channels=[desk],
    receipts=RECEIPTS,  # hash-chained JSONL audit log
    clock=FakeClock("2026-11-25T10:00:00Z"),
)


@gate
async def issue_refund(order_id: str, amount: float) -> str:
    """Refund an order."""
    return f"Refunded ${amount:g} on {order_id}"
# endregion


async def main() -> None:
    # region small
    small = await issue_refund("A-1001", 20)  # policy allows it: runs now
    # endregion
    assert small == "Refunded $20 on A-1001"
    assert desk.tickets.empty(), "a $20 refund never reaches a human"

    # region large
    pending = asyncio.create_task(issue_refund("A-1002", 900))  # waits for the desk

    ticket = await desk.tickets.get()  # approval_id, tool, args, reason, digest, ...
    await gate.respond(ticket.approval_id, hitl.approve(by="desk:dana", digest=ticket.digest))

    large = await pending
    # endregion
    assert ticket.reason == "Refunds over $50 need a human"
    assert ticket.args == {"order_id": "A-1002", "amount": 900}
    assert large == "Refunded $900 on A-1002"
    approval = await gate.get(ticket.approval_id)
    assert approval is not None
    assert approval.status == "approved"
    assert approval.decided_by == "desk:dana"
    assert approval.consumed_at, "the approval was used exactly once"

    # region operator
    # Things people do outside the gate go on the same chain: here a lead flags the refunded order for a follow-up.
    audit = hitl.ReceiptLog(hitl.FileReceipts(RECEIPTS))
    await audit.operator_action(action="order.flagged", target="A-1002", by="desk:omar")
    # endregion

    # region verify
    result = await hitl.verify_receipts(hitl.FileReceipts(RECEIPTS).read())
    print(f"receipts verified: {result.ok}, {result.count} entries")  # receipts verified: True, 9 entries
    # endregion
    assert (result.ok, result.count) == (True, 9)
    kinds = [json.loads(line)["kind"] for line in RECEIPTS.read_text().splitlines()]
    assert kinds == [
        *["decision", "executed"],  # $20: allowed by policy, then run
        *["decision", "approval_requested", "approval_response", "approval_decided"],  # $900: asked, answered
        *["decision", "executed"],  # re-checked at consume, then run
        "operator_action",  # the lead's flag
    ], kinds

    # The CLI checks the same file: exit 0 when the chain is intact.
    cli = [str(Path(sys.executable).parent / "viewport-hitl"), "receipts", "verify", str(RECEIPTS)]
    ok = await asyncio.to_thread(subprocess.run, cli, capture_output=True, check=False)
    assert ok.returncode == 0

    print(f"receipts written to {RECEIPTS}")

    # Rewrite history in a copy (someone else approved the $900 refund) and both checks fail on it.
    forged = SCRATCH / "tampered.jsonl"
    forged.write_text(RECEIPTS.read_text().replace('"by":"desk:dana"', '"by":"desk:omar"'))
    assert not (await hitl.verify_receipts(hitl.FileReceipts(forged).read())).ok
    cli[-1] = str(forged)
    tampered = await asyncio.to_thread(subprocess.run, cli, capture_output=True, text=True, check=False)
    assert tampered.returncode == 1
    assert "BROKEN at seq" in tampered.stderr + tampered.stdout

    print("refund-threshold: ok")


asyncio.run(main())
