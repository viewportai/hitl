"""operator_action receipts (Console H1)."""

from __future__ import annotations

from typing import Any

import pytest

from viewportai import hitl
from viewportai.hitl.receipts import ReceiptLog, operator_action_entry


async def test_operator_actions_share_the_chain_and_go_on_the_tenant_chain() -> None:
    receipts = hitl.MemoryStore().receipts
    log = ReceiptLog(receipts)
    a = await log.operator_action(action="source.add", target="hsrc_1", by="console:dana")
    assert (a["kind"], a["action"], a["target"], a["seq"]) == ("operator_action", "source.add", "hsrc_1", 1)
    await log.append({"kind": "checkpoint"})
    t = await log.operator_action(
        action="answer_undelivered",
        by="console:dana",
        tenant="acme",
        approval_id="apr_9",
        code="console.source_unreachable",
    )
    assert t["seq"] == 1
    default = [r async for r in receipts.read()]
    acme = [r async for r in receipts.read(chain="acme")]
    v1, v2 = await hitl.verify_receipts(default), await hitl.verify_receipts(acme)
    assert (v1.ok, v1.count) == (True, 2)
    assert (v2.ok, v2.count) == (True, 1)


@pytest.mark.parametrize(
    "bad",
    [
        {"action": "", "by": "x"},
        {"action": "x", "by": ""},
        {"action": "x", "by": "y", "target": 3},
        {"action": "x", "by": "y", "tenant": ""},
        {"action": "x", "by": "y", "seq": 9},
        {"action": "x", "by": "y", "kind": "decision"},
        {"action": 3, "by": "y"},
    ],
)
def test_operator_action_entries_are_validated(bad: dict[str, Any]) -> None:
    with pytest.raises(hitl.HitlError, match="operator_action") as e:
        operator_action_entry(**bad)
    assert e.value.code == "hitl.receipt_invalid"
