"""Review round 6, H6-4: values masked in an action never appear in reasons, traces, explain, events or receipts."""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any

from viewportai.core.testing import collect

from .helpers import Inbox, gate_with

if TYPE_CHECKING:
    import pytest

    from viewportai import hitl

SECRET = "4111-1111-1111-111X"


def _leaks(s: str) -> bool:
    # Not "4111" alone: receipts carry hex digests and ids, where any four digits can appear by chance.
    return SECRET in s or "1111-1111" in s


async def _receipts(gate: hitl.Gate) -> str:
    store_receipts = gate.store.receipts
    assert store_receipts is not None
    return json.dumps([r async for r in store_receipts.read()])


async def test_declared_secrets_in_indeterminate_and_failed_matchers(caplog: pytest.LogCaptureFixture) -> None:
    inbox = Inbox()
    sink = collect()
    gate, _ = gate_with(
        {
            "approvers": {"default": {"channel": "inbox"}},
            "secrets": {"*": ["$.args.card"]},
            "rules": {
                "big": {"ask": "pay", "when": {"args": {"card": {"gt": 5}}}},
                "fmt": {"ask": "pay", "when": {"args": {"card": {"regex": "^5"}}}},
                "eq": {"ask": "pay", "when": {"args": {"equals": {"card": "x"}}}},
            },
        },
        channels=[inbox],
        receipts=True,
        sink=sink,
    )
    with caplog.at_level(logging.DEBUG, logger="viewportai.hitl"):
        a = await gate.authorize({"tool": "pay", "args": {"card": SECRET}, "call_id": "c1"}, wait=False)
    assert a.decision.reason == "Rule big: indeterminate: args.card: gt could not be decided on a string (value masked)"
    surfaces: dict[str, str] = {
        "reason": a.decision.reason,
        "explain": a.decision.explain(),
        "trace": json.dumps([t.__dict__ if hasattr(t, "__dict__") else str(t) for t in a.decision.trace], default=str),
        "delivery": json.dumps([r.args for r in inbox.requests]) + " ".join(r.reason or "" for r in inbox.requests),
        "approval": json.dumps([x.to_json() async for x in gate.pending()]),
        "events": json.dumps([e.model_dump(exclude_none=True) for e in sink.events], default=str),
        "receipts": await _receipts(gate),
        "logs": caplog.text,
    }
    for where, text in surfaces.items():
        assert not _leaks(text), where


async def test_schema_declared_secrets_in_the_invalid_args_refusal_and_heuristically_masked_keys() -> None:
    gate, _ = gate_with(
        {
            "approvers": {"default": {"channel": "inbox"}},
            "rules": {"r": {"ask": "pay", "when": {"args": {"password": {"gt": 1}}}}},
        },
        channels=[Inbox()],
    )
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {"card": {"type": "string", "pattern": "^[0-9]{16}$", "x-viewport-secret": True}},
    }
    b = await gate.authorize(
        {"tool": "pay", "args": {"card": SECRET}, "call_id": "c2"}, wait=False, input_schema=schema
    )
    assert b.status == "denied"
    assert not _leaks(f"{b.message} {b.decision.reason}")
    assert "args.card: json_schema did not match on a string (value masked)" in b.decision.reason
    c = await gate.authorize({"tool": "pay", "args": {"password": "hunter2-hunter2"}, "call_id": "c3"}, wait=False)
    assert "hunter2" not in c.decision.reason
    assert "hunter2" not in c.decision.explain()


async def test_unmasked_values_keep_their_full_messages() -> None:
    gate, _ = gate_with(
        {
            "approvers": {"default": {"channel": "inbox"}},
            "rules": {"r": {"ask": "pay", "when": {"args": {"amount": {"gt": 5}}}}},
        },
        channels=[Inbox()],
    )
    a = await gate.authorize({"tool": "pay", "args": {"amount": "lots"}, "call_id": "c4"}, wait=False)
    assert 'got "lots"' in a.decision.reason


async def test_with_redact_false_nothing_is_withheld() -> None:
    gate, _ = gate_with(
        {
            "approvers": {"default": {"channel": "inbox"}},
            "secrets": {"*": ["$.args.card"]},
            "rules": {"big": {"ask": "pay", "when": {"args": {"card": {"gt": 5}}}}},
        },
        channels=[Inbox()],
        redact=False,
    )
    a = await gate.authorize({"tool": "pay", "args": {"card": SECRET}, "call_id": "c5"}, wait=False)
    assert SECRET in a.decision.reason
