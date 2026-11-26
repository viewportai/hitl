# pyright: reportUnknownLambdaType=false, reportUnknownVariableType=false
"""Review M3: secrets are masked by default in deliveries and persisted args; digests cover the real args."""

from __future__ import annotations

from typing import Any

from viewportai import hitl

from .helpers import Inbox, gate_with

POLICY: dict[str, Any] = {"rules": {"r": {"ask": "call_api", "edits": True}}}
ACTION: dict[str, Any] = {
    "tool": "call_api",
    "args": {"url": "https://x", "api_key": "sk-live", "body": {"n": 1}},
    "call_id": "c1",
}
MASKED = {"url": "https://x", "api_key": "[redacted]", "body": {"n": 1}}


async def test_secrets_are_masked_and_the_digest_covers_the_real_args() -> None:
    inbox = Inbox()
    gate, _ = gate_with(POLICY, channels=[inbox])
    p = await gate.authorize(ACTION, wait=False)
    assert p.approval is not None
    assert inbox.requests[0].args == MASKED and inbox.requests[0].redacted is True
    assert p.approval.action.args == MASKED
    other, _ = gate_with(POLICY, channels=[Inbox()], redact=False)
    q = await other.authorize(ACTION, wait=False)
    assert q.approval is not None
    assert q.approval.action.args == ACTION["args"]
    assert q.approval.args_digest == p.approval.args_digest


async def test_nothing_to_mask_is_not_redacted_and_a_function_replaces_the_default() -> None:
    inbox = Inbox()
    gate, _ = gate_with(POLICY, channels=[inbox])
    await gate.authorize({"tool": "call_api", "args": {"url": "https://x"}, "call_id": "c2"}, wait=False)
    assert inbox.requests[0].redacted is False
    custom, _ = gate_with(POLICY, channels=[Inbox()], redact=lambda a, _: {**a, "url": "[hidden]"})
    r = await custom.authorize(ACTION, wait=False)
    assert r.approval is not None
    assert r.approval.action.args == {"url": "[hidden]", "api_key": "sk-live", "body": {"n": 1}}
    assert hitl.redact_secrets({"Token": "x", "n": None, "s": "Bearer abc"}) == {
        "Token": "[redacted]",
        "n": None,
        "s": "[redacted]",
    }
