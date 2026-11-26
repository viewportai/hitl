# pyright: reportUnknownLambdaType=false
"""Declared secrets: the redaction guarantee (schema annotations and policy ``secrets:``)."""

from __future__ import annotations

import re
from typing import Any

from viewportai import hitl

from .helpers import Inbox, gate_with

MASK = re.compile(r"\[redacted hmac:[0-9a-f]{12}\]")


async def test_policy_secrets_mask_any_shape_at_the_declared_paths_unioned_across_files() -> None:
    inbox = Inbox()
    policy = hitl.Policy.from_documents(
        [
            hitl.Policy.document("rules: { r: { ask: 'pay_*' } }\nsecrets: { 'pay_*': $.args.card.number }"),
            hitl.Policy.document("secrets: { pay_card: ['$.args.meta', '$.args.lines[*].iban'] }"),
        ]
    )
    assert policy.secret_paths("pay_card") == ["$.args.card.number", "$.args.meta", "$.args.lines[*].iban"]
    gate = hitl.Gate(policy, channels=[inbox], default_channel="inbox")
    await gate.authorize(
        {
            "tool": "pay_card",
            "args": {
                "card": {"number": "4111 1111", "holder": "Dana"},
                "meta": {"x": 1},
                "lines": [{"iban": "DE89 3704"}, {"iban": "FR76"}],
            },
            "call_id": "c1",
        },
        wait=False,
    )
    args: Any = inbox.requests[0].args
    assert MASK.fullmatch(args["card"]["number"])
    assert args["card"]["holder"] == "Dana"
    assert MASK.fullmatch(args["meta"])
    assert all(MASK.fullmatch(line["iban"]) for line in args["lines"])
    assert inbox.requests[0].redacted is True


async def test_schema_annotations_mask_a_custom_redact_cannot_undo_them_and_false_turns_it_all_off() -> None:
    schema = {
        "type": "object",
        "properties": {
            "token_ref": {"type": "string", "x-viewport-secret": True},
            "pass": {"type": "string", "format": "password"},
        },
    }
    action: dict[str, Any] = {
        "tool": "x",
        "args": {"token_ref": "plain words", "pass": "a b c", "other": "visible"},
        "call_id": "c1",
    }
    inbox = Inbox()
    gate, _ = gate_with(
        {"x": "ask"},
        channels=[inbox],
        default_channel="inbox",
        redact=lambda a, _: {**a, "token_ref": "UNDONE"},
    )
    await gate.authorize(action, wait=False, input_schema=schema)
    args: Any = inbox.requests[0].args
    assert MASK.fullmatch(args["token_ref"])
    assert MASK.fullmatch(args["pass"])
    assert args["other"] == "visible"
    off = Inbox()
    g2, _ = gate_with({"x": "ask"}, channels=[off], default_channel="inbox", redact=False)
    await g2.authorize(action, wait=False, input_schema=schema)
    assert off.requests[0].args == action["args"]


def test_a_real_pydantic_schema_masks_secret_str_fields_through_ref_and_optional() -> None:
    """H6-1: Pydantic emits $ref for nested models and anyOf for Optional; SecretStr is format password, writeOnly."""
    from pydantic import BaseModel, SecretStr

    from viewportai.hitl.redact_declared import mask_declared

    class Card(BaseModel):
        number: SecretStr
        holder: str

    class Pay(BaseModel):
        card: Card
        backup: Card | None = None
        pin: SecretStr | None = None
        cards: list[Card] = []
        note: str = ""

    schema = Pay.model_json_schema()
    assert schema["$defs"]["Card"]["properties"]["number"] == {
        "format": "password",
        "title": "Number",
        "type": "string",
        "writeOnly": True,
    }
    out = mask_declared(
        {
            "card": {"number": "4111", "holder": "Dana"},
            "backup": {"number": "5500", "holder": "Bo"},
            "pin": "1234",
            "cards": [{"number": "3700", "holder": "Al"}],
            "note": "hi",
        },
        lambda v: f"M({v})",
        input_schema=schema,
    )
    assert out == {
        "card": {"number": "M(4111)", "holder": "Dana"},
        "backup": {"number": "M(5500)", "holder": "Bo"},
        "pin": "M(1234)",
        "cards": [{"number": "M(3700)", "holder": "Al"}],
        "note": "hi",
    }
