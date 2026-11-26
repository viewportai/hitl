"""Review round 3, R1: redaction markers are keyed (HMAC), not a crackable hash (repro c1)."""

from __future__ import annotations

import hashlib
import logging
from typing import TYPE_CHECKING, Any

import pytest

from viewportai import hitl

from .helpers import Inbox

if TYPE_CHECKING:
    from pathlib import Path

POLICY: dict[str, Any] = {"rules": {"r": {"ask": "call"}}}


async def _marker(gate: hitl.Gate, value: str, tenant: str | None = None, call: str = "c1") -> str:
    action: dict[str, Any] = {"tool": "call", "args": {"password": value}, "call_id": call}
    if tenant is not None:
        action["tenant"] = tenant
    p = await gate.authorize(action, wait=False)
    assert p.approval is not None
    return str(p.approval.action.args["password"])


def test_hmac_matches_rfc_4231_test_case_2() -> None:
    assert (
        hitl.hmac_sha256_hex("Jefe", "what do ya want for nothing?")
        == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    )


async def test_a_pin_and_a_short_password_do_not_reveal_their_plain_sha256_prefix() -> None:
    gate = hitl.Gate(POLICY, store=hitl.MemoryStore(), channels=[Inbox()], default_channel="inbox")
    for i, v in enumerate(["482913", "hunter2"]):
        m = await _marker(gate, v, call=f"c{i}")
        assert m.startswith("[redacted hmac:") and len(m) == len("[redacted hmac:]") + 12
        assert hashlib.sha256(v.encode()).hexdigest()[:12] not in m


async def test_two_gates_over_one_sqlite_file_share_the_stored_key_and_tenants_differ(tmp_path: Path) -> None:
    path = tmp_path / "r1.sqlite"

    def mk() -> hitl.Gate:
        return hitl.Gate(POLICY, store=hitl.sqlite(path), channels=[Inbox()], default_channel="inbox")

    a, b = mk(), mk()
    ma = await _marker(a, "hunter2", "acme", "c1")
    mb = await _marker(b, "hunter2", "acme", "c2")
    assert ma == mb
    assert await _marker(b, "hunter2", "beta", "c3") != ma
    p = await a.authorize({"tool": "call", "args": {"password": "x"}, "call_id": "c4"}, wait=False)
    assert p.approval is not None
    await a.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    run = await mk().authorize({"tool": "call", "args": {"password": "x"}, "call_id": "c4"}, wait=False)
    assert run.status == "approved"
    await run.succeeded()


async def test_an_explicit_key_wins_rotation_is_explicit_and_without_secrets_each_gate_has_its_own_key(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = hitl.MemoryStore()
    k = "0123456789abcdef-production"
    explicit = await _marker(
        hitl.Gate(POLICY, store=store, channels=[Inbox()], default_channel="inbox", redact_key=k), "v"
    )
    assert explicit == f"[redacted hmac:{hitl.hmac_sha256_hex(k, 'v')[:12]}]"
    with pytest.raises(hitl.HitlError, match="16 bytes"):
        hitl.Gate(POLICY, redact_key="short")
    g = hitl.Gate(POLICY, store=store, channels=[Inbox()], default_channel="inbox")
    before = await _marker(g, "v", call="r1")
    await g.rotate_redact_key()
    assert await _marker(g, "v", call="r2") != before
    with pytest.raises(hitl.HitlError) as err:
        await hitl.Gate(POLICY, redact_key=k).rotate_redact_key()
    assert err.value.code == "hitl.redact_key"

    class Bare(hitl.MemoryStore):
        get_secret = None  # type: ignore[assignment]
        put_secret_if_absent = None  # type: ignore[assignment]

    bare = Bare()
    with caplog.at_level(logging.WARNING, logger="viewportai.hitl"):
        x = hitl.Gate(POLICY, store=bare, channels=[Inbox()], default_channel="inbox")
        y = hitl.Gate(POLICY, store=bare, channels=[Inbox()], default_channel="inbox")
        assert await _marker(x, "v", call="x1") != await _marker(y, "v", call="y1")
    assert "redact_key" in caplog.text


async def test_the_environment_key_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    k = "env-redaction-key-0123456789"
    monkeypatch.setenv("VIEWPORT_HITL_REDACT_KEY", k)
    gate = hitl.Gate(POLICY, channels=[Inbox()], default_channel="inbox")
    assert await _marker(gate, "v") == hitl.redaction_marker("v", k)
