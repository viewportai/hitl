"""Review round 3, R1: redaction markers are keyed (HMAC), not a crackable hash (repro c1)."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
from pathlib import Path
from typing import Any

import pytest
from viewportai.core import ViewportError

from viewportai import hitl

from .helpers import Inbox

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


async def test_an_explicit_master_key_gives_identical_markers_per_tenant_with_nothing_stored(tmp_path: Path) -> None:
    """F2: per-tenant keys derived from the master key; nothing is stored."""
    path = tmp_path / "r1.sqlite"
    master = "production-master-key-0001-at-least-32b"

    def mk() -> hitl.Gate:
        return hitl.Gate(
            POLICY, store=hitl.sqlite(path), channels=[Inbox()], default_channel="inbox", redact_key=master
        )

    a, b = mk(), mk()
    ma = await _marker(a, "hunter2", "acme", "c1")
    assert await _marker(b, "hunter2", "acme", "c2") == ma
    assert ma == hitl.redaction_marker("hunter2", hitl.derive_redact_key(master, "acme"))
    assert await _marker(b, "hunter2", "beta", "c3") != ma
    # None and "" never share a key.
    assert hitl.derive_redact_key(master, None) != hitl.derive_redact_key(master, "")
    p = await a.authorize({"tool": "call", "args": {"password": "x"}, "call_id": "c4"}, wait=False)
    assert p.approval is not None
    await a.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    run = await mk().authorize({"tool": "call", "args": {"password": "x"}, "call_id": "c4"}, wait=False)
    assert run.status == "approved"
    await run.succeeded()
    assert await hitl.sqlite(path).get_secret("redact:t:acme") is None


async def test_a_shared_store_without_a_key_is_a_configuration_error_unless_store_mode_opts_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """F2."""
    monkeypatch.delenv("VIEWPORT_REDACT_KEY", raising=False)
    monkeypatch.delenv("VIEWPORT_HITL_REDACT_KEY", raising=False)
    path = tmp_path / "r1b.sqlite"
    with pytest.raises(hitl.HitlError) as err:
        hitl.Gate(POLICY, store=hitl.sqlite(path))
    assert err.value.code == "hitl.config_invalid" and "VIEWPORT_REDACT_KEY" in err.value.message
    hitl.Gate(POLICY, store=hitl.sqlite(path), redact=False)

    def mk() -> hitl.Gate:
        return hitl.Gate(
            POLICY, store=hitl.sqlite(path), channels=[Inbox()], default_channel="inbox", redact_key="store"
        )

    with caplog.at_level(logging.WARNING, logger="viewportai.hitl"):
        a = mk()
    assert "store readers can brute-force" in caplog.text
    ma = await _marker(a, "v", "acme", "s1")
    assert await _marker(mk(), "v", "acme", "s2") == ma
    await a.rotate_redact_key("acme")
    assert await _marker(a, "v", "acme", "s3") != ma
    ro = hitl.sqlite(path, readonly=True)
    with pytest.raises(hitl.HitlError) as ro_err:
        await ro.get_secret("redact:t:acme")
    assert ro_err.value.code == "hitl.read_only"
    await ro.close()
    # A memory store keeps a random key per gate: single process, no error.
    x = hitl.Gate(POLICY, channels=[Inbox()], default_channel="inbox")
    y = hitl.Gate(POLICY, channels=[Inbox()], default_channel="inbox")
    assert await _marker(x, "v", call="x1") != await _marker(y, "v", call="y1")
    with pytest.raises(hitl.HitlError) as rot:
        await x.rotate_redact_key()
    assert rot.value.code == "hitl.redact_key"
    with pytest.raises(hitl.HitlError) as short:
        hitl.Gate(POLICY, redact_key="short")
    assert short.value.code == "hitl.config_invalid"
    with pytest.raises(hitl.HitlError, match="32 bytes"):
        hitl.Gate(POLICY, redact_key=f"hex:{'ab' * 31}")
    hitl.Gate(POLICY, redact_key="hex:" + bytes(range(32)).hex())
    hitl.Gate(POLICY, redact_key="base64:" + base64.b64encode(b"abcdefghijklmnopqrstuvwxyz012345").decode())
    # Round 6 low: fewer than 16 distinct byte values is refused, whatever the length.
    for weak in (
        f"hex:{'ab' * 32}",
        "base64:" + base64.b64encode(b"x" * 32).decode(),
        "abcabcabcabcabcabcabcabcabcabcabcabc",
    ):
        with pytest.raises(hitl.HitlError, match=r"distinct.*use a generated key"):
            hitl.Gate(POLICY, redact_key=weak)
    hitl.Gate(POLICY, redact_key="abcdefghijklmnopabcdefghijklmnop")
    with pytest.raises(hitl.HitlError) as bad_hex:
        hitl.Gate(POLICY, redact_key="hex:zz")
    assert bad_hex.value.code == "hitl.config_invalid"
    b64 = base64.b64encode(b"x" * 32).decode()
    for bad in (
        f"hex:0g{'ab' * 31}",
        f"hex:{'ab' * 32}a",
        f"hex:{'ab' * 16} {'ab' * 16}",
        f"base64:{b64.rstrip('=')}",
        f"base64:{b64}\n",
        f"base64:{b64[:-2]}x=",
    ):
        with pytest.raises(hitl.HitlError) as strict:
            hitl.Gate(POLICY, redact_key=bad)
        assert strict.value.code == "hitl.config_invalid", bad
    monkeypatch.setenv("VIEWPORT_REDACT_KEY", "store")
    with pytest.raises(hitl.HitlError, match="chosen in code"):
        hitl.Gate(POLICY)
    monkeypatch.delenv("VIEWPORT_REDACT_KEY")


async def test_the_environment_key_is_the_master_key(monkeypatch: pytest.MonkeyPatch) -> None:
    k = "env-redaction-key-0123456789-at-least-32"
    monkeypatch.setenv("VIEWPORT_REDACT_KEY", k)
    gate = hitl.Gate(POLICY, channels=[Inbox()], default_channel="inbox")
    assert await _marker(gate, "v") == hitl.redaction_marker("v", hitl.derive_redact_key(k, None))


KEYS_JSON = Path(__file__).resolve().parents[3] / "core" / "spec" / "conformance" / "secrets" / "keys.json"


def _keys() -> dict[str, Any]:
    return json.loads(KEYS_JSON.read_text("utf-8"))


async def test_hitl_markers_equal_cores_vectors_through_the_gates_derivation() -> None:
    """Shared redaction key with core (core ade43ef)."""
    v = _keys()
    for d in v["derive"]:
        assert hitl.derive_redact_key(d["master"], d["tenant"]).hex() == d["key_hex"]
    for m in v["markers"]:
        assert hitl.redaction_marker(m["value"], hitl.derive_redact_key(m["master"], m["tenant"])) == m["marker"]
    m = next(x for x in v["markers"] if isinstance(x["value"], str))
    gate = hitl.Gate(
        POLICY, store=hitl.MemoryStore(), channels=[Inbox()], default_channel="inbox", redact_key=m["master"]
    )
    assert await _marker(gate, m["value"], m["tenant"], "v1") == m["marker"]


def test_invalid_keys_are_config_invalid_with_cores_reason_as_the_cause() -> None:
    for v in _keys()["invalid"]:
        with pytest.raises(hitl.HitlError) as err:
            hitl.Gate(POLICY, redact_key=v["text"])
        assert err.value.code == "hitl.config_invalid"
        cause = err.value.__cause__
        assert isinstance(cause, ViewportError) and cause.code == v["code"]
        assert v["message"] in err.value.message


async def test_viewport_redact_key_is_primary_and_the_hitl_name_is_a_deprecated_alias(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    m = next(x for x in _keys()["markers"] if isinstance(x["value"], str) and x["tenant"] is None)
    monkeypatch.delenv("VIEWPORT_REDACT_KEY", raising=False)
    monkeypatch.setenv("VIEWPORT_HITL_REDACT_KEY", m["master"])
    with caplog.at_level(logging.WARNING, logger="viewportai.hitl"):
        legacy = hitl.Gate(POLICY, store=hitl.MemoryStore(), channels=[Inbox()], default_channel="inbox")
        assert await _marker(legacy, m["value"], None, "a1") == m["marker"]
        assert await _marker(legacy, m["value"], None, "a2") == m["marker"]
    assert caplog.text.count("deprecated") == 1
    monkeypatch.setenv("VIEWPORT_REDACT_KEY", m["master"])
    hitl.Gate(POLICY)
    monkeypatch.setenv("VIEWPORT_HITL_REDACT_KEY", "another-redaction-key-with-enough-entropy-0123")
    with pytest.raises(hitl.HitlError) as both:
        hitl.Gate(POLICY)
    assert both.value.code == "hitl.config_invalid"
