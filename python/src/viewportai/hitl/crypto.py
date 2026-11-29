"""Signing primitives: HMAC-SHA256, constant-time comparison, Standard Webhooks signatures, Slack request
signing, signed single-use link tokens, and Ed25519 Standard Webhooks (``v1a``; needs the ``sign`` extra). Pinned by
``spec/conformance/signatures``."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal, NotRequired, TypedDict

from viewportai.core import jcs

from ._errors import HitlError

if TYPE_CHECKING:
    from collections.abc import Mapping

DEFAULT_TOLERANCE_S: Final = 300
"""Seconds of clock skew accepted on either side of a signed timestamp."""

_TIMESTAMP: Final = re.compile(r"[0-9]{1,12}")
_LINK_PREFIX: Final = "viewport-hitl-link."


def hmac_sha256(secret: bytes | str, message: bytes | str) -> bytes:
    """HMAC-SHA256 of ``message`` (UTF-8) with ``secret`` (UTF-8 text or raw bytes)."""
    key = secret.encode() if isinstance(secret, str) else secret
    data = message.encode() if isinstance(message, str) else message
    return hmac.new(key, data, hashlib.sha256).digest()


def timing_safe_equal(a: bytes | str, b: bytes | str) -> bool:
    """Constant-time equality over strings or bytes."""
    x = a.encode() if isinstance(a, str) else a
    y = b.encode() if isinstance(b, str) else b
    return hmac.compare_digest(x, y)


def b64url(data: bytes) -> str:
    """URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def from_base64(text: str) -> bytes:
    """Decode standard or URL-safe base64 (padding optional). Raises ``ValueError`` on invalid input."""
    std = text.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(std + "=" * (-len(std) % 4), validate=True)
    except binascii.Error as e:
        raise ValueError(str(e)) from e


@dataclass(frozen=True, slots=True)
class SignatureCheck:
    """``ok``, or why not: ``hitl.signature_missing``, ``hitl.signature_invalid``, ``hitl.signature_stale``."""

    ok: bool
    code: str | None = None
    reason: str | None = None


_OK: Final = SignatureCheck(ok=True)


def _header(headers: Mapping[str, str], name: str) -> str | None:
    value = headers.get(name)
    if value is None:
        lower = name.lower()
        value = next((v for k, v in headers.items() if k.lower() == lower), None)
    return value or None


def _stale(now_ms: float, ts: str, tolerance_s: float) -> bool:
    return abs(now_ms / 1000 - int(ts)) > tolerance_s


# ---------------------------------------------------------------- Standard Webhooks


def webhook_secret_bytes(secret: str) -> bytes:
    """A Standard Webhooks secret: ``whsec_<base64>`` decodes to raw key bytes; any other string is UTF-8 bytes."""
    return from_base64(secret[6:]) if secret.startswith("whsec_") else secret.encode()


def sign_standard_webhook(secret: str, msg_id: str, timestamp_s: int, body: str) -> str:
    """``v1,<base64 HMAC-SHA256("{id}.{timestamp}.{body}")>``."""
    mac = hmac_sha256(webhook_secret_bytes(secret), f"{msg_id}.{timestamp_s}.{body}")
    return "v1," + base64.b64encode(mac).decode()


def standard_webhook_headers(secret: str, msg_id: str, timestamp_s: int, body: str) -> dict[str, str]:
    """Headers for a signed Standard Webhooks request."""
    return {
        "webhook-id": msg_id,
        "webhook-timestamp": str(timestamp_s),
        "webhook-signature": sign_standard_webhook(secret, msg_id, timestamp_s, body),
    }


def verify_standard_webhook(
    secret: str, headers: Mapping[str, str], body: str, now_ms: float, tolerance_s: float = DEFAULT_TOLERANCE_S
) -> SignatureCheck:
    """Timestamp inside the window, then any ``v1,`` signature in the space-separated list matching in constant time.
    Replays are the caller's job (dedupe by ``webhook-id``)."""
    msg_id = _header(headers, "webhook-id")
    ts = _header(headers, "webhook-timestamp")
    sig = _header(headers, "webhook-signature")
    if not msg_id or not ts or not sig:
        return SignatureCheck(
            False, "hitl.signature_missing", "missing webhook-id, webhook-timestamp or webhook-signature"
        )
    if not _TIMESTAMP.fullmatch(ts):
        return SignatureCheck(False, "hitl.signature_invalid", "webhook-timestamp is not a number")
    if _stale(now_ms, ts, tolerance_s):
        return SignatureCheck(False, "hitl.signature_stale", "webhook-timestamp is outside the tolerance window")
    expected = sign_standard_webhook(secret, msg_id, int(ts), body)
    matched = False
    for candidate in sig.split(" "):
        if timing_safe_equal(candidate, expected):
            matched = True
    return _OK if matched else SignatureCheck(False, "hitl.signature_invalid", "no webhook-signature matches")


# ---------------------------------------------------------------- Standard Webhooks, asymmetric (v1a, Ed25519)


def _ed25519() -> Any:  # noqa: ANN401 - the cryptography module
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as e:  # pragma: no cover - the extra is installed in development
        raise HitlError(
            "hitl.channel_config",
            "Ed25519 needs the cryptography package: install the sign extra "
            "(from a hitl checkout: uv sync --extra sign)",
        ) from e
    return ed25519


def _key_text(text: str) -> str:
    t = text.strip().replace(" ", "+")
    for prefix in ("whpk_", "whsk_"):
        if t.startswith(prefix):
            return t[len(prefix) :]
    return t


def ed25519_public_key(key: str | bytes | Any) -> Any:  # noqa: ANN401 - a cryptography Ed25519PublicKey
    """An Ed25519 public key for verifying: a ``cryptography`` ``Ed25519PublicKey``, 32 raw bytes, or text
    (``whpk_<base64>``, or bare base64 or base64url of the 32 raw bytes). Raises ``ValueError`` on anything else."""
    ed = _ed25519()
    if isinstance(key, ed.Ed25519PublicKey):
        return key
    if isinstance(key, str):
        try:
            raw = from_base64(_key_text(key))
        except ValueError as e:
            raise ValueError("the Ed25519 public key is not base64") from e
    elif isinstance(key, bytes):
        raw = key
    else:
        raise ValueError("expected an Ed25519 public key")
    if len(raw) != 32:
        raise ValueError(f"an Ed25519 public key is 32 bytes, got {len(raw)}")
    return ed.Ed25519PublicKey.from_public_bytes(raw)


def ed25519_public_key_text(key: Any) -> str:  # noqa: ANN401 - a cryptography Ed25519PublicKey
    """``whpk_<base64>`` text for an Ed25519 public key (what Console prints and ``?k=`` carries, URL-encoded)."""
    from cryptography.hazmat.primitives import serialization

    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "whpk_" + base64.b64encode(raw).decode()


def sign_ed25519_webhook(private_key: Any, msg_id: str, timestamp_s: int, payload: str) -> str:  # noqa: ANN401
    """``v1a,<base64 Ed25519 signature over "{id}.{timestamp}.{payload}">`` (Standard Webhooks asymmetric)."""
    sig: bytes = private_key.sign(f"{msg_id}.{timestamp_s}.{payload}".encode())
    return "v1a," + base64.b64encode(sig).decode()


def ed25519_webhook_headers(private_key: Any, msg_id: str, timestamp_s: int, payload: str) -> dict[str, str]:  # noqa: ANN401
    """Headers for an Ed25519-signed Standard Webhooks message."""
    return {
        "webhook-id": msg_id,
        "webhook-timestamp": str(timestamp_s),
        "webhook-signature": sign_ed25519_webhook(private_key, msg_id, timestamp_s, payload),
    }


def verify_ed25519_webhook(
    public_key: Any,  # noqa: ANN401 - a cryptography Ed25519PublicKey
    headers: Mapping[str, str],
    payload: str,
    now_ms: float,
    tolerance_s: float = DEFAULT_TOLERANCE_S,
) -> SignatureCheck:
    """Verify Ed25519 (``v1a,``) Standard Webhooks headers over the raw payload: timestamp inside the window, then
    any ``v1a,`` signature in the space-separated list verifying under ``public_key``. HMAC (``v1,``) entries never
    count."""
    msg_id = _header(headers, "webhook-id")
    ts = _header(headers, "webhook-timestamp")
    sig = _header(headers, "webhook-signature")
    if not msg_id or not ts or not sig:
        return SignatureCheck(
            False, "hitl.signature_missing", "missing webhook-id, webhook-timestamp or webhook-signature"
        )
    if not _TIMESTAMP.fullmatch(ts):
        return SignatureCheck(False, "hitl.signature_invalid", "webhook-timestamp is not a number")
    if _stale(now_ms, ts, tolerance_s):
        return SignatureCheck(False, "hitl.signature_stale", "webhook-timestamp is outside the tolerance window")
    data = f"{msg_id}.{ts}.{payload}".encode()
    for candidate in sig.split(" "):
        if not candidate.startswith("v1a,"):
            continue
        try:
            raw = from_base64(candidate[4:])
        except ValueError:
            continue
        if len(raw) != 64:
            continue
        try:
            public_key.verify(raw, data)
        except Exception:  # noqa: S112 - a malformed or wrong signature is a mismatch
            continue
        return _OK
    return SignatureCheck(False, "hitl.signature_invalid", "no v1a webhook-signature verifies")


# ---------------------------------------------------------------- Slack request signing


def status_request_payload(approval_id: str) -> str:
    """What a status read signs instead of a body: ``GET approvals/<approval_id>``. Binding the approval
    id means a captured signature cannot read another approval."""
    return f"GET approvals/{approval_id}"


def sign_slack(signing_secret: str, timestamp_s: int | str, body: str) -> str:
    """Slack v0: ``v0=`` + hex HMAC-SHA256 over ``v0:{timestamp}:{raw_body}``."""
    return "v0=" + hmac_sha256(signing_secret, f"v0:{timestamp_s}:{body}").hex()


def verify_slack(
    signing_secret: str,
    headers: Mapping[str, str],
    body: str,
    now_ms: float,
    tolerance_s: float = DEFAULT_TOLERANCE_S,
) -> SignatureCheck:
    """Verify ``x-slack-signature`` and ``x-slack-request-timestamp`` (5 minute window, constant-time compare)."""
    ts = _header(headers, "x-slack-request-timestamp")
    sig = _header(headers, "x-slack-signature")
    if not ts or not sig:
        return SignatureCheck(False, "hitl.signature_missing", "missing Slack signature headers")
    if not _TIMESTAMP.fullmatch(ts):
        return SignatureCheck(False, "hitl.signature_invalid", "bad Slack timestamp")
    if _stale(now_ms, ts, tolerance_s):
        return SignatureCheck(False, "hitl.signature_stale", "Slack timestamp is outside the 5 minute window")
    if timing_safe_equal(sig, sign_slack(signing_secret, ts, body)):
        return _OK
    return SignatureCheck(False, "hitl.signature_invalid", "Slack signature does not match")


# ---------------------------------------------------------------- link tokens


class LinkClaims(TypedDict):
    """What a signed approval link binds. ``exp`` is epoch seconds."""

    apr: str
    """Approval id."""
    approver: str
    """Approver (requirement) name the link was issued for."""
    digest: str
    """The action digest the link holder answers for."""
    sub: str
    """Identity of the person the link was sent to."""
    exp: int
    jti: str
    """Unique token id; doubles as the review id, so a token answers once."""
    ans: NotRequired[Literal["approve", "deny"]]
    """When set, the link can only give this answer."""


@dataclass(frozen=True, slots=True)
class LinkCheck:
    ok: bool
    claims: LinkClaims | None = None
    code: str | None = None
    reason: str | None = None


def sign_link_token(secret: str, claims: LinkClaims) -> str:
    """``<base64url(JCS(claims))>.<base64url(HMAC-SHA256(secret, "viewport-hitl-link." + payload))>``."""
    payload = b64url(jcs(claims).encode())
    return f"{payload}.{b64url(hmac_sha256(secret, _LINK_PREFIX + payload))}"


def verify_link_token(secret: str, token: str, now_ms: float) -> LinkCheck:
    """Verify signature (constant time) and expiry. Single use is enforced by the gate (the review id)."""
    dot = token.find(".")
    if dot <= 0 or dot != token.rfind("."):
        return LinkCheck(False, code="hitl.signature_invalid", reason="malformed token")
    payload = token[:dot]
    expected = b64url(hmac_sha256(secret, _LINK_PREFIX + payload))
    if not timing_safe_equal(token[dot + 1 :], expected):
        return LinkCheck(False, code="hitl.signature_invalid", reason="token signature does not match")
    try:
        raw: object = json.loads(from_base64(payload).decode())
    except (ValueError, UnicodeDecodeError):
        return LinkCheck(False, code="hitl.signature_invalid", reason="token payload is not JSON")
    if not isinstance(raw, dict):
        return LinkCheck(False, code="hitl.signature_invalid", reason="token claims are incomplete")
    claims: dict[str, Any] = raw  # pyright: ignore[reportUnknownVariableType]
    exp = claims.get("exp")
    if not all(isinstance(claims.get(f), str) for f in ("apr", "approver", "digest", "sub", "jti")) or (
        not isinstance(exp, int | float) or isinstance(exp, bool)
    ):
        return LinkCheck(False, code="hitl.signature_invalid", reason="token claims are incomplete")
    if now_ms / 1000 >= exp:
        return LinkCheck(False, code="hitl.link_expired", reason="token expired")
    return LinkCheck(True, claims=claims)  # type: ignore[arg-type]


__all__ = [
    "DEFAULT_TOLERANCE_S",
    "LinkCheck",
    "LinkClaims",
    "SignatureCheck",
    "b64url",
    "ed25519_public_key",
    "ed25519_public_key_text",
    "ed25519_webhook_headers",
    "from_base64",
    "hmac_sha256",
    "sign_ed25519_webhook",
    "sign_link_token",
    "sign_slack",
    "sign_standard_webhook",
    "standard_webhook_headers",
    "status_request_payload",
    "timing_safe_equal",
    "verify_ed25519_webhook",
    "verify_link_token",
    "verify_slack",
    "verify_standard_webhook",
    "webhook_secret_bytes",
]
