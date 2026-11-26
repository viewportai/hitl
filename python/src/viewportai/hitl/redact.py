"""Default secret redaction (DESIGN 10.10, reviews M3, N4, R1): what the gate stores and shows when no ``redact`` hook
is given. Digests always cover the unredacted args; this only changes what is persisted and delivered.

Masking must never hide an attacker-chosen value from the approver, so values are masked only when the WHOLE string is
a credential token (anchored, no free text). A masked value shows a keyed marker,
``[redacted hmac:<first 12 hex of HMAC-SHA256(key, value)>]``: approvers can tell values apart, and without the key
nobody can brute-force low-entropy secrets (PINs, short passwords) from it."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any, Final, cast

from viewportai.core import jcs


def _key_bytes(key: bytes | str) -> bytes:
    return key.encode("utf-8") if isinstance(key, str) else key


def hmac_sha256_hex(key: bytes | str, message: str) -> str:
    """HMAC-SHA256 (RFC 2104) of ``message`` (UTF-8), hex."""
    return hmac.new(_key_bytes(key), message.encode("utf-8"), hashlib.sha256).hexdigest()


def redaction_marker(value: str, key: bytes | str) -> str:
    """The marker for one masked value: ``[redacted hmac:<first 12 hex of HMAC-SHA256(key, value)>]``."""
    return f"[redacted hmac:{hmac_sha256_hex(key, value)[:12]}]"


SECRET_KEYS: Final[tuple[str, ...]] = (
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
    "private_key",
    "client_secret",
    "x_api_key",
    "x_auth_token",
    "auth_token",
    "aws_secret_access_key",
    "db_password",
    "session",
    "set_cookie",
)
"""Keys whose values are masked. Compared case-insensitively, with ``-`` and ``_`` treated alike, exactly; plus any key
ending in one of ``SECRET_KEY_SUFFIXES``. Same lists in both languages (spec/conformance/redact)."""

SECRET_KEY_SUFFIXES: Final[tuple[str, ...]] = ("_password", "_secret", "_token")

_TOKENS: Final = tuple(
    re.compile(p)
    for p in (
        r"(?:Bearer|Basic) [A-Za-z0-9._~+/=-]{8,}",
        r"sk-[A-Za-z0-9_-]{20,}",
        r"sk_(?:live|test)_[A-Za-z0-9]{16,}",
        r"gh[pousr]_[A-Za-z0-9]{30,}",
        r"github_pat_[A-Za-z0-9_]{40,}",
        r"xox[abp]-[A-Za-z0-9-]{10,}",
        r"AKIA[0-9A-Z]{16}",
        r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*-----END [A-Z ]*PRIVATE KEY-----\s*",
    )
)
"""Whole-string credential tokens (matched in full). Free text containing a token-like substring is never masked."""
_USERINFO_URL: Final = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]*:)([^\s@/]+)(@\S*)")
"""A URL with userinfo: only the password part is masked."""
_KEYS: Final = frozenset(SECRET_KEYS)
_WHITESPACE: Final = re.compile(r"\s")


def _secret_key(k: object, declared: frozenset[str] | None) -> bool:
    """Exact names match everywhere; suffixes match only keys the tool's schema declares, when it has one (R5)."""
    if not isinstance(k, str):
        return False
    n = k.lower().replace("-", "_")
    if n in _KEYS:
        return True
    if declared is not None and k not in declared:
        return False
    return any(n.endswith(s) and len(n) > len(s) for s in SECRET_KEY_SUFFIXES)


def declared_keys(schema: object, out: set[str] | None = None) -> set[str]:
    """Every property name a JSON Schema declares, at any depth (``properties`` of objects, arrays and combinators)."""
    keys: set[str] = set() if out is None else out
    if isinstance(schema, list):
        for s in cast("list[object]", schema):
            declared_keys(s, keys)
        return keys
    if isinstance(schema, dict):
        o = cast("dict[str, Any]", schema)
        props = o.get("properties")
        if isinstance(props, dict):
            for k, v in cast("dict[str, Any]", props).items():
                keys.add(k)
                declared_keys(v, keys)
        for k in ("items", "additionalProperties", "anyOf", "oneOf", "allOf", "$defs", "definitions"):
            if k in o and o[k] is not None:
                sub = o[k]
                if k in ("$defs", "definitions") and isinstance(sub, dict):
                    sub = list(cast("dict[str, Any]", sub).values())
                declared_keys(sub, keys)
    return keys


def redact_secrets(args: Any, key: bytes | str, *, input_schema: object = None) -> Any:  # noqa: ANN401 - args are any JSON
    """Mask secrets by key and by whole-string value, recursively, with markers keyed by ``key`` (at least 16 bytes;
    the gate passes its redaction key). With ``input_schema``, key suffixes match only keys it declares (R5). Returns
    a new value; the input is not changed."""
    k = _key_bytes(key)
    declared = frozenset(declared_keys(input_schema)) if input_schema is not None else None

    def mark(v: str) -> str:
        return redaction_marker(v, k)

    # R5: under a secret-looking key, a value is masked only when it looks like a secret: a string with no whitespace
    # of at most 512 characters, or a number or boolean. Free text is shown; nested structures are walked.
    def mask_value(v: Any) -> Any:  # noqa: ANN401 - args are any JSON
        if v is None:
            return v
        if isinstance(v, str):
            return mask_string(v) if _WHITESPACE.search(v) or len(v) > 512 else mark(v)
        if isinstance(v, bool | int | float):
            try:
                return mark(jcs(v))
            except Exception:
                return mark(str(v))
        return walk(v)

    def mask_string(s: str) -> str:
        if any(t.fullmatch(s) for t in _TOKENS):
            return mark(s)
        url = _USERINFO_URL.fullmatch(s)
        if url is not None:
            return f"{url.group(1)}{mark(url.group(2))}{url.group(3)}"
        return s

    def walk(v: Any) -> Any:  # noqa: ANN401 - args are any JSON
        if isinstance(v, str):
            return mask_string(v)
        if isinstance(v, list | tuple):
            return [walk(x) for x in cast("list[Any]", v)]
        if isinstance(v, dict):
            return {
                kk: mask_value(x) if _secret_key(kk, declared) else walk(x)
                for kk, x in cast("dict[Any, Any]", v).items()  # type: ignore[redundant-cast]
            }
        return v

    return walk(args)


__all__ = [
    "SECRET_KEYS",
    "SECRET_KEY_SUFFIXES",
    "declared_keys",
    "hmac_sha256_hex",
    "redact_secrets",
    "redaction_marker",
]
