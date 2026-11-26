"""Default secret redaction (DESIGN 10.10, reviews M3 and N4): what the gate stores and shows when no ``redact`` hook
is given. Digests always cover the unredacted args; this only changes what is persisted and delivered.

Masking must never hide an attacker-chosen value from the approver, so values are masked only when the WHOLE string is
a credential token (anchored, no free text), and a masked value shows a short digest so different values stay
distinguishable: ``[redacted sha256:<first 12 hex>]``."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Final, cast

from viewportai.core import jcs


def REDACTED(value: str) -> str:
    """The mask for one value: ``[redacted sha256:<first 12 hex of sha256 of the value>]``."""
    return f"[redacted sha256:{hashlib.sha256(value.encode('utf-8')).hexdigest()[:12]}]"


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


def _secret_key(k: object) -> bool:
    if not isinstance(k, str):
        return False
    n = k.lower().replace("-", "_")
    return n in _KEYS or any(n.endswith(s) and len(n) > len(s) for s in SECRET_KEY_SUFFIXES)


def _mask_value(v: Any) -> Any:  # noqa: ANN401 - args are any JSON
    if v is None:
        return v
    if isinstance(v, str):
        return REDACTED(v)
    try:
        return REDACTED(jcs(v))
    except Exception:
        return REDACTED(str(v))


def _mask_string(s: str) -> str:
    if any(t.fullmatch(s) for t in _TOKENS):
        return REDACTED(s)
    url = _USERINFO_URL.fullmatch(s)
    if url is not None:
        return f"{url.group(1)}{REDACTED(url.group(2))}{url.group(3)}"
    return s


def redact_secrets(args: Any, action: object = None) -> Any:  # noqa: ANN401 - args are any JSON
    """Mask secrets by key and by whole-string value, recursively. Returns a new value; the input is not changed."""
    if isinstance(args, str):
        return _mask_string(args)
    if isinstance(args, list | tuple):
        return [redact_secrets(v) for v in cast("list[Any]", args)]
    if isinstance(args, dict):
        return {
            k: _mask_value(v) if _secret_key(k) else redact_secrets(v)
            for k, v in cast("dict[Any, Any]", args).items()  # type: ignore[redundant-cast]
        }
    return args


__all__ = ["REDACTED", "SECRET_KEYS", "SECRET_KEY_SUFFIXES", "redact_secrets"]
