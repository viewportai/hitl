"""Default secret redaction (DESIGN 10.10, review M3): what the gate stores and shows when no ``redact`` hook is given.
Digests always cover the unredacted args; this only changes what is persisted and delivered."""

from __future__ import annotations

import re
from typing import Any, Final, cast

REDACTED: Final = "[redacted]"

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
)
"""Keys whose values are masked, compared case-insensitively and exactly. Same list in both languages."""

_SECRET_VALUE: Final = re.compile(r"^(?:bearer\s+\S|sk-|sk_live_|ghp_|xox[abp]-)", re.IGNORECASE)
"""String values that look like credentials: bearer tokens and common key prefixes."""
_KEYS: Final = frozenset(SECRET_KEYS)


def redact_secrets(args: Any, action: object = None) -> Any:  # noqa: ANN401 - args are any JSON
    """Mask secrets by key and by value, recursively. Returns a new value; the input is not changed."""
    if isinstance(args, str):
        return REDACTED if _SECRET_VALUE.search(args) else args
    if isinstance(args, list | tuple):
        return [redact_secrets(v) for v in cast("list[Any]", args)]
    if isinstance(args, dict):
        return {
            k: REDACTED if isinstance(k, str) and k.lower() in _KEYS and v is not None else redact_secrets(v)
            for k, v in cast("dict[Any, Any]", args).items()  # type: ignore[redundant-cast]
        }
    return args


__all__ = ["REDACTED", "SECRET_KEYS", "redact_secrets"]
