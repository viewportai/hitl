"""Default secret redaction: what the gate stores and shows when no ``redact`` hook
is given. Digests always cover the unredacted args; this only changes what is persisted and delivered.

Masking must never hide an attacker-chosen value from the approver, so values are masked only when the WHOLE string is
a credential token (anchored, no free text). A masked value shows a keyed marker,
``[redacted hmac:<first 12 hex of HMAC-SHA256(key, value)>]``: approvers can tell values apart, and without the key
nobody can brute-force low-entropy secrets (PINs, short passwords) from it."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any, Final, Literal, cast

from viewportai.core import derive_redact_key, redaction_marker


def _key_bytes(key: bytes | str) -> bytes:
    return key.encode("utf-8") if isinstance(key, str) else key


def hmac_sha256_hex(key: bytes | str, message: str) -> str:
    """HMAC-SHA256 (RFC 2104) of ``message`` (UTF-8), hex."""
    return hmac.new(_key_bytes(key), message.encode("utf-8"), hashlib.sha256).hexdigest()


SECRET_KEYS: Final[tuple[str, ...]] = (
    "session_token",
    "security_token",
    "secret_key",
    "signing_key",
    "encryption_key",
    "master_key",
    "private_key_pem",
    "password",
    "passwd",
    "passphrase",
    "pin",
    "passcode",
    "otp",
    "cvv",
    "cvc",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "x_api_key",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "x_auth_token",
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "private_key",
    "aws_secret_access_key",
    "db_password",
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
        r"github[_]pat_[A-Za-z0-9_]{40,}",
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
_SHAPE_FORBIDDEN: Final = re.compile(r"[$`;|&<>(){}\\'\"]")
_SHAPE_CONTROL: Final = re.compile(r"[\u0000-\u001f\u007f-\u009f]")
_SHAPE_SCHEME: Final = re.compile(r"^(?:Bearer|Basic|Token) (?=\S)")


def secret_shaped(v: object) -> bool:
    """Heuristic masking hides only a value shaped like a secret: a string of 1-512 code points, no control
    characters, none of ``$ ` ; | & < > ( ) { } \\ ' "``, and no whitespace except one space after a leading
    ``Bearer``, ``Basic`` or ``Token``. Anything else under a secret-looking key is shown, so an agent cannot hide a
    command or instructions from the approver by naming its field ``password``. Declared secrets mask any value."""
    if not isinstance(v, str) or not 1 <= len(v) <= 512 or _SHAPE_CONTROL.search(v) or _SHAPE_FORBIDDEN.search(v):
        return False
    body = _SHAPE_SCHEME.sub("", v, count=1)
    return bool(body) and not _WHITESPACE.search(body)


_CAMEL: Final = re.compile(r"([a-z0-9])([A-Z])")
_ACRONYM: Final = re.compile(r"([A-Z]+)([A-Z][a-z])")
_NON_ALNUM: Final = re.compile(r"[^a-z0-9]+")
_ENV: Final = re.compile(r"([^\s=]+)=(.*)", re.DOTALL)


def normalize_key(k: str) -> str:
    """Key normalization: split camelCase and PascalCase (``accessToken`` -> ``access_token``, ``APIKey`` ->
    ``api_key``), lowercase, map every run of non-alphanumerics to one ``_``, trim ``_``."""
    s = _CAMEL.sub(r"\1_\2", k)
    s = _ACRONYM.sub(r"\1_\2", s)
    return _NON_ALNUM.sub("_", s.lower()).strip("_")


def _key_kind(k: object, declared: frozenset[str] | None) -> Literal["exact", "shaped", "none"]:
    """How a key is treated: ``exact`` (an exact secret key, or a suffix key the tool's schema declares) masks any
    scalar; ``shaped`` (a suffix key in a free-form map or not declared) masks only a secret-shaped string; ``none``."""
    if not isinstance(k, str):
        return "none"
    n = normalize_key(k)
    if n in _KEYS:
        return "exact"
    if not any(n.endswith(s) and len(n) > len(s) for s in SECRET_KEY_SUFFIXES):
        return "none"
    return "exact" if declared is not None and k in declared else "shaped"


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
    the gate passes its redaction key). With ``input_schema``, key suffixes match only keys it declares. Returns
    a new value; the input is not changed."""
    k = _key_bytes(key)
    declared = frozenset(declared_keys(input_schema)) if input_schema is not None else None

    def mark(v: str) -> str:
        return redaction_marker(v, k)

    # Heuristic masking (secret-looking keys) hides only a secret-shaped string; everything else under such a key is
    # shown, or walked when it is an object or array. Declared secrets (schema or policy) are masked elsewhere, always.
    def mask_shaped(v: Any) -> Any:  # noqa: ANN401 - args are any JSON
        return mark(v) if secret_shaped(v) else walk(v)

    def masked(kk: object, x: Any) -> Any:  # noqa: ANN401 - args are any JSON
        kind = _key_kind(kk, declared)
        return mask_shaped(x) if kind != "none" else walk(x)

    def mask_string(s: str) -> str:
        if any(t.fullmatch(s) for t in _TOKENS):
            return mark(s)
        url = _USERINFO_URL.fullmatch(s)
        if url is not None:
            return f"{url.group(1)}{mark(url.group(2))}{url.group(3)}"
        return s

    def env_string(s: str) -> str | None:
        """``NAME=value`` with a secret NAME masks the value (exact names any value; suffix names a secret-shaped
        value)."""
        m = _ENV.fullmatch(s)
        if m is None:
            return None
        value = m.group(2)
        if _key_kind(m.group(1), declared) != "none" and secret_shaped(value):
            return f"{m.group(1)}={mark(value)}"
        return None

    def walk(v: Any) -> Any:  # noqa: ANN401 - args are any JSON
        if isinstance(v, str):
            t = mask_string(v)
            if t != v:
                return t
            env = env_string(v)
            return env if env is not None else v
        if isinstance(v, list | tuple):
            items: list[Any] = list(cast("list[Any]", v))
            # A [name, value] pair with a secret name.
            if len(items) == 2 and isinstance(items[0], str) and _key_kind(items[0], declared) != "none":
                return [items[0], masked(items[0], items[1])]
            return [walk(x) for x in items]
        if isinstance(v, dict):
            o = cast("dict[Any, Any]", v)  # type: ignore[redundant-cast]
            # { name | key, value } records (HAR headers, k8s env) with a secret name.
            named = (
                o.get("name")
                if isinstance(o.get("name"), str)
                else o.get("key")
                if isinstance(o.get("key"), str)
                else None
            )
            if isinstance(named, str) and "value" in o and _key_kind(named, declared) != "none":
                return {kk: masked(named, x) if kk == "value" else walk(x) for kk, x in o.items()}
            return {
                kk: masked(kk, x)
                for kk, x in cast("dict[Any, Any]", v).items()  # type: ignore[redundant-cast]
            }
        return v

    return walk(args)


__all__ = [
    "SECRET_KEYS",
    "SECRET_KEY_SUFFIXES",
    "declared_keys",
    "derive_redact_key",
    "hmac_sha256_hex",
    "normalize_key",
    "redact_secrets",
    "redaction_marker",
]
