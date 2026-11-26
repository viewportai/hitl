"""Freezing args and the digests approvals bind to (DESIGN 2.1). JCS (RFC 8785) via core, so any implementation in
any language can recompute them."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, cast

from viewportai.core import ViewportError, jcs, jcs_digest, query_path

from ._errors import HitlError

if TYPE_CHECKING:
    from collections.abc import Sequence

    from ._types import Action


@dataclass(frozen=True, slots=True)
class FrozenArgs:
    """Args as frozen at the moment the action was built: JCS text, its digest, and a parsed copy."""

    text: str
    digest: str
    secret_paths: tuple[str, ...] = ()
    """JSONPaths (over the Action document, ``$.args...``) of values that arrived as ``SecretStr``: revealed for the
    digest, so approvals bind the real value, and always masked when shown (review H6-3)."""

    @property
    def args(self) -> Any:  # noqa: ANN401 - args are any JSON
        """A fresh copy every time: nothing a caller does to it can reach the gate's copy."""
        return json.loads(self.text)


_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
MAX_SAFE_INTEGER: Final = 2**53 - 1
"""Integers past this are not exact in IEEE 754 doubles (JavaScript numbers, RFC 8785): ``2**53 + 1`` would freeze
to the same text as ``2**53``, so an approval for one would run the other."""


def _check_integers(v: object, path: str) -> None:
    if isinstance(v, bool):
        return
    if isinstance(v, int):
        if abs(v) > MAX_SAFE_INTEGER:
            raise HitlError("hitl.invalid_args", f"{path or 'args'}: integer {v} is beyond +/-(2**53 - 1)")
    elif isinstance(v, dict):
        for k, x in cast("dict[str, object]", v).items():
            _check_integers(x, f"{path}.{k}" if path else str(k))
    elif isinstance(v, list | tuple):
        for i, x in enumerate(cast("list[object]", v)):
            _check_integers(x, f"{path}[{i}]")


def _reveal(v: object, path: str, secrets: list[str]) -> object:
    """Pydantic ``SecretStr`` values become their real text (recorded in ``secrets``), so the digest covers what will
    execute; a masked ``**********`` would let any value redeem the approval (review H6-3). ``SecretBytes`` and other
    values JSON cannot represent are left for JCS to refuse."""
    get = getattr(v, "get_secret_value", None)
    if callable(get) and type(v).__name__ in ("SecretStr", "SecretBytes"):
        secrets.append(path)
        return get()
    if isinstance(v, dict):
        return {k: _reveal(x, f"{path}{_member(k)}", secrets) for k, x in cast("dict[Any, object]", v).items()}
    if isinstance(v, list | tuple):
        return [_reveal(x, f"{path}[{i}]", secrets) for i, x in enumerate(cast("list[object]", v))]
    return v


def _member(k: object) -> str:
    s = str(k)
    return f".{s}" if _NAME.fullmatch(s) else f"[{json.dumps(s)}]"


def freeze_args(args: object) -> FrozenArgs:
    """Freeze args: canonical JSON (RFC 8785) and its digest. ``SecretStr`` values are revealed first (and their
    paths kept for masking). Raises ``HitlError("hitl.invalid_args")`` for values JSON cannot represent (never a lossy
    coercion) and for integers beyond +/-(2**53 - 1)."""
    secrets: list[str] = []
    plain = _reveal({} if args is None else args, "$.args", secrets)
    _check_integers(plain, "")
    try:
        text = jcs(plain)
    except ViewportError as e:
        raise HitlError("hitl.invalid_args", f"args are not JSON: {e.message}") from e
    return FrozenArgs(text=text, digest=jcs_digest(json.loads(text)), secret_paths=tuple(secrets))


def bound_context(action: Action, bound_paths: Sequence[str]) -> dict[str, Any]:
    """The projection of ``context`` and ``actor`` onto the paths the policy reads."""
    root: dict[str, Any] = {}
    if action.context is not None:
        root["context"] = action.context
    if action.actor is not None:
        root["actor"] = action.actor.to_json()
    out: dict[str, Any] = {}
    for p in bound_paths:
        nodes = query_path(root, f"$.{p}")
        if len(nodes) == 1:
            out[p] = nodes[0]
    return out


def action_digest(action: Action, args_digest: str, bound_paths: Sequence[str], nonce: str | None = None) -> str:
    """What approvals bind to: tool, args digest, actor id, resource, tenant, call id (or a nonce), and the context
    the policy reads. A staging approval never matches a production action."""
    doc: dict[str, Any] = {
        "tool": action.tool,
        "args_digest": args_digest,
        "bound": bound_context(action, bound_paths),
    }
    if action.actor is not None:
        doc["actor_id"] = action.actor.id
    if action.resource is not None:
        doc["resource"] = action.resource
    if action.tenant is not None:
        doc["tenant"] = action.tenant
    if action.call_id is not None:
        doc["call_id"] = action.call_id
    elif nonce is not None:
        doc["nonce"] = nonce
    return jcs_digest(doc)


def match_digest(action: Action, args_digest: str, bound_paths: Sequence[str]) -> str:
    """The digest an ``exact`` grant binds: like ``action_digest`` without the call id or nonce."""
    return action_digest(action.model_copy(update={"call_id": None}), args_digest, bound_paths)


def short_digest(digest: str) -> str:
    """The first 12 hex characters, for humans."""
    return digest.removeprefix("sha256:")[:12]


__all__ = ["FrozenArgs", "action_digest", "bound_context", "freeze_args", "match_digest", "short_digest"]
