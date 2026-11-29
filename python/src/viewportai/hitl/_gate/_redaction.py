"""Redaction: how the default redactor gets its key, per-tenant keys and rotation, the masking of stored and shown
args, and masked paths."""

from __future__ import annotations

import base64
import math
import os
import re
import secrets
import time
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any, Final, Literal, cast

from viewportai.core import (
    ViewportError,
)

from .._digest import freeze_args
from .._errors import HitlError
from ..policy._masked import Masked, masked_paths
from ..redact import derive_redact_key, redact_secrets, redaction_marker
from ..redact_declared import mask_declared

if TYPE_CHECKING:
    from collections.abc import Callable

    from .._types import (
        Action,
    )
    from ._context import GateContext
from ._support import (
    MASK_PROBE_KEY,
    Env,
    Opts,
    decode_master_key,
)


class Redaction:
    """Redaction keys and the masking of args for one gate."""

    def __init__(
        self,
        c: GateContext,
        *,
        redact: Callable[[Any, Action], Any] | Literal[False] | None,
        redact_key: bytes | str | None,
    ) -> None:
        self._c = c
        # Secrets are masked by default; ``redact=False`` opts out and a function replaces the default.
        self._redact: Callable[[Any, Action], Any] | None = None if redact is False else redact
        self._redact_default = redact is None
        self._redact_key_option = redact_key
        self._redact_keys: dict[str, tuple[bytes, float]] = {}
        self._master_key: bytes | None = None
        self._warned_legacy_key = False
        self._process_redact_key: bytes | None = None
        self._redact_mode = self._decide_redact_mode()

    @staticmethod
    def _schemas_of(opts: Opts | None) -> list[Mapping[str, Any]]:
        """The schemas declared secrets come from: ``input_schema`` and the adapter's ``secrets_schema``."""
        if opts is None:
            return []
        return [x for x in (opts.input_schema, opts.secrets_schema) if x is not None]

    def masked(self, env: Env, action: Action, opts: Opts | None, secret_paths: Sequence[str] = ()) -> Masked | None:
        """Which paths of this action the redaction masks (declared secrets, policy ``secrets:``, ``SecretStr``,
        the default rules or a custom redactor), found by redacting with a throwaway key and comparing. Reasons never
        print those values."""
        if self._redact is None and not self._redact_default:
            return None
        shown, _ = self.args(
            action, "", MASK_PROBE_KEY, self._schemas_of(opts), [*env.policy.secret_paths(action.tool), *secret_paths]
        )
        return masked_paths(freeze_args(action.args).args, shown)

    def _explicit_redact_key(self) -> bytes | str | None:
        """The master key: option ``redact_key`` > ``VIEWPORT_REDACT_KEY`` > ``VIEWPORT_HITL_REDACT_KEY`` (deprecated
        alias, warned once). Both variables set to different values is ``hitl.config_invalid``."""
        if self._redact_key_option is not None:
            return self._redact_key_option
        shared = os.environ.get("VIEWPORT_REDACT_KEY") or None
        legacy = os.environ.get("VIEWPORT_HITL_REDACT_KEY") or None
        if shared and legacy and shared != legacy:
            raise HitlError(
                "hitl.config_invalid",
                "VIEWPORT_REDACT_KEY and VIEWPORT_HITL_REDACT_KEY are both set and differ: keep VIEWPORT_REDACT_KEY "
                "only",
            )
        if shared:
            return shared
        if legacy and not self._warned_legacy_key:
            self._warned_legacy_key = True
            self._c.logger.warning(
                "VIEWPORT_HITL_REDACT_KEY is deprecated: rename it to VIEWPORT_REDACT_KEY (shared with core)"
            )
        return legacy

    def _decide_redact_mode(self) -> Literal["custom", "master", "store", "process"]:
        """How the default redactor gets its key. An explicit master key (``redact_key`` /
        ``VIEWPORT_REDACT_KEY``) derives a key per tenant with no storage; ``redact_key="store"`` opts into a key
        persisted per tenant in the store (development only: store readers could brute-force masked values); a memory
        store without a key uses a random key per gate. A shared store with no key and no opt-in is a configuration
        error: no silent fallback in production."""
        if not self._redact_default:
            return "custom"
        rk = self._explicit_redact_key()
        if self._redact_key_option is None and rk == "store":
            raise HitlError(
                "hitl.config_invalid",
                'VIEWPORT_REDACT_KEY=store is refused: store mode must be chosen in code (redact_key="store")',
            )
        if rk == "store":
            self._c.logger.warning(
                "redact_key store: set VIEWPORT_REDACT_KEY in production; store readers can brute-force masked values"
            )
            return "store"
        if rk is not None:
            self._master_key = decode_master_key(rk)
            return "master"
        if getattr(self._c.store, "get_secret", None) is not None and self._c.store.name != "memory":
            raise HitlError(
                "hitl.config_invalid",
                f'The default redactor needs a key with a shared store ("{self._c.store.name}"): set '
                'VIEWPORT_REDACT_KEY (from a secret manager) or redact_key, or pass redact_key="store" for '
                "development",
            )
        return "process"

    @staticmethod
    def _tenant_tag(tenant: str | None) -> str:
        """The tenant tag in derived and stored key names: ``t:<tenant>``, or ``none`` without a tenant."""
        return "none" if tenant is None else f"t:{tenant}"

    async def key_for(self, env: Env, tenant: str | None) -> bytes | str:
        """The redaction key for one tenant. Never logged, persisted (except in store mode), sent or recorded."""
        tag = self._tenant_tag(tenant)
        now = time.monotonic()
        cached = self._redact_keys.get(tag)
        if cached is not None and cached[1] > now:
            return cached[0]
        explicit = self._explicit_redact_key()
        # A custom redactor still masks declared secrets: with the explicit key when one is set, else a process key.
        if self._redact_mode == "master" or (
            self._redact_mode == "custom" and explicit is not None and explicit != "store"
        ):
            if self._master_key is None:
                self._master_key = decode_master_key(cast("bytes | str", explicit))
            key = derive_redact_key(self._master_key, tenant)
            self._redact_keys[tag] = (key, math.inf)
            return key
        store = env.store
        get = getattr(store, "get_secret", None)
        put_if_absent = getattr(store, "put_secret_if_absent", None)
        if self._redact_mode == "store" and get is not None and put_if_absent is not None:
            name = f"redact:{tag}"
            got = await get(name)
            if got is None:
                got = await put_if_absent(name, base64.b64encode(secrets.token_bytes(32)).decode("ascii"))
            key = base64.b64decode(cast("str", got))
            # Re-read after a minute so a rotation in another process reaches this one.
            self._redact_keys[tag] = (key, now + 60)
            return key
        if self._process_redact_key is None:
            self._process_redact_key = secrets.token_bytes(32)
        return self._process_redact_key

    async def rotate(self, tenant: str | None = None) -> None:
        if self._redact_mode != "store":
            raise HitlError("hitl.redact_key", 'Only a stored redaction key (redact_key="store") can be rotated here')
        store = self._c.env().store
        put = getattr(store, "put_secret", None)
        if put is None:
            raise HitlError("hitl.redact_key", f'store "{store.name}" keeps no secrets')
        tag = self._tenant_tag(tenant)
        key = secrets.token_bytes(32)
        await put(f"redact:{tag}", base64.b64encode(key).decode("ascii"))
        self._redact_keys[tag] = (key, time.monotonic() + 60)

    def args(
        self,
        action: Action,
        args_digest: str,
        redact_key: bytes | str,
        schemas: Sequence[Mapping[str, Any]] = (),
        secret_paths: Sequence[str] = (),
    ) -> tuple[Any, bool]:
        """The args to store and show, and whether the redact hook changed them (compared by JCS digest)."""
        # ``redact=False`` turns all redaction off explicitly.
        if self._redact is None and not self._redact_default:
            return action.args, False

        def mark(v: str) -> str:
            return redaction_marker(v, redact_key)

        def declared(args: Any) -> Any:  # noqa: ANN401 - args are any JSON
            out = args
            for schema in schemas:
                out = mask_declared(out, mark, input_schema=schema)
            return mask_declared(out, mark, paths=secret_paths)

        heuristic_schema = schemas[0] if len(schemas) == 1 else {"allOf": list(schemas)} if schemas else None
        try:
            # The guarantee first: declared secrets (schema annotations, policy secrets:) are masked in every shape.
            masked = declared(freeze_args(action.args).args)
            args = (
                # A custom function sees the declared masking and cannot undo it: the gate re-applies it after.
                declared(self._redact(masked, action))
                if self._redact is not None
                else redact_secrets(masked, redact_key, input_schema=heuristic_schema)
            )
        except Exception:
            self._c.logger.warning("redact raised; args are withheld", exc_info=True)
            return "[redacted]", True
        try:
            changed = freeze_args(args).digest != args_digest
        except ViewportError:
            changed = True
        return args, changed


_ARGS_PREFIX: Final = re.compile(
    r"^\$(?:\.args(?=$|[.\[])|\['args'\]|\[\"args\"\]|\.\*(?=$|[.\[])|\[\*\])(.*)$", re.DOTALL
)


def arg_paths_of(action_paths: Sequence[str]) -> list[str]:
    """Policy ``secrets:`` paths (JSONPaths over the Action document) as JSONPaths over the args, for core's
    ``call.mask``: ``$.args`` (``$['args']``, ``$["args"]``, ``$.*``, ``$[*]``) plus the rest becomes ``$`` plus the
    rest (only at a segment boundary: ``$.argsx`` is not ``$.args``), ``$..x`` is kept, and paths outside the args
    (``$.context...``) are dropped."""
    out: list[str] = []
    for p in action_paths:
        m = _ARGS_PREFIX.match(p)
        q = "$" + m.group(1) if m else (p if p.startswith("$..") else None)
        if q is not None and q not in out:
            out.append(q)
    return out


def all_arg_paths(args: object) -> list[str]:
    """Every top-level argument as a bracket JSONPath (``$['card']``, ``$[0]``), to mask the whole arguments: masking
    a key masks its whole subtree.

    TODO(core): ``call.mask(["$"])`` masks nothing (core skips the root path). Switch back to ``["$"]`` once core
    masks the root."""
    if isinstance(args, Mapping):
        keys = [str(k) for k in cast("Mapping[object, object]", args)]
        return ["$['" + k.replace("\\", "\\\\").replace("'", "\\'") + "']" for k in keys]
    if isinstance(args, Sequence) and not isinstance(args, (str, bytes, bytearray)):
        return [f"$[{i}]" for i in range(len(cast("Sequence[object]", args)))]
    return []
