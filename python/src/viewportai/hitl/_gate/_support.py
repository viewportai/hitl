"""Shared types, options and helpers of the gate package."""

from __future__ import annotations

import base64
import contextvars
import inspect
import json
import logging
import re
from collections.abc import Awaitable, Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Final, Literal, ParamSpec, TypeAlias, TypeVar

from viewportai.core import (
    Clock,
    CompiledMatcher,
    SpecError,
    Tool,
    ViewportError,
    compile_matcher,
    decode_redact_key,
    join_path,
)

from .._errors import HitlError
from .._otel import NOOP, SpanLike
from .._types import (
    Action,
    Approval,
    HeldReservation,
    ReviewInput,
)
from ..channel import (
    InboundResponse,
)
from ..invariants import (
    DEFAULT_HISTORY_MAX_ENTRIES,
)
from ..policy import Policy, PolicyInput
from ..policy._masked import Masked, failure_line

if TYPE_CHECKING:
    from .._digest import FrozenArgs
    from .._scope import FakeScope
    from ..approval import (
        ApprovalRequest,
    )
    from ..approvers import ApproverContext, Deferred
    from ..receipts import ReceiptLog
    from ..store import (
        HitlStore,
    )
    from ._facade import Gate


P = ParamSpec("P")
R = TypeVar("R")

Scorer: TypeAlias = Callable[[Action], "int | float | Awaitable[int | float]"]
"""A named risk scorer: ``(action) -> 0..100``, sync or async. Errors and timeouts score 100."""

IdentityResolver: TypeAlias = "Callable[[str], str | Awaitable[str | None] | None] | Mapping[str, str]"
"""Maps a principal (``slack:U01ABC``, ``user:42``) to a canonical person id, for the self-approval check."""

GateMode: TypeAlias = Literal["wait", "suspend"]

DEFAULT_TIMEOUT: Final = "1h"
DEFAULT_RESERVATION_TTL: Final = "15m"
MAX_CAS_RETRIES: Final = 16

LOG = logging.getLogger("viewportai.hitl")

BACKGROUND: contextvars.ContextVar[Callable[[Coroutine[Any, Any, None]], Callable[[], object]] | None] = (
    contextvars.ContextVar("viewport_hitl_background", default=None)
)
"""Set inside ``gate.sync`` calls: background work goes to the SyncGate's long-lived loop, not the call's own loop
(which closes when the call returns)."""


@dataclass(frozen=True, slots=True)
class ApproverRef:
    """The approver a host reviewer is asked about: its name and what YAML declared."""

    name: str
    permission: str | None = None
    members: tuple[str, ...] | None = None


Reviewer: TypeAlias = "Callable[[ApproverRef, str, Approval], bool | Awaitable[bool]]"
"""``(approver, identity, approval) -> bool``: may ``identity`` answer for ``approver`` on this approval?"""


@dataclass(frozen=True, slots=True)
class InvariantOptions:
    """Invariant enforcement: history bounds and whether the gate's own outcomes satisfy approval selectors."""

    max_entries: int = DEFAULT_HISTORY_MAX_ENTRIES
    """Events kept per scope; the oldest are dropped."""
    retention: str | None = None
    """Drop history older than this Duration (``30d``). Default: keep by count only."""
    own_approvals: bool = True
    """A policy allow counts as this call's ``allowed`` approval outcome, and a consumed approval as ``approved``."""


@dataclass(frozen=True, slots=True)
class HookRetry:
    """Retries for ``on_decided`` hooks that raise: ``attempts`` in all (the first call included), waiting
    ``backoff`` (a Duration) and doubling, capped at 5m, on the gate's clock. Then ``hitl.hook_failed``."""

    attempts: int = 5
    backoff: str = "1s"


@dataclass(frozen=True, slots=True)
class PolicyInfo:
    digest: str
    files: tuple[str, ...]
    rules: int


PolicyResolver: TypeAlias = Callable[[str | None], "PolicyInput | Awaitable[PolicyInput]"]
"""Resolves the policy for one tenant (``None``: an action without a tenant), sync or async. Returns a ``Policy``, a
path or list of paths, or an inline document. Parsed policies are cached by content (a ``Policy``'s digest, a
document's JCS digest, a path), never by tenant. A resolver that raises, times out or returns something invalid
denies that tenant's actions with ``hitl.policy_unavailable``."""

NO_POLICY = Policy.from_object({"default": "deny"})
SCOPE_KIND: Final = re.compile(r"(thread|session|actor|tenant):")
MASK_PROBE_KEY: Final = "viewport-hitl-redaction-probe-00000000000"
"""A throwaway redaction key: masking analysis only compares which values the redaction changes."""
"""Placeholder for calls that never evaluate (a resolver gate before resolution): denies everything."""


@dataclass(frozen=True, slots=True)
class Env:
    store: HitlStore
    clock: Clock
    receipts: ReceiptLog | None
    fake: FakeScope | None
    policy: Policy = NO_POLICY
    """The policy in force for this call: the gate's, or the one resolved for ``tenant``."""
    resolved: bool = False
    """True when ``policy`` was resolved for ``tenant`` (a gate with ``policy_resolver``)."""
    tenant: str | None = None


def decode_master_key(k: bytes | str) -> bytes:
    """A redaction master key, decoded and checked by core (``decode_redact_key``: ``hex:`` / canonical ``base64:`` /
    UTF-8, at least 32 bytes with 16 distinct byte values). Bytes are checked by the same rules. Invalid keys are
    ``hitl.config_invalid``, carrying core's reason and error as the cause."""
    try:
        return decode_redact_key(k if isinstance(k, str) else "base64:" + base64.b64encode(k).decode("ascii"))
    except ViewportError as e:
        raise HitlError(
            "hitl.config_invalid",
            f"The redaction key is invalid ({e.message}): use a generated key (openssl rand -hex 32, then "
            "VIEWPORT_REDACT_KEY=hex:<that>)",
        ) from e


def about_call(tool: str, call_id: str | None, scopes: Sequence[str] = ()) -> dict[str, Any]:
    return {"tool": tool, **({"call_id": call_id} if call_id is not None else {}), "scopes": list(scopes)}


@dataclass(frozen=True, slots=True)
class Reserved:
    ids: tuple[str, ...]
    held: tuple[HeldReservation, ...]


class IdentityUnavailable(Exception):
    """An identities resolver failed: the review is rejected (``hitl.identity_unavailable``)."""


class PolicyUnavailable(Exception):
    """The policy resolver failed for a tenant: that tenant's actions are denied (``hitl.policy_unavailable``)."""

    def __init__(self, tenant: str | None, cause: BaseException) -> None:
        super().__init__(f"The policy for tenant {'(none)' if tenant is None else json.dumps(tenant)} is unavailable")
        self.tenant = tenant
        self.cause = cause


@dataclass(frozen=True, slots=True)
class Frozen:
    action: Action
    args: FrozenArgs
    digest: str
    nonce: str | None
    bound_paths: tuple[str, ...]


class StoreFailure(Exception):
    pass


class ReceiptFailure(Exception):
    pass


def error_type_of(e: BaseException) -> str:
    return e.code if isinstance(e, ViewportError) else type(e).__name__


async def maybe_await(v: object) -> object:
    return await v if inspect.isawaitable(v) else v


@dataclass(frozen=True, slots=True)
class GatedMark:
    gate: Gate
    tool: Tool[Any]


GATED_MARK: Final = "__viewport_hitl_gated__"


def gated_by(obj: object) -> GatedMark | None:
    """If ``obj`` is gated, the gate and the original (ungated) tool. Adapters unwrap so a call is never gated twice."""
    mark = getattr(obj, GATED_MARK, None)
    return mark if isinstance(mark, GatedMark) else None


@dataclass(slots=True)
class Opts:
    wait: bool
    key: str | None
    adapter: str | None
    scope: str | None
    consume: bool
    resume: dict[str, Any] | None
    trace: dict[str, Any] | None
    input_schema: Mapping[str, Any] | None
    secrets_schema: Mapping[str, Any] | None = None
    """A schema used only to find declared secrets for masking (adapters pass the framework's), never to validate."""
    create: bool = True
    execution_key: str | None = None
    explicit_key: bool = False
    """The host passed ``execution_key`` (a durable identity): re-entrant. Keys the gate derives are leased."""
    bind_execution_key: str | None = None
    """Bind the approval this call creates to one execution key (stored as ``bound_execution_key``)."""
    key_from_call_id: bool = False
    callid_passed: bool = False
    """The caller passed a ``callid:`` key itself: refused, only the gate derives those."""
    """``execution_key="call_id"``: the action's call id is the execution key, and the approval is bound to it."""
    tool_call_id: str | None = None
    """The caller's tool call id (never the ambient span): the guarded event id for ``same: $.call_id``."""
    span: SpanLike = NOOP
    limit_tries: int = 0


@dataclass(frozen=True, slots=True)
class FakeApprover:
    name: str
    fake: FakeScope
    kind: Literal["human", "code"] = "code"

    async def review(self, request: ApprovalRequest, ctx: ApproverContext) -> ReviewInput | Deferred:
        return await self.fake.answer_request(request, ctx)


def json_response(status: int, body: object) -> InboundResponse:
    import json

    return InboundResponse(status, json.dumps(body), {"content-type": "application/json"})


_schema_cache: dict[str, CompiledMatcher | None] = {}


def validate_args(schema: Mapping[str, Any], args: object, masked: Masked | None = None) -> str | None:
    """Validate args against a tool's JSON Schema with core's ``json_schema`` matcher. Returns the problem, one line
    per failure with paths over the action (``args.card``); lines about masked values are rebuilt without the value."""
    import json

    key = json.dumps(schema, sort_keys=True, default=str)
    if key not in _schema_cache:
        try:
            _schema_cache[key] = compile_matcher({"json_schema": dict(schema)}, parse_json_strings=False)
        except SpecError:
            _schema_cache[key] = None
    m = _schema_cache[key]
    if m is None:
        return None
    r = m.match(args)
    if r.status == "pass":
        return None
    if not r.failures:
        return r.message
    return "\n".join(failure_line(replace(f, path=join_path("args", f.path)), masked) for f in r.failures)


KEY_SEP: Final = "\u001f"
"""Execution keys are tenant-scoped: two tenants may use the same key. A tenant's key is stored as
``<key>\u001f<tenant>`` (U+001F cannot appear in a caller's key); callers always see and pass the plain key."""


def stored_key(key: str, tenant: str | None) -> str:
    return key if tenant is None else f"{key}{KEY_SEP}{tenant}"


def caller_key(stored: str) -> str:
    return stored.split(KEY_SEP, 1)[0]


def bad_key(key: str) -> bool:
    return KEY_SEP in key


def is_callid_key(key: str) -> bool:
    """A key derived from a call id (``callid:...``, from ``execution_key="call_id"``): always leased, never passed
    by a caller. Judged on the caller-visible part, not the tenant-scoped stored form."""
    return caller_key(key).startswith("callid:")
