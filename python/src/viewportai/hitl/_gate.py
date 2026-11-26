"""The Gate (DESIGN 2.3): policy + approvers + channels + store + receipts + clock. Stateless itself: everything that
must survive a restart lives in the store, so any process holding an equivalent gate can answer, resume or sweep.

Every path fails closed. Errors, timeouts, unknown results, store failures and missing approvers all deny.
The twin of ``ts/src/gate.ts``.
"""

from __future__ import annotations

import asyncio
import atexit
import base64
import concurrent.futures
import contextlib
import contextvars
import functools
import inspect
import json
import logging
import math
import os
import re
import secrets
import sys
import threading
import time
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Final, Generic, Literal, ParamSpec, TypeAlias, TypeVar, cast, overload
from urllib.parse import unquote

from viewportai.core import (
    SYSTEM_CLOCK,
    Clock,
    CompiledMatcher,
    IdGenerator,
    SinkLike,
    SpecError,
    SpecIssue,
    Tool,
    ToolCall,
    ToolNext,
    UlidIds,
    ViewportError,
    compile_matcher,
    current_span_id,
    decode_redact_key,
    emit,
    iso_timestamp,
    jcs_digest,
    join_path,
    new_id,
    parse_duration,
    tool_middleware,
    wrap_tool,
)
from viewportai.core import tool as core_tool

from ._authorization import Authorization
from ._clock import ClockTimeout, sleep_on, within
from ._conflict import Conflict
from ._digest import FrozenArgs, action_digest, freeze_args, match_digest
from ._errors import HitlError, PolicyError
from ._events import emit_approval
from ._otel import NOOP, SpanLike, span
from ._scope import FakeRecord, FakeScope, current_fake
from ._sync import run_sync
from ._time import parse_iso
from ._types import (
    Action,
    Actor,
    Approval,
    AuthorizationStatus,
    DecidedVia,
    DecisionRecord,
    Delivery,
    Effect,
    Execution,
    ExecutionAction,
    ExecutionHistory,
    Grant,
    HeldReservation,
    Requirement,
    Review,
    ReviewInput,
    as_action,
    is_terminal,
    requirement_rules,
)
from .approval import (
    ApprovalRequest,
    EditCheck,
    ReviewContext,
    apply_review,
    approval_request,
    assign_reviews,
    expire_if_due,
    grant_from,
    scope_keys,
)
from .approval import cancel as cancel_transition
from .approvers import Approver, ApproverContext, Deferred, approvers_by_name, human
from .channel import (
    Channel,
    Delivers,
    InboundRequest,
    InboundResponse,
    InboundReview,
    Links,
    Prompts,
    Receives,
    Rejected,
    Replies,
    RespondResult,
    Statuses,
    StatusQuery,
    StatusReplies,
    Updates,
    VerifiesStatus,
    status_doc,
)
from .invariants import (
    DEFAULT_HISTORY_MAX_ENTRIES,
    HistoryOptions,
    InvariantFacts,
    append_history_event,
    history_for,
    load_invariant_facts,
    record_approval,
    reserve_invariants,
    scope_id,
)
from .invariants._evaluate import HISTORY_UNAVAILABLE
from .policy import ApproverSpec, Decision, Facts, Policy, PolicyInput, Rule, lint_policy, refusal
from .policy._evaluate import limit_amount, limit_partition, rule_scope_matches
from .policy._masked import Masked, failure_line, masked_paths
from .receipts import ReceiptLog, operator_action_entry
from .redact import derive_redact_key, redact_secrets, redaction_marker
from .redact_declared import mask_declared
from .store import (
    ANY_TENANT,
    ExecutionPut,
    ExecutionSettled,
    GrantQuery,
    HistoryEntry,
    HitlStore,
    MemoryStore,
    ReceiptStore,
    WatchableStore,
)

if TYPE_CHECKING:
    import builtins

    from ._webhooks import WebhookApp
    from .invariants._compiled import InvariantScope
    from .store._types import TenantSelector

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

_log = logging.getLogger("viewportai.hitl")

_BACKGROUND: contextvars.ContextVar[Callable[[Coroutine[Any, Any, None]], Callable[[], object]] | None] = (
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
"""``(approver, identity, approval) -> bool``: may ``identity`` answer for ``approver`` on this approval? (D3)"""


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

_NO_POLICY = Policy.from_object({"default": "deny"})
_SCOPE_KIND: Final = re.compile(r"(thread|session|actor|tenant):")
MASK_PROBE_KEY: Final = "viewport-hitl-redaction-probe-00000000000"
"""A throwaway redaction key: H6-4 only compares which values the redaction changes."""
"""Placeholder for calls that never evaluate (a resolver gate before resolution): denies everything."""


@dataclass(frozen=True, slots=True)
class _Env:
    store: HitlStore
    clock: Clock
    receipts: ReceiptLog | None
    fake: FakeScope | None
    policy: Policy = _NO_POLICY
    """The policy in force for this call: the gate's, or the one resolved for ``tenant``."""
    resolved: bool = False
    """True when ``policy`` was resolved for ``tenant`` (a gate with ``policy_resolver``)."""
    tenant: str | None = None


def _decode_master_key(k: bytes | str) -> bytes:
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


def _about(tool: str, call_id: str | None, scopes: Sequence[str] = ()) -> dict[str, Any]:
    return {"tool": tool, **({"call_id": call_id} if call_id is not None else {}), "scopes": list(scopes)}


@dataclass(frozen=True, slots=True)
class _Reserved:
    ids: tuple[str, ...]
    held: tuple[HeldReservation, ...]


class _IdentityUnavailable(Exception):
    """An identities resolver failed: the review is rejected (``hitl.identity_unavailable``)."""


class _PolicyUnavailable(Exception):
    """The policy resolver failed for a tenant: that tenant's actions are denied (``hitl.policy_unavailable``)."""

    def __init__(self, tenant: str | None, cause: BaseException) -> None:
        super().__init__(f"The policy for tenant {'(none)' if tenant is None else json.dumps(tenant)} is unavailable")
        self.tenant = tenant
        self.cause = cause


@dataclass(frozen=True, slots=True)
class _Frozen:
    action: Action
    args: FrozenArgs
    digest: str
    nonce: str | None
    bound_paths: tuple[str, ...]


class _StoreFailure(Exception):
    pass


class _ReceiptFailure(Exception):
    pass


def _error_type(e: BaseException) -> str:
    return e.code if isinstance(e, ViewportError) else type(e).__name__


async def _maybe(v: object) -> object:
    return await v if inspect.isawaitable(v) else v


@dataclass(frozen=True, slots=True)
class _GatedMark:
    gate: Gate
    tool: Tool[Any]


_MARK: Final = "__viewport_hitl_gated__"


def gated_by(obj: object) -> _GatedMark | None:
    """If ``obj`` is gated, the gate and the original (ungated) tool. Adapters unwrap so a call is never gated twice."""
    mark = getattr(obj, _MARK, None)
    return mark if isinstance(mark, _GatedMark) else None


class Grants:
    """Remembered approvals: ``await gate.grants.revoke(grant_id)``."""

    def __init__(self, gate: Gate) -> None:
        self._gate = gate

    async def revoke(self, grant_id: str) -> bool:
        env = self._gate._env()  # pyright: ignore[reportPrivateUsage]
        return await env.store.revoke_grant(grant_id, iso_timestamp(env.clock.now()))

    async def list(self, action: Action | Mapping[str, Any]) -> builtins.list[Grant]:
        env = self._gate._env()  # pyright: ignore[reportPrivateUsage]
        a = as_action(action)
        return await env.store.find_grants(
            GrantQuery(
                tenant=a.tenant if a.tenant is not None else self._gate._tenant,  # pyright: ignore[reportPrivateUsage]
                scope_keys=scope_keys(a),
                tool=a.tool,
                now_iso=iso_timestamp(env.clock.now()),
            )
        )


class Gate:
    """Puts a policy and, when needed, a human between an agent and its side effects::

        gate = hitl.Gate("policies/refunds.yaml")

        @gate
        def issue_refund(order_id: str, amount: float) -> str: ...

    ``hitl.Gate()`` loads ``policies/``; an inline mapping is a policy too (``hitl.Gate({"lookup_*": "allow"})``).
    """

    def __init__(
        self,
        policy: PolicyInput | None = None,
        /,
        *,
        policy_resolver: PolicyResolver | None = None,
        policy_resolver_timeout_ms: float = 5000,
        default: Effect | None = None,
        store: HitlStore | None = None,
        channels: Sequence[Channel] = (),
        approvers: Mapping[str, Approver] | Sequence[Approver] = (),
        default_channel: str | None = None,
        receipts: str | os.PathLike[str] | ReceiptStore | bool | None = None,
        receipts_required: bool = True,
        mode: GateMode = "wait",
        identities: IdentityResolver | None = None,
        identities_timeout_ms: float = 5000,
        reviewer: Reviewer | None = None,
        reviewer_timeout_ms: float = 5000,
        scorers: Mapping[str, Scorer] | None = None,
        scorer_timeout_ms: float = 1000,
        redact: Callable[[Any, Action], Any] | Literal[False] | None = None,
        redact_key: bytes | str | None = None,
        deny_message: Callable[[Authorization], str] | None = None,
        on_decided: Callable[[Approval], object] | None = None,
        hook_retry: HookRetry | None = None,
        status_interval: str = "30s",
        execution_lease: str = "5m",
        on_error: Callable[[HitlError], object] | None = None,
        logger: logging.Logger | None = None,
        sink: SinkLike | None = None,
        clock: Clock | None = None,
        ids: IdGenerator | None = None,
        context: Mapping[str, Any] | None = None,
        tenant: str | None = None,
        default_timeout: str = DEFAULT_TIMEOUT,
        reservation_ttl: str = DEFAULT_RESERVATION_TTL,
        poll_ms: tuple[float, float] = (50, 2000),
        invariants: InvariantOptions | None = None,
        _fake: FakeScope | None = None,
    ) -> None:
        self._policy_input = policy
        self._default: Effect | None = default
        self._store: HitlStore = store if store is not None else MemoryStore()
        self._clock: Clock = clock or SYSTEM_CLOCK
        self._ids: IdGenerator = ids or UlidIds(clock=self._clock)
        self._channels: dict[str, Channel] = {c.name: c for c in channels}
        self._approvers: dict[str, Approver] = approvers_by_name(approvers)
        self._scorers: dict[str, Scorer] = dict(scorers or {})
        self._scorers_strict = scorers is not None
        self._default_channel = default_channel
        self._receipts_required = receipts_required
        self._mode: GateMode = mode
        self._identities = identities
        self._identities_timeout_ms = identities_timeout_ms
        self._reviewer = reviewer
        self._reviewer_timeout_ms = reviewer_timeout_ms
        self._scorer_timeout_ms = scorer_timeout_ms
        # M3: secrets are masked by default; ``redact=False`` opts out and a function replaces the default.
        self._redact: Callable[[Any, Action], Any] | None = None if redact is False else redact
        self._redact_default = redact is None
        self._redact_key_option = redact_key
        self._redact_keys: dict[str, tuple[bytes, float]] = {}
        self._master_key: bytes | None = None
        self._warned_legacy_key = False
        self._tainted_scopes: set[str] = set()
        """Scopes whose invariant history was lost in this process (R4)."""
        self._process_redact_key: bytes | None = None
        self._deny_message = deny_message
        self._on_error = on_error
        self._logger = logger or _log
        self._redact_mode = self._decide_redact_mode()
        self._sink = sink
        self._context = dict(context or {})
        self._tenant = tenant
        self._default_timeout_ms = parse_duration(default_timeout)
        self._reservation_ttl_ms = parse_duration(reservation_ttl)
        self._poll_ms = poll_ms
        self._invariant_options = invariants or InvariantOptions()
        self._fake = _fake
        self._decided_hooks: list[Callable[[Approval], object]] = [on_decided] if on_decided else []
        self._hook_retry = hook_retry or HookRetry()
        self._status_every_ms = parse_duration(status_interval)
        self._execution_lease_ms = parse_duration(execution_lease)
        parse_duration(self._hook_retry.backoff)  # fail at construction, not at the first retry
        self._background: set[asyncio.Task[None]] = set()
        self._recording: dict[str, list[asyncio.Future[None]]] = {}
        self._implicit_console: Channel | None = None
        self._warned: set[str] = set()
        self._observed: dict[tuple[str, ...], None] = {}
        self._terminal: Channel | bool | None = False
        self._receipt_log = self._make_receipts(receipts)
        if policy_resolver is not None and policy is not None:
            raise HitlError("hitl.gate_options", "pass policy or policy_resolver, not both")
        self._policy_resolver = policy_resolver
        self._policy_resolver_timeout_ms = policy_resolver_timeout_ms
        self._policy_cache: dict[str, Policy] = {}
        """Resolved policies by content key (Policy digest, document JCS digest, path), never by tenant."""
        self._last_resolved: dict[str | None, Policy] = {}
        """The last policy resolved per tenant, for the synchronous ``request()`` only."""
        self._policy: Policy | None = None if policy_resolver is not None else self._load_policy()
        self.grants = Grants(self)
        """Remembered approvals: ``await gate.grants.revoke(grant_id)``, ``await gate.grants.list(action)``."""
        self.sync = SyncGate(self)
        """Blocking forms for sync code: ``gate.sync.respond(approval_id, hitl.approve(by=...))``."""

    def _make_receipts(self, r: str | os.PathLike[str] | ReceiptStore | bool | None) -> ReceiptLog | None:
        if r is None or r is False:
            return None
        if r is True:
            store = self._store.receipts
            if store is None:
                raise HitlError(
                    "hitl.receipts_unavailable",
                    f'store "{self._store.name}" has no receipts; pass a path or a ReceiptStore',
                )
        elif isinstance(r, str | os.PathLike):
            from .receipts import FileReceipts

            store = FileReceipts(r)
        else:
            store = r
        return ReceiptLog(
            store,
            lambda: self._ids.next("rcp"),
            lambda: iso_timestamp(self._clock.now()),
            sleep=lambda ms: sleep_on(self._clock, ms),
        )

    def _load_policy(self) -> Policy:
        return self._build_policy(self._policy_input)

    def _build_policy(self, source: PolicyInput | None) -> Policy:
        """Load and validate any policy input with the gate's options (approvers, scorers, reviewer)."""
        policy = (
            source
            if isinstance(source, Policy)
            else Policy.resolve(
                source,
                default=self._default,
                known_approvers=self._approvers.keys(),
                known_scorers=self._scorers.keys() if self._scorers_strict else None,
            )
        )
        self._check_shared_secrets(policy)
        if self._reviewer is None:
            missing = [a for a in policy.approvers.values() if a.permission is not None]
            if missing:
                raise PolicyError(
                    [
                        SpecIssue(
                            path=f"approvers.{a.name}.members.permission",
                            code="reviewer_required",
                            message=f'members: {{ permission: "{a.permission}" }} needs a reviewer: Gate(reviewer=...)',
                            file=a.source.file if a.source else None,
                            line=a.source.line if a.source else None,
                            column=a.source.column if a.source else None,
                        )
                        for a in missing
                    ]
                )
        return policy

    # ---------------------------------------------------------------- reading and registration

    async def clear_history_taint(self, scope: str, *, by: str) -> None:
        """Clear a history taint (R4): an operator confirms the scope's history may be trusted again. Recorded as an
        ``operator_action`` receipt (``history.clear_taint``) on the scope's tenant chain."""
        env = self._env()
        self._tainted_scopes.discard(scope)
        clear = getattr(env.store, "clear_taint", None)
        if clear is not None:
            await clear(scope)
        tenant = scope[: scope.index("|")] if "|" in scope else ""
        if env.receipts is not None:
            await env.receipts.append(
                operator_action_entry(
                    action="history.clear_taint",
                    target=scope,
                    by=by,
                    tenant=tenant if tenant and tenant != "-" else None,
                )
            )

    async def clear_pending_history(
        self,
        execution_key: str,
        *,
        by: str,
        tenant: str | None = None,
        scopes: Sequence[str] | None = None,
    ) -> int:
        """Operator remedy for write-ahead history that stays pending (an execution whose settle never finalized it,
        or an orphan whose execution record was never written): finalize its entries as ``ok: false, abandoned: true``
        and write an ``operator_action`` receipt (``history.clear_pending``). Until then pending entries stay
        conservative. Scopes come from the execution record, or ``scopes`` for an orphan. Returns how many entries
        changed. Another tenant's key is ``HitlError("hitl.unknown_execution")``."""
        env = self._env()
        ex = await env.store.get_execution(execution_key)
        if ex is not None and ex.action.tenant != tenant:
            raise HitlError("hitl.unknown_execution", f"No execution {execution_key}")
        found = scopes if scopes is not None else (ex.history.scopes if ex is not None and ex.history else None)
        if found is None:
            raise HitlError("hitl.unknown_execution", f"No execution {execution_key}; pass its scopes")
        # Explicit scopes carry the tenant prefix (``<tenant>|<kind>:<id>``); they must be the caller's tenant.
        owner = ex.action.tenant if ex is not None else tenant
        prefix = f"{owner if owner is not None else '-'}|"
        foreign = [sc for sc in found if not sc.startswith(prefix) or not _SCOPE_KIND.match(sc[len(prefix) :])]
        if foreign:
            raise HitlError("hitl.tenant_mismatch", f"Scopes outside tenant {prefix[:-1]}: {', '.join(foreign)}")
        update = getattr(env.store, "update_history", None)
        if update is None:
            raise HitlError("hitl.store_unsupported", f'store "{env.store.name}" cannot update history')
        changed = 0
        for scope in found:
            entry_id = f"wal:{execution_key}:{scope}"
            entry = next((e for e in await env.store.read_history(scope) if e.id == entry_id), None)
            if entry is None or entry.event.get("pending") is not True:
                continue
            event = {k: v for k, v in entry.event.items() if k != "pending"}
            if await update(entry_id, {**event, "ok": False, "abandoned": True}):
                changed += 1
        # The receipt goes to the execution's tenant chain.
        who = ex.action.tenant if ex is not None else tenant
        if env.receipts is not None:
            await env.receipts.append(
                operator_action_entry(action="history.clear_pending", target=execution_key, by=by, tenant=who or None)
            )
        return changed

    @property
    def clock(self) -> Clock:
        """The gate's clock (the fake clock inside ``fake_approvals``). Adapters time their own waits on it."""
        return self._env().clock

    @property
    def approval_timeout_ms(self) -> int:
        """The approval timeout used when neither the rule nor the approver sets one (``default_timeout``), in ms."""
        return self._default_timeout_ms

    @property
    def policy(self) -> Policy:
        """The loaded policy. A gate with ``policy_resolver`` has one per tenant: use ``await gate.policy_for(t)``."""
        if self._policy is None:
            raise HitlError(
                "hitl.policy_resolver", "This gate resolves a policy per tenant: use await gate.policy_for(tenant)"
            )
        return self._policy

    async def policy_for(self, tenant: str | None = None) -> Policy:
        """The policy in force for ``tenant`` (resolved and cached when the gate has a ``policy_resolver``). Raises
        ``HitlError("hitl.policy_unavailable")`` when the resolver fails."""
        if self._policy is not None:
            return self._policy
        try:
            return await self._resolve_policy(tenant, self._env().clock)
        except _PolicyUnavailable as e:
            raise self._policy_unavailable(e) from e.cause

    async def _resolve_policy(self, tenant: str | None, clock: Clock) -> Policy:
        """Call the resolver (with a timeout on the clock), then reuse a cached parse by content."""
        resolver = cast("PolicyResolver", self._policy_resolver)
        try:
            work: Awaitable[object] = (
                cast("Awaitable[object]", resolver(tenant))
                if inspect.iscoroutinefunction(resolver)
                else asyncio.to_thread(resolver, tenant)
            )
            got = await _maybe(await within(clock, self._policy_resolver_timeout_ms, work))
        except (asyncio.CancelledError, KeyboardInterrupt):
            raise
        except ClockTimeout as e:
            raise _PolicyUnavailable(
                tenant, HitlError("hitl.policy_unavailable", "the policy resolver timed out")
            ) from e
        except BaseException as e:
            raise _PolicyUnavailable(tenant, e) from e
        key: str | None
        try:
            if isinstance(got, Policy):
                key = f"policy:{got.digest}"
            elif isinstance(got, str | os.PathLike):
                key = f"path:{json.dumps(os.fspath(cast('str | os.PathLike[str]', got)))}"
            elif isinstance(got, list | tuple):
                key = f"path:{json.dumps([os.fspath(x) for x in cast('Sequence[Any]', got)])}"
            elif isinstance(got, Mapping):
                key = f"doc:{jcs_digest(cast('Mapping[str, Any]', got))}"
            else:
                key = None
        except Exception:
            key = None
        if key is None and not isinstance(got, Policy | Mapping):
            raise _PolicyUnavailable(
                tenant, TypeError("the policy resolver returned neither a Policy, a path nor a document")
            )
        policy = self._policy_cache.get(key) if key is not None else None
        if policy is None:
            try:
                policy = self._build_policy(cast("PolicyInput", got))
            except Exception as e:
                raise _PolicyUnavailable(tenant, e) from e
            if key is not None:
                if len(self._policy_cache) >= 256:
                    del self._policy_cache[next(iter(self._policy_cache))]
                self._policy_cache[key] = policy
        if len(self._last_resolved) >= 4096 and tenant not in self._last_resolved:
            del self._last_resolved[next(iter(self._last_resolved))]
        self._last_resolved[tenant] = policy
        return policy

    async def _env_for(self, tenant: str | None) -> _Env:
        """The environment with the policy for ``tenant``. Raises ``_PolicyUnavailable`` when the resolver fails."""
        base = self._env()
        if self._policy is not None:
            return base
        return replace(base, policy=await self._resolve_policy(tenant, base.clock), resolved=True, tenant=tenant)

    def _policy_unavailable(self, e: _PolicyUnavailable) -> HitlError:
        err = HitlError("hitl.policy_unavailable", str(e), details={"tenant": e.tenant})
        err.__cause__ = e.cause
        self._report(err)
        return err

    @property
    def channels(self) -> Mapping[str, Channel]:
        """Channels by name."""
        return self._channels

    @property
    def store(self) -> HitlStore:
        return self._store

    @overload
    def scorer(self, name: str, fn: Scorer, /) -> Gate: ...
    @overload
    def scorer(self, name: str, /) -> Callable[[Scorer], Scorer]: ...
    def scorer(self, name: str, fn: Scorer | None = None, /) -> Gate | Callable[[Scorer], Scorer]:
        """Register a named risk scorer referenced from YAML ``risk: [...]``; works as ``@gate.scorer("pii")``."""
        if fn is not None:
            self._scorers[name] = fn
            return self

        def register(f: Scorer) -> Scorer:
            self._scorers[name] = f
            return f

        return register

    def on_decided(self, fn: Callable[[Approval], object]) -> Callable[[], None]:
        """Run ``fn`` (sync or async) after every terminal transition, wherever ``respond`` ran, at least once: a
        hook that raises is retried in the background with backoff on the gate's clock (``hook_retry``), so hooks
        must be idempotent (key on ``approval.id``). Returns an unsubscribe function. Hooks never change outcomes."""
        self._decided_hooks.append(fn)
        return lambda: self._decided_hooks.remove(fn) if fn in self._decided_hooks else None

    def reload(self) -> PolicyInfo:
        """Reload policies. A failed reload raises ``PolicyError`` and keeps the old policy. A resolver gate drops its
        cached parses instead (``digest`` is then empty)."""
        self._policy_cache.clear()
        self._last_resolved.clear()
        if self._policy is None:
            return PolicyInfo(digest="", files=(), rules=0)
        nxt = self._load_policy()
        self._policy = nxt
        return PolicyInfo(digest=nxt.digest, files=nxt.files, rules=len(nxt.rules))

    def request(self, approval: Approval, approver: str) -> ApprovalRequest:
        """The request a channel renders for one approver of an approval (custom channels, re-delivery)."""
        policy = self._policy if self._policy is not None else self._last_resolved.get(approval.tenant)
        return approval_request(approval, approver, policy.approvers.get(approver) if policy is not None else None)

    # ---------------------------------------------------------------- environment

    def _env(self) -> _Env:
        fake = self._fake or current_fake()
        policy = self._policy if self._policy is not None else _NO_POLICY
        if fake is not None:
            return _Env(fake.store, fake.clock, None, fake, policy)
        return _Env(self._store, self._clock, self._receipt_log, None, policy)

    def _report(self, error: HitlError) -> None:
        self._logger.error(error.message, extra={"code": error.code})
        if self._on_error is not None:
            try:
                self._on_error(error)
            except Exception:
                self._logger.warning("on_error hook raised", exc_info=True)

    async def _io(self, coro: Awaitable[R]) -> R:
        try:
            return await coro
        except (asyncio.CancelledError, KeyboardInterrupt):
            raise
        except Exception as e:
            raise _StoreFailure(e) from e

    async def _receipt(self, env: _Env, entry: Mapping[str, Any], *, required: bool) -> None:
        if env.receipts is None:
            return
        try:
            await env.receipts.append(entry)
        except Exception as e:
            err = HitlError("hitl.receipt_failed", f"Could not write a {entry.get('kind')} receipt")
            err.__cause__ = e
            self._report(err)
            if required and self._receipts_required:
                raise _ReceiptFailure(e) from e

    # ---------------------------------------------------------------- actions

    def _normalize(self, value: Action | Mapping[str, Any]) -> Action:
        try:
            a = as_action(value)
        except Exception as e:
            raise HitlError("hitl.action_invalid", f"an action needs a non-empty `tool` name: {e}") from e
        context = {**self._context, **(a.context or {})}
        tenant = a.tenant if a.tenant is not None else self._tenant
        # No JSON round trip here: values JSON cannot represent must reach freeze_args and be refused, not nulled.
        return a.model_copy(
            update={
                "args": a.args if a.args is not None else {},
                "tenant": tenant,
                "context": context or None,
            }
        )

    async def _score(self, env: _Env, action: Action) -> int:
        clock = env.clock
        total: float = action.risk if action.risk is not None else 0
        for name in env.policy.risk:
            fn = self._scorers.get(name)
            if fn is None:
                if name not in self._warned:
                    self._warned.add(name)
                    self._logger.error('risk scorer "%s" is not registered; it scores 100', name)
                total += 100
                continue
            try:
                work: Awaitable[object] = (
                    cast("Awaitable[object]", fn(action))
                    if inspect.iscoroutinefunction(fn)
                    else asyncio.to_thread(fn, action)
                )
                v = await _maybe(await within(clock, self._scorer_timeout_ms, work))
                ok = isinstance(v, int | float) and not isinstance(v, bool) and math.isfinite(v)
                total += cast("float", v) if ok else 100
            except (asyncio.CancelledError, KeyboardInterrupt):
                raise
            except BaseException as e:
                self._logger.warning('risk scorer "%s" failed; it scores 100 (%s)', name, _error_type(e))
                total += 100
        return max(0, min(100, round(total)))

    def _freeze(self, env: _Env, action: Action, discriminator: str | None) -> _Frozen:
        f = freeze_args(action.args)
        frozen = action.model_copy(update={"args": f.args})
        bound = env.policy.bound_paths
        return _Frozen(frozen, f, action_digest(frozen, f.digest, bound, discriminator), discriminator, bound)

    def _digest_for(self, action: Action, approval: Approval) -> str:
        f = freeze_args(action.args)
        return action_digest(action.model_copy(update={"args": f.args}), f.digest, approval.bound_paths, approval.nonce)

    @staticmethod
    def _limit_key(rule: Rule, action: Action) -> str:
        return f"{action.tenant if action.tenant is not None else '-'}|{rule.id}|{limit_partition(rule, action)}"

    async def _facts(
        self,
        env: _Env,
        action: Action,
        frozen: _Frozen,
        self_status: Literal["approved"] | None = None,
        tool_call_id: str | None = None,
    ) -> Facts:
        now = env.clock.now()
        invariants = env.policy.invariants
        inv_facts: InvariantFacts | None = None
        if invariants:
            loaded = await self._io(load_invariant_facts(env.store, env.store, invariants, action, now))
            tainted: list[InvariantScope] = list(loaded.tainted)
            for inv in invariants:
                sid = scope_id(inv.scope, action)
                if sid is not None and sid in self._tainted_scopes and inv.scope not in tainted:
                    tainted.append(inv.scope)
            inv_facts = replace(
                loaded,
                tainted=tuple(tainted),
                own_outcomes=self._invariant_options.own_approvals,
                self_status=self_status,
                tool_call_id=tool_call_id,
            )
        usage: dict[str, float] = {}
        for rule in env.policy.rules:
            if rule.limit is None or not rule_scope_matches(rule, action):
                continue
            usage[rule.id] = await self._io(env.store.usage(self._limit_key(rule, action), rule.limit.per_ms, now))
        keys = scope_keys(action)
        grants: list[Grant] = []
        if keys:
            grants = await self._io(
                env.store.find_grants(
                    GrantQuery(tenant=action.tenant, scope_keys=keys, tool=action.tool, now_iso=iso_timestamp(now))
                )
            )
        return Facts(
            usage=usage,
            grants=grants,
            action_digest=match_digest(action, frozen.args.digest, frozen.bound_paths),
            invariants=inv_facts,
        )

    def _evaluate_with(
        self, env: _Env, action: Action, facts: Facts, opts: _Opts | None = None, secret_paths: Sequence[str] = ()
    ) -> Decision:
        return env.policy.evaluate(
            action,
            facts,
            default_timeout_ms=self._default_timeout_ms,
            masked=self._masked_for(env, action, opts, secret_paths),
        )

    @staticmethod
    def _schemas_of(opts: _Opts | None) -> list[Mapping[str, Any]]:
        """The schemas declared secrets come from: ``input_schema`` and the adapter's ``secrets_schema``."""
        if opts is None:
            return []
        return [x for x in (opts.input_schema, opts.secrets_schema) if x is not None]

    def _masked_for(
        self, env: _Env, action: Action, opts: _Opts | None, secret_paths: Sequence[str] = ()
    ) -> Masked | None:
        """H6-4: which paths of this action the redaction masks (declared secrets, policy ``secrets:``, ``SecretStr``,
        the default rules or a custom redactor), found by redacting with a throwaway key and comparing. Reasons never
        print those values."""
        if self._redact is None and not self._redact_default:
            return None
        shown, _ = self._redact_args(
            action, "", MASK_PROBE_KEY, self._schemas_of(opts), [*env.policy.secret_paths(action.tool), *secret_paths]
        )
        return masked_paths(freeze_args(action.args).args, shown)

    async def evaluate(self, action: Action | Mapping[str, Any]) -> Decision:
        """Policy only: loads facts (limit usage, grants), then runs the pure engine. Store failures deny."""
        a = self._normalize(action)
        try:
            env = await self._env_for(a.tenant)
        except _PolicyUnavailable as e:
            return refusal("", self._policy_unavailable(e).message, 0)
        a = a.model_copy(update={"risk": await self._score(env, a)})
        try:
            frozen = self._freeze(env, a, None)
        except ViewportError as e:
            return refusal(env.policy.digest, f"Invalid args: {e.message}", a.risk or 0)
        try:
            return self._evaluate_with(env, frozen.action, await self._facts(env, frozen.action, frozen))
        except _StoreFailure:
            return refusal(env.policy.digest, "The approval store is unavailable", a.risk or 0)

    # ---------------------------------------------------------------- authorize

    async def redeem(
        self,
        action: Action | Mapping[str, Any],
        *,
        key: str | None = None,
        adapter: str | None = None,
        scope: str | None = None,
        input_schema: Mapping[str, Any] | None = None,
        secrets_schema: Mapping[str, Any] | None = None,
        sink: SinkLike | None = None,
        tool_call_id: str | None = None,
        execution_key: str | None = None,
    ) -> Authorization:
        """The execution-time check for adapters with a native approval step: like ``authorize`` with
        ``consume=True``, but it only redeems an approval that already exists for this exact action and never creates
        one. Args tampered with after approval are refused (``hitl.not_approved``) without a new pending approval or
        a channel notification. Allowed actions still pass (and reserve limits); denied ones are refused."""
        return await self.authorize(
            action,
            wait=False,
            key=key,
            adapter=adapter,
            scope=scope,
            consume=True,
            create=False,
            input_schema=input_schema,
            secrets_schema=secrets_schema,
            sink=sink,
            tool_call_id=tool_call_id,
            execution_key=execution_key,
        )

    async def authorize(
        self,
        action: Action | Mapping[str, Any],
        *,
        wait: bool | None = None,
        key: str | None = None,
        adapter: str | None = None,
        scope: str | None = None,
        consume: bool = True,
        resume: Mapping[str, Any] | None = None,
        trace: Mapping[str, Any] | None = None,
        input_schema: Mapping[str, Any] | None = None,
        secrets_schema: Mapping[str, Any] | None = None,
        sink: SinkLike | None = None,
        create: bool = True,
        tool_call_id: str | None = None,
        execution_key: str | None = None,
    ) -> Authorization:
        """The full lifecycle: evaluate, create or find the approval, ask approvers, wait or suspend, consume. Never
        raises for denied, expired or pending outcomes. Raises ``HitlError("hitl.key_required")`` in suspend mode
        without a ``call_id`` or ``key``. ``input_schema`` validates args (a failure is ``hitl.invalid_args``) and
        declares secrets; ``secrets_schema`` only declares secrets (review H6-2: adapters pass the framework's schema,
        which may be laxer than the raw args). Cancelling the task stops waiting; it does not cancel the approval."""
        a0 = self._normalize(action)
        waiting = wait if wait is not None else self._mode == "wait"
        opts = _Opts(
            wait=waiting,
            key=key,
            adapter=adapter,
            scope=scope,
            consume=consume,
            resume=dict(resume) if resume is not None else None,
            trace=dict(trace) if trace is not None else None,
            input_schema=input_schema,
            secrets_schema=secrets_schema,
            create=create,
            execution_key=execution_key if consume else None,
            explicit_key=consume and execution_key is not None,
            tool_call_id=tool_call_id,
        )
        try:
            env = await self._env_for(a0.tenant)
        except _PolicyUnavailable as e:
            err = self._policy_unavailable(e)
            d = refusal("", err.message, 0)
            base = self._env()
            await self._receipt(base, self._decision_entry(a0, None, d, "authorize", err.code), required=False)
            auth = self._refuse(a0, d, err.code, err.message)
            self._observe(base, auth, opts, sink=sink, tool_call_id=tool_call_id or current_span_id())
            return auth
        attrs: dict[str, Any] = {"gen_ai.tool.name": a0.tool, "viewport.hitl.policy_digest": env.policy.digest}
        if a0.call_id is not None:
            attrs["gen_ai.tool.call.id"] = a0.call_id
        with span("viewport.hitl.gate", attrs) as sp:
            opts.span = sp
            try:
                auth = await self._authorize(env, a0, opts)
            except BaseException as e:
                sp.record_error(_error_type(e))
                raise
            sp.set_attribute("viewport.hitl.effect", auth.decision.effect)
            sp.set_attribute("viewport.hitl.status", auth.status)
            sp.set_attribute("viewport.hitl.rules", list(auth.decision.rules))
            sp.set_attribute("viewport.hitl.risk", auth.decision.risk)
            if auth.approval is not None:
                sp.set_attribute("viewport.hitl.approval_id", auth.approval.id)
            if auth.status == "pending":
                sp.add_event(
                    "viewport.hitl.approval.requested",
                    {"viewport.hitl.approval_id": auth.approval.id if auth.approval else ""},
                )
            if auth.code:
                sp.record_error(auth.code)
        if auth.status != "pending":
            status = auth.status
            await self._remember(
                env,
                bool(env.policy.invariants),
                lambda o: record_approval(
                    env.store,
                    env.policy.invariants,
                    auth.action,
                    status,
                    now=env.clock.now(),
                    ids=self._ids,
                    options=o,
                    tool_call_id=opts.tool_call_id,
                ),
                _about(
                    auth.action.tool,
                    auth.action.call_id,
                    (hf[0] if (hf := history_for(env.policy.invariants, auth.action)) is not None else ()),
                ),
            )
        self._observe(env, auth, opts, sink=sink, tool_call_id=tool_call_id or current_span_id())
        return auth

    def _observe(
        self, env: _Env, auth: Authorization, opts: _Opts, *, sink: SinkLike | None, tool_call_id: str | None
    ) -> None:
        """One event per gated action at its outcome; the execution point owns it when a hook only checked. At
        suspension one ``pending`` event per approval (D2); the terminal event carries the same ``approval_id``."""
        if auth.status == "pending":
            aid = auth.approval.id if auth.approval is not None else None
            if aid is None or ("pending", aid) in self._observed:
                return
            self._observed[("pending", aid)] = None
            self._emit(auth, sink=sink, tool_call_id=tool_call_id)
            return
        if not opts.consume and auth.granted:
            return
        # A hook and an execution wrapper can both reach the same outcome for one call: report it once. Keyed by
        # status too, so a later grant is never hidden behind an earlier refusal.
        if auth.action.call_id is not None:
            seen = (opts.adapter or "gate", opts.scope or "-", auth.action.tool, auth.action.call_id, auth.status)
            if seen in self._observed:
                return
            self._observed[seen] = None
            if len(self._observed) > 4096:
                del self._observed[next(iter(self._observed))]
        self._emit(auth, sink=sink, tool_call_id=tool_call_id)
        approval = auth.approval
        if env.fake is not None:
            env.fake.record(
                FakeRecord(
                    tool=auth.action.tool,
                    args=auth.action.args,
                    effect=auth.decision.effect,
                    status=auth.status,
                    rules=auth.decision.rules,
                    reason=auth.decision.reason,
                    risk=auth.decision.risk,
                    approval=approval,
                    asked=approval is not None,
                )
            )

    def _emit(self, auth: Authorization, *, sink: SinkLike | None, tool_call_id: str | None) -> None:
        approval = auth.approval
        wait_ms = (
            max(0.0, parse_iso(approval.decided_at) - parse_iso(approval.requested_at))
            if approval is not None and approval.decided_at
            else None
        )
        try:
            emit_approval(
                tool=auth.action.tool,
                call_id=auth.action.call_id,
                tenant=auth.action.tenant,
                tool_call_id=tool_call_id,
                status=auth.status,
                decision=auth.decision,
                approval=approval,
                wait_ms=wait_ms,
                sink=sink or self._sink,
            )
        except Exception:  # a broken sink never changes an outcome
            self._logger.warning("an event sink raised", exc_info=True)

    def _refuse(
        self,
        action: Action,
        decision: Decision,
        code: str | None,
        message: str,
        approval: Approval | None = None,
        status: AuthorizationStatus = "denied",
    ) -> Authorization:
        base = Authorization(
            status=status,
            action=action,
            args=action.args,
            decision=decision,
            approval=approval,
            message=message,
            code=code,
        )
        if self._deny_message is None:
            return base
        text = message
        try:
            text = self._deny_message(base)
        except Exception:
            self._logger.warning("deny_message raised; using the default message", exc_info=True)
        base.message = text
        return base

    @staticmethod
    def _refusal_message(approval: Approval | None, decision: Decision, status: AuthorizationStatus) -> str:
        if approval is not None and approval.message:
            return approval.message
        if decision.reason:
            return decision.reason if status in ("denied", "allowed") else f"Not approved: {status}. {decision.reason}"
        return f"Not approved: {status}"

    async def _authorize(self, env: _Env, a0: Action, opts: _Opts) -> Authorization:
        digest0 = env.policy.digest
        # 1. Args that fail the tool's input schema are denied before any rule runs.
        if opts.input_schema:
            problem = _validate_args(opts.input_schema, a0.args, self._masked_for(env, a0, opts))
            if problem is not None:
                d = refusal(digest0, f"Invalid args: {problem}")
                await self._receipt(
                    env, self._decision_entry(a0, None, d, "authorize", "hitl.invalid_args"), required=False
                )
                return self._refuse(a0, d, "hitl.invalid_args", d.reason)
        a0 = a0.model_copy(update={"risk": await self._score(env, a0)})
        if a0.call_id is not None:
            discriminator: str | None = None
        elif opts.key is not None:
            discriminator = f"key:{opts.key}"
        elif opts.execution_key is not None:
            discriminator = f"exec:{opts.execution_key}"
        else:
            discriminator = self._ids.next("nonce")
        try:
            frozen = self._freeze(env, a0, discriminator)
        except ViewportError as e:
            d = refusal(digest0, f"Invalid args: {e.message}", a0.risk or 0)
            return self._refuse(a0, d, "hitl.invalid_args", d.reason)
        action = frozen.action
        try:
            # D1: a consume under a known execution key is a re-entry (another process, or a retried step).
            if opts.consume:
                if opts.execution_key is None and opts.adapter is not None and action.call_id is not None:
                    opts.execution_key = f"{opts.adapter}:{opts.scope or '-'}:{action.call_id}:{frozen.digest}"
                if opts.execution_key is not None:
                    existing = await self._io(env.store.get_execution(opts.execution_key))
                    if existing is not None:
                        return await self._reenter(env, existing, action, frozen)
            # 2. Evaluate with fresh facts.
            base_key = (
                opts.key
                if opts.key is not None
                else (
                    f"{opts.adapter or 'gate'}:{opts.scope or '-'}:"
                    f"{action.call_id if action.call_id is not None else discriminator}"
                )
            )
            key = f"{base_key}:{frozen.digest}"
            facts = await self._facts(env, action, frozen, None, opts.tool_call_id)
            decision = self._evaluate_with(env, action, facts, opts, frozen.args.secret_paths)
            # A call with an approval of its own resolves (and consumes) that approval, with its granted args: a grant
            # remembered by the same review never turns it into a plain allow of the original args.
            own: Approval | None = None
            if decision.effect == "allow" and any(r.startswith("grant:") for r in decision.rules):
                own = await self._find_current(env, key)
                if own is None and not (discriminator or "").startswith("nonce"):
                    own = await self._find_edited(env, f"{base_key}:", action)
                if own is not None:
                    decision = self._evaluate_with(
                        env, action, replace(facts, grants=[]), opts, frozen.args.secret_paths
                    )
            await self._receipt(env, self._decision_entry(action, frozen, decision, "authorize"), required=True)
            if decision.effect == "deny":
                return self._refuse(
                    action,
                    decision,
                    HISTORY_UNAVAILABLE if HISTORY_UNAVAILABLE in decision.reason else None,
                    self._refusal_message(None, decision, "denied"),
                )
            if decision.effect == "allow":
                if not opts.consume:
                    return Authorization(status="allowed", action=action, args=frozen.args.args, decision=decision)
                reserved = await self._reserve(env, action, decision)
                if reserved is None:
                    return await self._retry_over_limit(env, a0, opts)
                put = await self._put_execution(
                    env,
                    opts.execution_key,
                    action,
                    frozen.digest,
                    decision,
                    None,
                    reserved,
                    opts.tool_call_id,
                    reentrant=opts.explicit_key,
                )
                if not put.created:
                    await self._release_all(env, reserved.ids)
                    return await self._reenter(env, put.execution, action, frozen)
                return self._granted(put.execution, action, frozen.args.args, decision, None)
            # 3. Ask: find or create the approval for this exact action.
            if not opts.wait and action.call_id is None and opts.key is None:
                raise HitlError(
                    "hitl.key_required",
                    "Suspend mode needs a call_id on the action or a caller key; the gate refuses to guess",
                )
            approval = own if own is not None else await self._find_current(env, key)
            if approval is None and not opts.create and not (discriminator or "").startswith("nonce"):
                approval = await self._find_edited(env, f"{base_key}:", action)
            if approval is None and not opts.create:
                return self._refuse(
                    action,
                    decision,
                    "hitl.not_approved",
                    "Not approved: no approval exists for this exact action (were the args changed after approval?)",
                )
            if approval is None:
                created = await self._io(
                    env.store.create_or_get(
                        self._new_approval(
                            env, action, frozen, decision, key, opts, await self._redact_key_for(env, action.tenant)
                        )
                    )
                )
                approval = created.approval
                if created.created:
                    await self._receipt(env, self._approval_entry("approval_requested", approval), required=True)
                    approval = await self._solicit(env, approval, wait=opts.wait)
            return await self._settle(env, approval, action, frozen, opts, 0)
        except _StoreFailure as e:
            err = HitlError("hitl.store_unavailable", "The approval store is unavailable")
            err.__cause__ = e.__cause__
            self._report(err)
            d = refusal(digest0, "The approval store is unavailable", action.risk or 0)
            return self._refuse(action, d, "hitl.store_unavailable", d.reason)
        except _ReceiptFailure:
            d = refusal(digest0, "The audit receipt could not be written", action.risk or 0)
            return self._refuse(action, d, "hitl.receipt_failed", d.reason)

    async def _retry_over_limit(self, env: _Env, a0: Action, opts: _Opts) -> Authorization:
        opts.limit_tries += 1
        if opts.limit_tries > 3:
            d = refusal(env.policy.digest, "Limit usage changed while authorizing; try again", a0.risk or 0)
            return self._refuse(a0, d, "hitl.limit_contention", d.reason)
        return await self._authorize(env, a0, opts)

    async def _find_edited(self, env: _Env, prefix: str, action: Action) -> Approval | None:
        """Redeem with an approver's edited args: the approval of the same call (``prefix``) whose
        ``granted_digest`` is the digest of these args. Nothing matching: None (the caller refuses; nothing is created).
        """
        find = getattr(env.store, "find_by_key_prefix", None)
        if find is None:
            return None  # a store without prefix lookup refuses edited args at redeem (fail closed)
        candidates = cast("list[Approval]", await self._io(find(prefix, 16)))
        for c in candidates:
            current = await self._find_current(env, c.idempotency_key)
            if current is None or not current.granted_digest:
                continue
            try:
                presented = self._digest_for(action, current)
            except ViewportError:
                continue
            if presented == current.granted_digest:
                return current
        return None

    async def _find_current(self, env: _Env, key: str) -> Approval | None:
        """Follow ``superseded_by`` from the approval stored under ``key``."""
        a = await self._io(env.store.find_by_key(key))
        i = 0
        while a is not None and a.superseded_by and i < 32:
            a = await self._io(env.store.get(a.superseded_by))
            i += 1
        return await self._load(env, a.id) if a is not None else None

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
            self._logger.warning(
                "VIEWPORT_HITL_REDACT_KEY is deprecated: rename it to VIEWPORT_REDACT_KEY (shared with core)"
            )
        return legacy

    def _decide_redact_mode(self) -> Literal["custom", "master", "store", "process"]:
        """How the default redactor gets its key (R1, F2). An explicit master key (``redact_key`` /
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
            self._logger.warning(
                "redact_key store: set VIEWPORT_REDACT_KEY in production; store readers can brute-force masked values"
            )
            return "store"
        if rk is not None:
            self._master_key = _decode_master_key(rk)
            return "master"
        if getattr(self._store, "get_secret", None) is not None and self._store.name != "memory":
            raise HitlError(
                "hitl.config_invalid",
                f'The default redactor needs a key with a shared store ("{self._store.name}"): set '
                'VIEWPORT_REDACT_KEY (from a secret manager) or redact_key, or pass redact_key="store" for '
                "development",
            )
        return "process"

    @staticmethod
    def _tenant_tag(tenant: str | None) -> str:
        """The tenant tag in derived and stored key names: ``t:<tenant>``, or ``none`` without a tenant."""
        return "none" if tenant is None else f"t:{tenant}"

    async def _redact_key_for(self, env: _Env, tenant: str | None) -> bytes | str:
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
                self._master_key = _decode_master_key(cast("bytes | str", explicit))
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

    async def rotate_redact_key(self, tenant: str | None = None) -> None:
        """Replace the stored redaction key for a tenant (``redact_key="store"`` only; explicit rotation). Markers
        written before keep their old form; other processes pick the new key up within a minute."""
        if self._redact_mode != "store":
            raise HitlError("hitl.redact_key", 'Only a stored redaction key (redact_key="store") can be rotated here')
        store = self._env().store
        put = getattr(store, "put_secret", None)
        if put is None:
            raise HitlError("hitl.redact_key", f'store "{store.name}" keeps no secrets')
        tag = self._tenant_tag(tenant)
        key = secrets.token_bytes(32)
        await put(f"redact:{tag}", base64.b64encode(key).decode("ascii"))
        self._redact_keys[tag] = (key, time.monotonic() + 60)

    def _new_approval(
        self,
        env: _Env,
        action: Action,
        frozen: _Frozen,
        decision: Decision,
        key: str,
        opts: _Opts,
        redact_key: bytes | str,
    ) -> Approval:
        now = env.clock.now()
        tp = opts.span.traceparent()
        shown, redacted = self._redact_args(
            action,
            frozen.args.digest,
            redact_key,
            [x for x in (opts.input_schema, opts.secrets_schema) if x is not None],
            [*env.policy.secret_paths(action.tool), *frozen.args.secret_paths],
        )
        return Approval(
            id=self._ids.next("apr"),
            idempotency_key=key,
            status="pending",
            version=1,
            tenant=action.tenant,
            action=action.model_copy(update={"args": shown}),
            args_digest=frozen.args.digest,
            action_digest=frozen.digest,
            decision=DecisionRecord(
                effect=decision.effect,
                rules=decision.rules,
                reason=decision.reason,
                risk=decision.risk,
                policy_digest=decision.policy_digest,
            ),
            requirements=tuple(r.model_copy(update={"satisfied": False}) for r in decision.requirements),
            requested_at=iso_timestamp(now),
            expires_at=iso_timestamp(
                now + (decision.timeout_ms if decision.timeout_ms is not None else self._default_timeout_ms)
            ),
            on_timeout=decision.on_timeout,
            # Edits replace the whole args: over redacted args they would overwrite values the approver never saw.
            edits=decision.edits and (not redacted or decision.edits_redacted),
            redacted=redacted,
            resume=opts.resume,
            trace=opts.trace if opts.trace is not None else ({"traceparent": tp} if tp else None),
            bound_paths=frozen.bound_paths,
            nonce=frozen.nonce,
        )

    def _redact_args(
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
            self._logger.warning("redact raised; args are withheld", exc_info=True)
            return "[redacted]", True
        try:
            changed = freeze_args(args).digest != args_digest
        except ViewportError:
            changed = True
        return args, changed

    @staticmethod
    def _use_by_ms(a: Approval) -> float:
        """The approval's lifetime, the default ``use_by`` window (DESIGN 4.1)."""
        return max(1.0, parse_iso(a.expires_at) - parse_iso(a.requested_at))

    async def _load(self, env: _Env, approval_id: str) -> Approval | None:
        """Read an approval and apply lazy expiry."""
        for _ in range(MAX_CAS_RETRIES):
            a = await self._io(env.store.get(approval_id))
            if a is None:
                return None
            nxt = expire_if_due(a, env.clock.now(), self._use_by_ms(a))
            if nxt is None:
                return a
            out = await self._io(env.store.update(nxt, a.version))
            if isinstance(out, Conflict):
                continue
            await self._finalize(env, out)
            return out
        raise _StoreFailure(HitlError("hitl.contention", "too much contention on approval"))

    # ---------------------------------------------------------------- approvers and delivery

    def _terminal_channel(self) -> Channel | None:
        if self._terminal is False:
            self._terminal = None
            if sys.stdin.isatty() and sys.stdout.isatty():
                from .cli import cli

                self._terminal = cli()
        return self._terminal if isinstance(self._terminal, Channel) else None  # pyright: ignore[reportUnnecessaryIsInstance]

    def _console_from_env(self) -> Channel | None:
        """The Console channel from ``VIEWPORT_HITL_CONSOLE_URL``, only for a gate configured with no channels in code
        (an env var never overrides code, FOUNDATIONS 7). A broken setting is reported and yields none (fail closed)."""
        if self._channels or not os.environ.get("VIEWPORT_HITL_CONSOLE_URL"):
            return None
        if self._implicit_console is None:
            try:
                from .console import console

                self._implicit_console = console()
            except Exception as e:
                err = e if isinstance(e, HitlError) else HitlError("hitl.channel_config", "console channel")
                if err is not e:
                    err.__cause__ = e
                self._report(err)
                return None
        return self._implicit_console

    def _channel_named(self, name: str) -> Channel | None:
        """A channel by name: configured ones, then the implicit Console channel."""
        ch = self._channels.get(name)
        if ch is None and self._implicit_console is not None and self._implicit_console.name == name:
            return self._implicit_console
        return ch

    def _inbound_channels(self) -> Mapping[str, Channel]:
        """What ``gate.webhooks()`` routes to: the configured channels, or the implicit Console channel."""
        implicit = self._console_from_env()
        return {implicit.name: implicit} if implicit is not None else self._channels

    def _default_channel_obj(self) -> Channel | None:
        if self._default_channel is not None:
            ch = self._channels.get(self._default_channel)
            if ch is None and self._default_channel == "cli":
                return self._terminal_channel()
            if ch is None and self._default_channel == "console":
                return self._console_from_env()
            return ch
        # No channels in code: Console from the environment, then the terminal on a TTY, else none (hitl.no_approver).
        if not self._channels:
            return self._console_from_env() or self._terminal_channel()
        cli_ch = self._channels.get("cli") or self._terminal_channel()
        if cli_ch is not None:
            return cli_ch
        usable = [c for c in self._channels.values() if isinstance(c, Delivers | Prompts)]
        return usable[0] if len(usable) == 1 else None

    def _resolve_approver(self, env: _Env, name: str) -> tuple[Approver, ApproverSpec | None] | None:
        spec = env.policy.approvers.get(name)
        if env.fake is not None:
            return _FakeApprover(name, env.fake), spec
        coded = self._approvers.get(name)
        if coded is not None:
            return coded, spec
        if spec is not None:
            ch = (
                self._channels.get(spec.channel)
                or (self._terminal_channel() if spec.channel == "cli" else None)
                or (self._console_from_env() if spec.channel == "console" else None)
            )
            return (human(ch, name=name), spec) if ch is not None else None
        if name == "default":
            ch = self._default_channel_obj()
            return (human(ch, name=name), spec) if ch is not None else None
        return None

    async def _solicit(self, env: _Env, approval: Approval, *, wait: bool) -> Approval:
        """Ask every unsatisfied requirement's approver. Code approvers answer now; humans are delivered to (once,
        recorded) or prompted in place in wait mode. A requirement nobody can answer denies (``hitl.no_approver``)."""
        current = approval
        names = list(dict.fromkeys(r.approver for r in current.requirements if not r.satisfied))
        for name in names:
            if current.status != "pending":
                break
            resolved = self._resolve_approver(env, name)
            if resolved is None:
                return await self._deny_system(
                    env, current, "hitl.no_approver", f'No approver or channel is available for "{name}"'
                )
            approver, spec = resolved
            request = approval_request(current, name, spec)
            # Signed links grant whoever holds them: only an approver whose own channel issues them gets them (H2/Low),
            # never a Slack or webhook delivery.
            link_name = (
                spec.channel if spec is not None else (self._default_channel_name() if name == "default" else "")
            )
            link_channel = self._channels.get(link_name or "")
            if env.fake is None and approver.kind == "human" and isinstance(link_channel, Links):
                request = await self._with_links(request, link_channel)
            try:
                # An approver (a terminal prompt, a slow code check) never outlives the approval: past expiry the
                # request is deferred and lazy expiry decides.
                until_expiry = parse_iso(current.expires_at) - env.clock.now()
                result = await within(
                    env.clock, until_expiry, approver.review(request, ApproverContext(current, wait, self._channels))
                )
            except ClockTimeout:
                result = Deferred()
            except (asyncio.CancelledError, KeyboardInterrupt):
                raise
            except Exception as e:
                err = HitlError("hitl.channel_failed", f'Approver "{name}" failed: {e}')
                err.__cause__ = e
                self._report(err)
                return await self._deny_system(
                    env, current, "hitl.no_approver", f'The approval request could not be delivered to "{name}"'
                )
            if isinstance(result, Deferred):
                if result.deliveries:
                    current = await self._record_deliveries(env, current, name, result)
                continue
            review = (
                result.model_copy(update={"by": f"auto:{name}"})
                if approver.kind == "code" and env.fake is None
                else result
                if result.by is not None
                else result.model_copy(update={"by": f"auto:{name}"})
            )
            out = await self._respond_in(
                env,
                current.id,
                review,
                trusted=env.fake is not None,
                via="code" if approver.kind == "code" else "channel",
            )
            if out.status == "not_found" or out.approval is None:
                break
            current = out.approval
            if out.status == "rejected":
                self._logger.warning("review from %s was rejected (%s)", review.by, out.code)
        return (await self._load(env, current.id)) or current

    async def _with_links(self, request: ApprovalRequest, ch: Links) -> ApprovalRequest:
        try:
            links = dict(await ch.links(request))
        except Exception as e:
            err = HitlError("hitl.channel_failed", f"Could not sign {cast('Channel', ch).name} links")
            err.__cause__ = e
            self._report(err)
            return request
        return request.model_copy(update={"links": links}) if links else request

    def _default_channel_name(self) -> str | None:
        ch = self._default_channel_obj()
        return ch.name if ch is not None else None

    def _check_shared_secrets(self, policy: Policy) -> None:
        """N6: a quorum over a shared-secret webhook channel can never be met by distinct people: a load error."""
        kinds = {c.name: str(getattr(c, "kind", "") or "") for c in self._channels.values()}
        found = lint_policy(policy, channel_kinds=kinds, default_channel=self._default_channel_name())
        errors = [f for f in found if f.code == "shared_secret_quorum"]
        if errors:
            raise PolicyError(
                [
                    SpecIssue(path=f.path, code=f.code, message=f.message, file=f.file, line=f.line, column=f.column)
                    for f in errors
                ]
            )

    async def _record_deliveries(self, env: _Env, approval: Approval, approver: str, deferred: Deferred) -> Approval:
        a = approval
        for _ in range(MAX_CAS_RETRIES):
            at = iso_timestamp(env.clock.now())
            added = tuple(Delivery(channel=d.channel, approver=approver, at=at, ref=d.ref) for d in deferred.deliveries)
            out = await self._io(
                env.store.update(
                    a.model_copy(update={"version": a.version + 1, "deliveries": (*a.deliveries, *added)}), a.version
                )
            )
            if not isinstance(out, Conflict):
                return out
            if out.current is None:
                return a
            a = out.current
        return a

    async def _deny_system(self, env: _Env, approval: Approval, code: str, message: str) -> Approval:
        a: Approval | None = approval
        for _ in range(MAX_CAS_RETRIES):
            if a is None:
                break
            if a.status != "pending":
                return a
            nxt = a.model_copy(
                update={
                    "status": "denied",
                    "version": a.version + 1,
                    "decided_at": iso_timestamp(env.clock.now()),
                    "decided_by": "system",
                    "message": message,
                    "denied_code": code,
                }
            )
            out = await self._io(env.store.update(nxt, a.version))
            if not isinstance(out, Conflict):
                await self._finalize(env, out)
                return out
            a = out.current
        return a or approval

    # ---------------------------------------------------------------- waiting and settling

    async def _wait_for_decision(self, env: _Env, approval_id: str) -> Approval:
        lo, hi = (1.0, 5.0) if env.fake is not None else self._poll_ms
        delay = lo
        watcher: AsyncIterator[Approval] | None = (
            env.store.watch(approval_id) if isinstance(env.store, WatchableStore) else None
        )
        pending_next: asyncio.Future[Approval] | None = None
        last_pull = env.clock.now()
        with span("viewport.hitl.approval.wait", {"viewport.hitl.approval_id": approval_id}):
            try:
                while True:
                    # Subscribe before reading: a decision landing between the read and the wait still wakes us.
                    if watcher is not None and pending_next is None:
                        pending_next = asyncio.ensure_future(anext(watcher))
                        await asyncio.sleep(0)  # let the watcher register its listener
                    a = await self._load(env, approval_id)
                    if a is None:
                        raise _StoreFailure(HitlError("hitl.not_found", f"approval {approval_id} disappeared"))
                    if not is_terminal(a.status) and env.clock.now() - last_pull >= self._status_every_ms:
                        last_pull = env.clock.now()
                        a = await self._pull_status(env, a)
                    if is_terminal(a.status):
                        return a
                    until_expiry = parse_iso(a.expires_at) - env.clock.now()
                    ms = max(1.0, min(delay, until_expiry + 1 if until_expiry > 0 else 1))
                    waits: set[asyncio.Future[Any]] = {asyncio.ensure_future(sleep_on(env.clock, ms))}
                    if pending_next is not None:
                        waits.add(pending_next)
                    done, rest = await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
                    for f in rest:
                        if f is not pending_next:
                            f.cancel()
                    if pending_next is not None and pending_next in done:
                        pending_next = None
                    delay = min(delay * 2, hi)
            finally:
                if pending_next is not None:
                    pending_next.cancel()
                    with contextlib.suppress(BaseException):
                        await pending_next
                if watcher is not None and hasattr(watcher, "aclose"):
                    with contextlib.suppress(BaseException):
                        await cast("Any", watcher).aclose()

    async def _settle(
        self, env: _Env, approval0: Approval, action: Action, frozen: _Frozen, opts: _Opts, depth: int
    ) -> Authorization:
        approval = approval0
        if approval.status == "pending" and opts.wait:
            approval = await self._wait_for_decision(env, approval.id)
        if approval.status == "pending":
            return Authorization(
                status="pending",
                action=action,
                args=frozen.args.args,
                decision=self._decision_from_record(approval),
                approval=approval,
                message=f"Waiting for approval {approval.id}",
            )
        if approval.status != "approved":
            status = cast("AuthorizationStatus", approval.status)
            d = self._decision_from_record(approval)
            code = approval.extra("denied_code")
            return self._refuse(
                action,
                d,
                code if isinstance(code, str) else None,
                self._refusal_message(approval, d, status),
                approval,
                status,
            )
        if not opts.consume:
            args = approval.granted_args if approval.granted_args is not None else frozen.args.args
            return Authorization(
                status="approved",
                action=action,
                args=args,
                decision=self._decision_from_record(approval),
                approval=approval,
            )
        return await self._consume(env, approval, action, frozen, opts, depth)

    def _decision_from_record(self, a: Approval) -> Decision:
        return Decision(
            effect=a.decision.effect,
            rules=a.decision.rules,
            reason=a.decision.reason or "",
            risk=a.decision.risk,
            requirements=a.requirements,
            policy_digest=a.decision.policy_digest,
            edits=a.edits,
            timeout_ms=max(0, round(parse_iso(a.expires_at) - parse_iso(a.requested_at))),
            on_timeout=a.on_timeout,
        )

    async def _pull_status(self, env: _Env, approval: Approval) -> Approval:
        """Status pull (Console H7): ask each delivery's channel (when it has ``status``) for answers it holds, and
        apply them through ``respond`` (idempotent by review id). Failures are logged; nothing is assumed."""
        if env.fake is not None:
            return approval
        changed = False
        for d in approval.deliveries:
            ch = self._channel_named(d.channel)
            if not isinstance(ch, Statuses):
                continue
            query = StatusQuery(approval.id, approval.granted_digest or approval.action_digest, d)
            try:
                reviews = await ch.status(query)
            except Exception:
                self._logger.warning("status pull from %s failed (approval %s)", d.channel, approval.id, exc_info=True)
                continue
            for review in reviews:
                rid: object = getattr(review, "id", None)
                if not isinstance(rid, str) or not rid:
                    self._logger.warning("%s returned a review without an id; ignored", d.channel)
                    continue
                try:
                    out = await self._respond_in(env, approval.id, review, trusted=False, via="channel")
                except _StoreFailure:
                    raise
                except Exception:
                    self._logger.warning("a review pulled from %s was invalid", d.channel, exc_info=True)
                    continue
                if out.status == "accepted":
                    changed = True
        if not changed:
            return approval
        latest = await self._load(env, approval.id)
        return latest if latest is not None else approval

    async def _consume(
        self, env: _Env, approval: Approval, action: Action, frozen: _Frozen, opts: _Opts, depth: int
    ) -> Authorization:
        """Consume (DESIGN 5.2), the last check before the side effect: (1) the args about to run digest to the
        approved action, (2) the current policy re-evaluated with fresh facts still grants it, (3) limits are
        reserved, (4) ``consumed_at`` is set with compare-and-set. A stale approval past ``use_by`` is asked again."""
        # A respond in this process still writing its receipts goes first: the chain reads decided, then consumed.
        await self._after_recording(approval.id)
        now = env.clock.now()
        recorded = self._decision_from_record(approval)
        if approval.consumed_at is not None:
            return self._refuse(action, recorded, "hitl.already_used", "This approval was already used", approval)
        if approval.use_by is not None and now > parse_iso(approval.use_by):
            if depth > 2:
                return self._refuse(
                    action, recorded, "hitl.approval_stale", "The approval was not used in time", approval, "expired"
                )
            fresh_approval = self._new_approval(
                env,
                action,
                frozen,
                self._evaluate_with(
                    env, action, await self._facts(env, action, frozen), opts, frozen.args.secret_paths
                ),
                f"{approval.idempotency_key}~{approval.id}",
                opts,
                await self._redact_key_for(env, action.tenant),
            )
            created = await self._io(env.store.create_or_get(fresh_approval))
            sup = await self._io(
                env.store.update(
                    approval.model_copy(update={"version": approval.version + 1, "superseded_by": created.approval.id}),
                    approval.version,
                )
            )
            if isinstance(sup, Conflict):
                self._logger.debug("superseding raced; continuing with the new approval")
            nxt = created.approval
            if created.created:
                await self._receipt(env, self._approval_entry("approval_requested", nxt), required=True)
                nxt = await self._solicit(env, nxt, wait=opts.wait)
            return await self._settle(env, nxt, action, frozen, opts, depth + 1)
        # 1. The action presented now must be the approved one.
        try:
            presented = self._digest_for(action, approval)
        except ViewportError:
            presented = ""
        if presented not in (approval.action_digest, approval.granted_digest):
            return self._refuse(
                action, recorded, "hitl.digest_mismatch", "The action differs from what was approved", approval
            )
        run_args = approval.granted_args if approval.granted_args is not None else frozen.args.args
        run_action = action.model_copy(update={"args": run_args})
        # 2. Re-evaluate the current policy on what will run.
        fresh = self._evaluate_with(
            env,
            run_action,
            await self._facts(
                env, run_action, self._freeze(env, run_action, approval.nonce), "approved", opts.tool_call_id
            ),
            opts,
            frozen.args.secret_paths,
        )
        await self._receipt(
            env, {**self._decision_entry(run_action, None, fresh, "consume"), "approval_id": approval.id}, required=True
        )
        if fresh.effect == "deny":
            return self._refuse(
                run_action, fresh, "hitl.policy_changed", self._refusal_message(None, fresh, "denied"), approval
            )
        if fresh.effect == "ask":
            have = {(rule, r.approver) for r in approval.requirements for rule in requirement_rules(r)}
            added = [
                r for r in fresh.requirements if any((rule, r.approver) not in have for rule in requirement_rules(r))
            ]
            if added:
                if depth > 2:
                    return self._refuse(
                        run_action, fresh, "hitl.policy_changed", "The policy keeps changing; not approved", approval
                    )
                reopened = await self._reopen(env, approval, added)
                solicited = await self._solicit(env, reopened, wait=opts.wait)
                return await self._settle(env, solicited, action, frozen, opts, depth + 1)
        # 3. Reserve limits. Limits that triggered this ask were approved by a human: record without checking.
        limited = {
            *fresh.limited,
            *approval.decision.rules,
            *(rule for r in approval.requirements if r.satisfied for rule in requirement_rules(r)),
        }
        reserved = await self._reserve(env, run_action, fresh, limited)
        if reserved is None:
            if depth > 2:
                return self._refuse(
                    run_action, fresh, "hitl.limit_contention", "Limit usage changed while authorizing", approval
                )
            latest = (await self._load(env, approval.id)) or approval
            return await self._consume(env, latest, action, frozen, opts, depth + 1)
        # 4. Single use. The execution is recorded first, so a crash before the approval is marked used is recovered
        # by a re-entry under the same key (which then marks it).
        put = await self._put_execution(
            env,
            opts.execution_key,
            run_action,
            frozen.digest,
            self._decision_from_record(approval),
            approval.id,
            reserved,
            opts.tool_call_id,
            reentrant=opts.explicit_key,
        )
        if not put.created:
            await self._release_all(env, reserved.ids)
            return await self._reenter(env, put.execution, action, frozen)
        marked = await self._mark_used(env, approval, put.execution.key)
        if marked is None:
            await self._io(env.store.delete_execution(put.execution.key))
            await self._release_all(env, reserved.ids)
            return self._refuse(action, recorded, "hitl.already_used", "This approval was already used", approval)
        return self._granted(put.execution, run_action, run_args, self._decision_from_record(marked), marked)

    async def _mark_used(self, env: _Env, approval: Approval, key: str) -> Approval | None:
        """CAS ``consumed_at`` (and the execution key that used it). ``None`` when another execution used it."""
        current = approval
        for _ in range(MAX_CAS_RETRIES):
            if current.consumed_at is not None:
                return current if current.extra("execution_key") == key else None
            if current.status != "approved":
                return None
            nxt = current.model_copy(
                update={
                    "version": current.version + 1,
                    "consumed_at": iso_timestamp(env.clock.now()),
                    "execution_key": key,
                }
            )
            out = await self._io(env.store.update(nxt, current.version))
            if not isinstance(out, Conflict):
                return out
            if out.current is None:
                return None
            current = out.current
        raise _StoreFailure(HitlError("hitl.contention", "too much contention consuming the approval"))

    async def _put_execution(
        self,
        env: _Env,
        key: str | None,
        action: Action,
        digest: str,
        decision: Decision,
        approval_id: str | None,
        reservations: _Reserved,
        tool_call_id: str | None = None,
        *,
        reentrant: bool = False,
    ) -> ExecutionPut:
        fields = self._action_fields(action, None)
        history = history_for(env.policy.invariants, action, tool_call_id)
        execution = Execution(
            key=key if key is not None else self._ids.next("exe"),
            approval_id=approval_id,
            action_digest=digest,
            reservations=reservations.ids,
            held=reservations.held,
            status="consumed",
            owner=new_id("own"),
            lease_until=env.clock.now() + self._execution_lease_ms,
            reentrant=reentrant,
            consumed_at=iso_timestamp(env.clock.now()),
            decision=DecisionRecord(
                effect=decision.effect,
                rules=decision.rules,
                reason=decision.reason,
                risk=decision.risk,
                policy_digest=decision.policy_digest,
            ),
            action=ExecutionAction.model_validate(
                {**fields["action"], **({"tenant": fields["tenant"]} if "tenant" in fields else {})}
            ),
            history=ExecutionHistory(scopes=tuple(history[0]), event=history[1]) if history is not None else None,
        )
        # F3: write-ahead history while the store is up: a pending entry per scope, finalized at settle. Written before
        # the execution record, which remembers whether it landed (wal); if not, settle appends instead (and a lost
        # append taints the scope).
        if execution.history is not None and env.policy.invariants:
            h = execution.history
            o = self._invariant_options
            landed = True
            for scope in h.scopes:
                try:
                    await env.store.append_history(
                        HistoryEntry(
                            id=f"wal:{execution.key}:{scope}",
                            scope=scope,
                            at=env.clock.now(),
                            event={**h.event, "pending": True, "execution_key": execution.key},
                        ),
                        now=env.clock.now(),
                        retention_ms=parse_duration(o.retention) if o.retention is not None else None,
                        max_entries=o.max_entries,
                    )
                except Exception as e:
                    landed = False
                    self._logger.warning("write-ahead history failed; it is appended at settle (%s)", _error_type(e))
                    break
            if landed:
                execution = execution.model_copy(update={"wal": True})
        try:
            put = await env.store.put_execution(execution, lease_ms=self._execution_lease_ms)
        except Exception as e:
            await self._release_all(env, reservations.ids)
            raise _StoreFailure(e) from e
        # M1: reservations of a consumed execution do not expire while it is unsettled.
        hold = getattr(env.store, "hold", None)
        if put.created and hold is not None:
            for rid in reservations.ids:
                try:
                    await hold(rid)
                except Exception as e:
                    self._logger.warning(
                        "could not hold a reservation; settle and sweep still commit it (%s)", _error_type(e)
                    )
        return put

    async def _reenter(self, env: _Env, execution: Execution, action: Action, frozen: _Frozen) -> Authorization:
        """A consume under an existing execution key: the same grant, no new reservations, no single-use re-check.
        Only host-passed keys are re-entrant; a derived key is leased to one caller at a time (C1)."""
        decision = Decision(
            effect=execution.decision.effect,
            rules=execution.decision.rules,
            reason=execution.decision.reason or "",
            risk=execution.decision.risk,
            requirements=(),
            policy_digest=execution.decision.policy_digest,
        )
        if execution.action_digest != frozen.digest or execution.action.tenant != action.tenant:
            return self._refuse(
                action, decision, "hitl.execution_key_mismatch", "This execution key was used for a different action"
            )
        # A settled execution already ran: re-granting it would turn a replay into a second side effect.
        if execution.status == "settled":
            message = (
                "This approval was already used"
                if execution.approval_id
                else "This execution already ran and was settled"
            )
            return self._refuse(action, decision, "hitl.already_used", message)
        # C1: a key the gate derived is held by one caller at a time. While its lease is live a second consume is
        # refused (retryable); after the lease, the next consume takes it over by compare-and-set (exactly one wins).
        if execution.reentrant is not True:
            # The store decides whether the lease ran out (on its own clock where it has one, N3).
            in_progress = "This call is already executing elsewhere; retry after it settles"
            take = getattr(env.store, "takeover_execution", None)
            taken = (
                cast(
                    "Execution | None",
                    await self._io(
                        take(
                            execution.key,
                            execution.owner,
                            new_id("own"),
                            self._execution_lease_ms,
                            now=env.clock.now(),
                            expired=True,
                        )
                    ),
                )
                if take is not None
                else None
            )
            if taken is None:
                return self._refuse(action, decision, "hitl.execution_in_progress", in_progress)
            execution = taken
        if execution.approval_id is None:
            return self._granted(execution, action, frozen.args.args, decision, None)
        approval = await self._io(env.store.get(execution.approval_id))
        marked = await self._mark_used(env, approval, execution.key) if approval is not None else None
        if marked is None:
            await self._io(env.store.delete_execution(execution.key))
            await self._release_all(env, execution.reservations)
            return self._refuse(action, decision, "hitl.already_used", "This approval was already used", approval)
        args = marked.granted_args if marked.granted_args is not None else frozen.args.args
        return self._granted(execution, action, args, self._decision_from_record(marked), marked)

    async def _reopen(self, env: _Env, approval: Approval, added: Sequence[Requirement]) -> Approval:
        """New requirements appeared at consume: back to pending until they are met."""
        a = approval
        for _ in range(MAX_CAS_RETRIES):
            nxt = a.model_copy(
                update={
                    "status": "pending",
                    "version": a.version + 1,
                    "requirements": (*a.requirements, *(r.model_copy(update={"satisfied": False}) for r in added)),
                    "decided_at": None,
                    "decided_by": None,
                    "use_by": None,
                    "expires_at": iso_timestamp(env.clock.now() + self._use_by_ms(a)),
                }
            )
            out = await self._io(env.store.update(nxt, a.version))
            if not isinstance(out, Conflict):
                return out
            if out.current is None:
                raise _StoreFailure(HitlError("hitl.not_found", "approval disappeared"))
            a = out.current
        raise _StoreFailure(HitlError("hitl.contention", "too much contention reopening the approval"))

    async def _reserve(
        self, env: _Env, action: Action, decision: Decision, approved_limits: frozenset[str] | set[str] = frozenset()
    ) -> _Reserved | None:
        """Reserve every limit whose rule matches. The reservations, or ``None`` (exceeded) after releasing them."""
        ids: list[str] = []
        held: list[HeldReservation] = []
        now = env.clock.now()
        for rule in env.policy.rules:
            if rule.limit is None or not rule_scope_matches(rule, action):
                continue
            amount = limit_amount(rule, action) or 0
            unchecked = rule.effect == "allow" or rule.id in decision.limited or rule.id in approved_limits
            try:
                r = await env.store.reserve(
                    key=self._limit_key(rule, action),
                    amount=amount,
                    max=math.inf if unchecked else rule.limit.max,
                    window_ms=rule.limit.per_ms,
                    ttl_ms=self._reservation_ttl_ms,
                    now=now,
                )
            except Exception as e:
                await self._release_all(env, ids)
                raise _StoreFailure(e) from e
            if not r.ok or r.id is None:
                await self._release_all(env, ids)
                return None
            ids.append(r.id)
            held.append(HeldReservation(id=r.id, key=self._limit_key(rule, action), amount=amount, at=now))
        if env.policy.invariants:
            try:
                inv_ids, exceeded = await reserve_invariants(
                    env.store, env.policy.invariants, action, now, self._reservation_ttl_ms, approved_limits, held
                )
            except Exception as e:
                await self._release_all(env, ids)
                raise _StoreFailure(e) from e
            ids.extend(inv_ids)
            if exceeded:
                await self._release_all(env, ids)
                return None
        return _Reserved(tuple(ids), tuple(held))

    async def _remember(
        self,
        env: _Env,
        enabled: bool,
        write: Callable[[HistoryOptions], Awaitable[None]],
        about: Mapping[str, Any],
    ) -> None:
        """Append invariant history. The outcome already happened, so a failure never changes it: the first attempt
        is inline, then retries run in the background with backoff on the clock, and a final failure is reported as
        ``hitl.history_lost`` to on_error and to the event sink (later invariant checks may not see this event)."""
        if not enabled:
            return
        o = self._invariant_options
        opts = HistoryOptions(
            max_entries=o.max_entries,
            retention_ms=parse_duration(o.retention) if o.retention is not None else None,
        )
        try:
            await write(opts)
            return
        except Exception as e:
            self._logger.warning("invariant history could not be written; retrying (%s)", _error_type(e))

        async def retry() -> None:
            delay = 100.0
            last: Exception | None = None
            for _ in range(3):
                with contextlib.suppress(Exception):
                    await sleep_on(env.clock, delay)
                delay *= 2
                try:
                    await write(opts)
                    return
                except Exception as e:
                    last = e
            # R4: the scopes it was for are tainted, so their invariants deny until an operator clears them.
            scopes = list(about.get("scopes", ()))
            for scope in scopes:
                self._tainted_scopes.add(scope)
            taint = getattr(env.store, "taint", None)
            if taint is not None:
                # F3: the taint must reach the store for other processes; the same outage may block it, so retry with
                # backoff on the clock (1 s doubling to 60 s, 12 attempts) until it lands.
                async def record_taint() -> None:
                    wait = 1000.0
                    for _ in range(12):
                        try:
                            for scope in scopes:
                                await taint(scope, "hitl.history_lost")
                            return
                        except Exception as e:
                            self._logger.warning(
                                "could not record a history taint in the store; retrying (%s)", _error_type(e)
                            )
                        with contextlib.suppress(Exception):
                            await sleep_on(env.clock, wait)
                        wait = min(wait * 2, 60_000.0)

                self._track(record_taint())
            err = HitlError(
                "hitl.history_lost", "Invariant history for an action was lost after retries", details=dict(about)
            )
            err.__cause__ = last
            self._report(err)
            event: dict[str, Any] = {"type": "hitl.history_lost", "tool_name": about["tool"]}
            if "call_id" in about:
                event["call_id"] = about["call_id"]
            with contextlib.suppress(Exception):  # a broken sink never changes an outcome
                emit(cast("Any", event), sink=self._sink)

        self._track(retry())

    async def _finalize_history(self, env: _Env, ex: Execution, ok: bool) -> bool:
        """F3: finalize the execution's write-ahead entries in place. True when every scope's entry was finalized;
        False when any was missing (it is appended instead). A store error leaves them pending, which stays
        conservative."""
        h = ex.history
        update = getattr(env.store, "update_history", None)
        if h is None or update is None or ex.wal is not True:
            return False
        event = {**h.event, "ok": ok}
        try:
            for scope in h.scopes:
                if not await update(f"wal:{ex.key}:{scope}", event):
                    return False
        except Exception as e:
            self._logger.warning(
                "could not finalize write-ahead history; it stays pending (conservative) (%s)", _error_type(e)
            )
        return True

    async def _release_all(self, env: _Env, ids: Sequence[str]) -> None:
        for rid in ids:
            try:
                await env.store.release(rid)
            except Exception:
                self._logger.warning("could not release a limit reservation; it expires on its own", exc_info=True)

    def _granted(
        self,
        execution: Execution,
        action: Action,
        args: Any,  # noqa: ANN401 - args are any JSON
        decision: Decision,
        approval: Approval | None,
    ) -> Authorization:
        key = execution.key
        tenant = execution.action.tenant
        owner = execution.owner if execution.reentrant is not True else None

        async def settle(ok: bool, error: BaseException | None) -> None:
            await self.settle(
                key,
                ok=ok,
                error_type=_error_type(error) if not ok and error is not None else None,
                tenant=tenant,
                owner=owner,
            )

        leased: dict[str, Any] = {}
        if owner is not None:
            env = self._env()
            leased = {
                "renew": lambda: self._renew_for(env, key, owner),
                "keep_alive": lambda: self._keep_alive(env, key, owner),
            }
        return Authorization(
            status="approved" if approval is not None else "allowed",
            action=action,
            args=args,
            decision=decision,
            approval=approval,
            consumed=True,
            settle=settle,
            execution_key=key,
            **leased,
        )

    async def renew(self, execution_key: str, *, owner: str) -> bool:
        """Extend a derived key's lease while its owner still holds it (N2): compare-and-set on the owner. False when
        the lease was lost (taken over, settled or unknown)."""
        return await self._renew_for(self._env(), execution_key, owner)

    async def _renew_for(self, env: _Env, key: str, owner: str) -> bool:
        return await self._try_renew(env, key, owner) == "renewed"

    async def _try_renew(self, env: _Env, key: str, owner: str) -> Literal["renewed", "lost", "error"]:
        """``lost`` is definite (another owner, settled, unknown, or no takeover support); ``error`` is retried."""
        take = getattr(env.store, "takeover_execution", None)
        if take is None:
            return "lost"
        try:
            renewed = await take(key, owner, owner, self._execution_lease_ms, now=env.clock.now(), expired=False)
        except Exception as e:
            self._logger.warning("could not renew an execution lease; retrying (%s)", _error_type(e))
            return "error"
        return "renewed" if renewed is not None else "lost"

    def _keep_alive(self, env: _Env, key: str, owner: str) -> Callable[[], None]:
        """Renew every ``execution_lease / 3`` on the clock until stopped or the lease is lost (R2: a failed renewal is
        retried with backoff until the lease would end; only a definite loss or completion stops it). Returns the
        stop function."""
        every = max(1.0, math.floor(self._execution_lease_ms / 3))

        async def loop() -> None:
            lease_end = env.clock.now() + self._execution_lease_ms
            wait = every
            backoff = min(1000.0, every)
            while True:
                await sleep_on(env.clock, wait)
                r = await self._try_renew(env, key, owner)
                if r == "lost":
                    return
                if r == "renewed":
                    lease_end = env.clock.now() + self._execution_lease_ms
                    wait = every
                    backoff = min(1000.0, every)
                    continue
                left = lease_end - env.clock.now()
                if left <= 0:
                    return
                wait = max(1.0, min(backoff, left))
                backoff = min(backoff * 2, every)

        # A blocking sync tool on this event loop would starve a renewal scheduled here, and the lease would lapse
        # while the effect still runs. On the system clock, renew from the gate's background thread instead; a fake
        # clock (tests, fake_approvals) is driven from this loop, so renewals stay on it.
        if env.fake is None and isinstance(env.clock, type(SYSTEM_CLOCK)):
            cancel = self.sync._submit(loop())  # pyright: ignore[reportPrivateUsage]
        else:
            cancel = self._track(loop())

        def stop() -> None:
            cancel()

        return stop

    async def settle(
        self,
        execution_key: str,
        *,
        ok: bool,
        error_type: str | None = None,
        tenant: str | None = None,
        owner: str | None = None,
    ) -> ExecutionSettled:
        """Settle an execution (D1): commit (ok) or release (failed) its reservations, append invariant history and
        write the ``executed`` receipt, exactly once across processes sharing the store. Idempotent: ``changed`` is
        False when it was already settled. Execution keys are tenant-scoped: pass the action's ``tenant``. Unknown key
        (or another tenant's): ``HitlError("hitl.unknown_execution")``. A key the gate derived (leased) is settled
        only by its current ``owner`` (the Authorization passes it); a non-owner gets ``changed=False`` with
        ``reason="hitl.execution_lost"``, reported to on_error, so a stale holder never settles the winner's (N2)."""
        return await self._settle_as(execution_key, ok=ok, error_type=error_type, tenant=tenant, owner=owner)

    async def _settle_as(
        self,
        execution_key: str,
        *,
        ok: bool,
        error_type: str | None,
        tenant: str | None,
        owner: str | None,
        system: bool = False,
    ) -> ExecutionSettled:
        env = self._env()
        try:
            found = await env.store.get_execution(execution_key)
        except Exception as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e
        if found is not None and found.action.tenant != tenant:
            raise HitlError("hitl.unknown_execution", f"No execution {execution_key}")
        leased = found is not None and found.reentrant is not True and not system

        def lost(execution: Execution) -> ExecutionSettled:
            err = HitlError(
                "hitl.execution_lost",
                f"This process no longer holds execution {execution_key}; its settle is refused",
                details={"execution_key": execution_key},
            )
            self._report(err)
            return ExecutionSettled(execution, False, "hitl.execution_lost")

        if leased and found is not None and found.status == "consumed" and (owner is None or owner != found.owner):
            return lost(found)
        # Only pass the newer conditions when they apply, so stores written before them keep working.
        extra: dict[str, Any] = {}
        if leased and owner is not None:
            extra["owner"] = owner
        if system:
            extra["lease_expired_by"] = env.clock.now()
        try:
            out = await env.store.settle_execution(
                execution_key, ok=ok, settled_at=iso_timestamp(env.clock.now()), error_type=error_type, **extra
            )
        except Exception as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e
        if out is None:
            raise HitlError("hitl.unknown_execution", f"No execution {execution_key}")
        if not out.changed and leased and out.execution.status == "consumed":
            return lost(out.execution)
        if not out.changed:
            return out
        ex = out.execution
        # M1: an effect that ran (ok), or may have run (sweep of an unsettled execution), counts.
        commit = ok or error_type == "hitl.unsettled"
        held = {h.id: h for h in ex.held or ()}
        for rid in ex.reservations:
            try:
                if commit:
                    await env.store.commit(rid, env.clock.now(), held.get(rid))
                else:
                    await env.store.release(rid)
            except Exception:
                self._logger.warning("limit reservation could not be settled; it expires on its own", exc_info=True)
        if ex.history is not None and await self._finalize_history(env, ex, ok):
            pass  # finalized in place
        elif ex.history is not None:
            h = ex.history
            await self._remember(
                env,
                True,
                lambda o: append_history_event(
                    env.store, h.scopes, h.event, ok=ok, now=env.clock.now(), ids=self._ids, options=o
                ),
                _about(ex.action.tool, ex.action.call_id, h.scopes),
            )
        await self._executed_receipt(env, ex, ok, error_type)
        return out

    async def _executed_receipt(self, env: _Env, ex: Execution, ok: bool, error_type: str | None) -> None:
        """The ``executed`` entry cannot fail the call (the side effect happened): retried, then reported as
        ``hitl.receipt_lost``."""
        if env.receipts is None:
            return
        act = ex.action.to_json()
        tenant = act.pop("tenant", None)
        entry: dict[str, Any] = {"kind": "executed", "action": act}
        if tenant is not None:
            entry["tenant"] = tenant
        if ex.approval_id:
            entry["approval_id"] = ex.approval_id
        entry["execution_key"] = ex.key
        entry["ok"] = ok
        if not ok and error_type is not None:
            entry["error_type"] = error_type
        try:
            await env.receipts.append(entry, attempts=4, backoff_ms=25)
        except Exception as e:
            err = HitlError("hitl.receipt_lost", "The executed receipt could not be written")
            err.__cause__ = e
            self._report(err)

    # ---------------------------------------------------------------- receipts

    @staticmethod
    def _action_fields(action: Action, frozen: _Frozen | None) -> dict[str, Any]:
        try:
            args_digest = frozen.args.digest if frozen is not None else freeze_args(action.args).digest
        except ViewportError:
            args_digest = "sha256:unavailable"
        a: dict[str, Any] = {"tool": action.tool, "args_digest": args_digest}
        if frozen is not None:
            a["action_digest"] = frozen.digest
        if action.call_id is not None:
            a["call_id"] = action.call_id
        if action.actor is not None:
            a["actor_id"] = action.actor.id
        out: dict[str, Any] = {"action": a}
        if action.tenant is not None:
            out["tenant"] = action.tenant
        return out

    def _decision_entry(
        self,
        action: Action,
        frozen: _Frozen | None,
        d: Decision,
        phase: Literal["authorize", "consume"],
        code: str | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "kind": "decision",
            "phase": phase,
            **self._action_fields(action, frozen),
            "policy_digest": d.policy_digest,
            "rules": list(d.rules),
            "effect": d.effect,
            "risk": d.risk,
        }
        if code:
            entry["code"] = code
        return entry

    @staticmethod
    def _approval_entry(kind: Literal["approval_requested", "approval_decided"], a: Approval) -> dict[str, Any]:
        act: dict[str, Any] = {"tool": a.action.tool, "args_digest": a.args_digest, "action_digest": a.action_digest}
        if a.action.call_id is not None:
            act["call_id"] = a.action.call_id
        if a.action.actor is not None:
            act["actor_id"] = a.action.actor.id
        entry: dict[str, Any] = {"kind": kind, "approval_id": a.id, "action": act}
        if a.tenant is not None:
            entry["tenant"] = a.tenant
        entry.update(
            policy_digest=a.decision.policy_digest,
            rules=list(a.decision.rules),
            effect=a.decision.effect,
            risk=a.decision.risk,
            status=a.status,
        )
        if a.decided_by:
            entry["decided_by"] = a.decided_by
        if a.granted_digest:
            entry["granted_digest"] = a.granted_digest
        return entry

    async def _after_recording(self, approval_id: str) -> None:
        """Wait (briefly, in real time) for a respond in this process to finish writing its receipts."""
        loop = asyncio.get_running_loop()
        for fut in list(self._recording.get(approval_id, ())):
            if fut.get_loop() is loop and not fut.done():
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(asyncio.shield(fut), 5)

    async def _finalize(self, env: _Env, a: Approval) -> None:
        """After every terminal transition: receipt, grants, hooks, channel updates. Hooks never change outcomes."""
        if not is_terminal(a.status):
            return
        await self._receipt(env, self._approval_entry("approval_decided", a), required=False)
        if a.status == "approved":
            await self._remember_grants(env, a)
        for hook in list(self._decided_hooks):
            try:
                await _maybe(hook(a))
            except Exception as e:
                self._logger.warning("an on_decided hook raised; retrying (approval %s)", a.id, exc_info=True)
                self._track(self._retry_hook(env, hook, a, e))
        if env.fake is not None:
            return
        by_channel: dict[str, list[Delivery]] = {}
        for d in a.deliveries:
            by_channel.setdefault(d.channel, []).append(d)
        for name, deliveries in by_channel.items():
            ch = self._channel_named(name)
            if not isinstance(ch, Updates):
                continue
            try:
                await ch.update(a, deliveries)
            except Exception as e:
                err = HitlError("hitl.channel_failed", f"Could not update the {name} message")
                err.__cause__ = e
                self._report(err)

    def _track(self, coro: Coroutine[Any, Any, None]) -> Callable[[], object]:
        """Run ``coro`` in the background (``idle()`` awaits it). Returns a function that cancels it."""
        handoff = _BACKGROUND.get()
        if handoff is not None:
            return handoff(coro)
        task = asyncio.ensure_future(coro)
        self._background.add(task)
        task.add_done_callback(self._background.discard)
        return task.cancel

    async def idle(self) -> None:
        """Return when background work (``on_decided`` retries) has finished. Await it before shutting down; with
        a FakeClock, advance the clock first, since retries sleep on it. ``gate.sync`` forms do this for you."""
        loop = asyncio.get_running_loop()
        while mine := [t for t in self._background if t.get_loop() is loop and not t.done()]:
            await asyncio.gather(*mine, return_exceptions=True)

    async def _retry_hook(self, env: _Env, hook: Callable[[Approval], object], a: Approval, first: Exception) -> None:
        """At-least-once ``on_decided``: retried with doubling backoff on the clock, then ``hitl.hook_failed``."""
        attempts = max(1, int(self._hook_retry.attempts))
        delay = parse_duration(self._hook_retry.backoff)
        last: Exception = first
        for attempt in range(2, attempts + 1):
            with contextlib.suppress(Exception):
                await sleep_on(env.clock, delay)
            delay = min(delay * 2, 300_000)
            try:
                await _maybe(hook(a))
                return
            except Exception as e:
                last = e
                self._logger.warning(
                    "an on_decided hook raised; retrying (approval %s, attempt %d)", a.id, attempt, exc_info=True
                )
        err = HitlError(
            "hitl.hook_failed",
            f"An on_decided hook failed {attempts} times for {a.id}",
            details={"approval_id": a.id, "attempts": attempts},
        )
        err.__cause__ = last
        self._report(err)

    async def _remember_grants(self, env: _Env, a: Approval) -> None:
        rules = {r.id: r for r in env.policy.rules}
        ungrantable = next(
            (
                q
                for q in a.requirements
                if any((rule := rules.get(rid)) is not None and not rule.grants for rid in requirement_rules(q))
            ),
            None,
        )
        for r in a.reviews:
            if r.answer != "approve" or r.remember is None:
                continue
            if ungrantable is not None:
                self._logger.warning(
                    "rule %s says grants: false; the approval is not remembered (approval %s)", ungrantable.rule, a.id
                )
                continue
            try:
                # N1: a grant covers only what this reviewer's own review satisfied (never what others approved).
                assigned, _ = assign_reviews(
                    a,
                    ReviewContext(
                        now=env.clock.now(),
                        use_by_ms=0,
                        approvers=env.policy.approvers,
                        default_channel=self._default_channel_name(),
                        code_approvers=frozenset(self._approvers),
                        host_reviewed=self._host_reviewed(env),
                    ),
                )
                slot = assigned.get(r.id)
                own = () if slot is None else a.requirements if slot == -1 else (a.requirements[slot],)
                grant = grant_from(a, r.remember, self._ids.next("grt"), env.clock.now(), own)
                if grant is not None:
                    await env.store.put_grant(grant)
                else:
                    self._logger.warning(
                        "nothing to remember: no key for scope %s, or no quorum-1 requirement this review met "
                        "(approval %s)",
                        r.remember.scope,
                        a.id,
                    )
            except Exception:
                self._logger.warning("could not store a grant", exc_info=True)

    # ---------------------------------------------------------------- respond, cancel, read

    async def respond(
        self,
        approval_id: str,
        review: ReviewInput | Review | Mapping[str, Any],
        *,
        trusted: bool = False,
        via: DecidedVia | None = None,
        for_approver: str | None = None,
    ) -> RespondResult:
        """Record one answer. Compare-and-set, idempotent by ``review.id``. Returns ``accepted``, ``duplicate``,
        ``conflict`` (someone already decided), ``rejected`` (not a member, self approval, wrong digest, expired) or
        ``not_found``. ``trusted`` counts the review for every requirement (trusted resume payloads);
        ``for_approver`` limits it to that approver's requirement (signed web links carry it)."""
        return await self._respond_in(
            self._env(), approval_id, review, trusted=trusted, via=via, for_approver=for_approver
        )

    async def _respond_in(
        self,
        env: _Env,
        approval_id: str,
        raw: ReviewInput | Review | Mapping[str, Any],
        *,
        trusted: bool,
        via: DecidedVia | None,
        for_approver: str | None = None,
    ) -> RespondResult:
        try:
            given = ReviewInput.model_validate(raw.model_dump() if isinstance(raw, Review | ReviewInput) else raw)
        except Exception as e:
            raise HitlError("hitl.review_invalid", "a review needs answer: approve, deny or escalate") from e
        if not given.by:
            raise HitlError(
                "hitl.review_invalid", 'a review needs `by`, the identity of who answered (e.g. "slack:U01ABC")'
            )
        review_id = given.id or self._ids.next("rev")
        for _ in range(MAX_CAS_RETRIES):
            a = await self._load(env, approval_id)
            if a is None:
                return RespondResult("not_found")
            # Membership, edits and re-evaluation use the policy of the approval's own tenant.
            if self._policy is None and not (env.resolved and env.tenant == a.tenant):
                try:
                    env = await self._env_for(a.tenant)
                except _PolicyUnavailable as e:
                    err = self._policy_unavailable(e)
                    return RespondResult("rejected", a, code=err.code, message=err.message)
            fields = given.model_dump()
            fields.update(id=review_id, by=given.by, digest=given.digest or a.target_digest)
            if via is not None:
                fields["decided_via"] = via
            elif trusted:
                fields["decided_via"] = "resume_payload"
            if for_approver is not None:
                fields["for_approver"] = for_approver
            review = Review.model_validate(fields)
            edit: EditCheck | None = None
            if review.answer == "approve" and review.edited_args is not None and a.redacted is True and not a.edits:
                await self._receipt(env, self._response_entry(a, review, "hitl.edits_redacted"), required=False)
                return RespondResult(
                    "rejected",
                    a,
                    code="hitl.edits_redacted",
                    message="Edits are refused: the approver saw redacted args (a rule allows it with edits: redacted)",
                )
            if review.answer == "approve" and review.edited_args is not None and a.edits:
                try:
                    f = freeze_args(review.edited_args)
                    edited = a.action.model_copy(update={"args": f.args})
                    digest = action_digest(edited, f.digest, a.bound_paths, a.nonce)
                    d = self._evaluate_with(
                        env, edited, await self._facts(env, edited, _Frozen(edited, f, digest, a.nonce, a.bound_paths))
                    )
                    edit = EditCheck(
                        args=f.args, digest=digest, effect=d.effect, requirements=d.requirements, reason=d.reason
                    )
                except ViewportError as e:
                    return RespondResult(
                        "rejected", a, code="hitl.invalid_args", message=f"Edited args are not valid JSON: {e.message}"
                    )
            actor_id = a.action.actor.id if a.action.actor is not None else None
            try:
                reviewer_identity = await self._identity(env, review.by)
                actor_identity = await self._identity(env, actor_id) if actor_id is not None else None
            except _IdentityUnavailable as e:
                # H4: who answered cannot be established, so self-approval and membership cannot be checked: reject.
                await self._receipt(env, self._response_entry(a, review, "hitl.identity_unavailable"), required=False)
                return RespondResult("rejected", a, code="hitl.identity_unavailable", message=str(e))
            host_reviewed = self._host_reviewed(env)
            ctx = ReviewContext(
                now=env.clock.now(),
                use_by_ms=self._use_by_ms(a),
                approvers=env.policy.approvers,
                default_channel=(ch.name if (ch := self._default_channel_obj()) is not None else None),
                code_approvers=frozenset(self._approvers),
                reviewer_identity=reviewer_identity,
                actor_identity=actor_identity,
                trusted=trusted,
                edit=edit,
                host_reviewed=host_reviewed,
            )
            outcome = apply_review(a, review, ctx)
            # D3: the host reviewer is asked only after HITL's own checks (digest, expiry, self-approval, declared
            # membership) passed with every host-governed approver provisionally eligible.
            if host_reviewed and not trusted:
                names = [n for n in dict.fromkeys(r.approver for r in a.requirements) if n in host_reviewed]
                pre = apply_review(a, review, replace(ctx, eligibility=dict.fromkeys(names, True)))
                if pre.kind == "accepted":
                    answers = {n: await self._ask_reviewer(env, n, review.by, a) for n in names}
                    outcome = apply_review(a, review, replace(ctx, eligibility=answers))
                else:
                    outcome = pre
            if outcome.kind == "duplicate":
                return RespondResult("duplicate", outcome.approval)
            if outcome.kind == "conflict":
                return RespondResult("conflict", outcome.approval, code=outcome.code, message=outcome.message)
            if outcome.kind == "rejected":
                await self._receipt(env, self._response_entry(a, review, outcome.code), required=False)
                return RespondResult("rejected", outcome.approval, code=outcome.code, message=outcome.message)
            # A consume in this process that sees the new status lets these receipts land first, so the chain reads
            # approval_response, approval_decided, then the consume.
            recording: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            self._recording.setdefault(approval_id, []).append(recording)
            try:
                out = await self._io(env.store.update(outcome.approval, a.version))
                if isinstance(out, Conflict):
                    continue
                await self._receipt(env, self._response_entry(out, review), required=False)
                if outcome.decided:
                    await self._finalize(env, out)
            finally:
                recording.set_result(None)
                pending = self._recording.get(approval_id, [])
                if recording in pending:
                    pending.remove(recording)
                if not pending:
                    self._recording.pop(approval_id, None)
            return RespondResult("accepted", out, decided=outcome.decided)
        latest = await self._load(env, approval_id)
        if latest is None:
            return RespondResult("not_found")
        return RespondResult(
            "conflict", latest, code="hitl.contention", message="Too many concurrent answers; try again"
        )

    @staticmethod
    def _response_entry(a: Approval, r: Review, code: str | None = None) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "kind": "approval_response",
            "approval_id": a.id,
            **({"tenant": a.tenant} if a.tenant is not None else {}),
            "review_id": r.id,
            "answer": r.answer,
            "by": r.by,
        }
        if r.decided_via:
            entry["decided_via"] = r.decided_via
        entry["digest"] = r.digest
        if r.edited_args is not None:
            entry["edited"] = True
        if code:
            entry["code"] = code
        else:
            entry["status"] = a.status
        return entry

    def _host_reviewed(self, env: _Env) -> frozenset[str]:
        if self._reviewer is None:
            return frozenset()
        return frozenset(a.name for a in env.policy.approvers.values() if a.permission is not None or bool(a.members))

    async def _ask_reviewer(self, env: _Env, name: str, identity: str, approval: Approval) -> bool:
        """The host reviewer's yes; an error, timeout or anything but ``True`` is a no."""
        reviewer = self._reviewer
        if reviewer is None:
            return False
        spec = env.policy.approvers.get(name)
        ref = ApproverRef(
            name=name,
            permission=spec.permission if spec is not None else None,
            members=spec.members if spec is not None else None,
        )
        try:
            v = await within(env.clock, self._reviewer_timeout_ms, _maybe(reviewer(ref, identity, approval)))
        except ClockTimeout:
            self._logger.warning("the reviewer timed out; the review is rejected (approver %s)", name)
            return False
        except Exception as e:
            # One line at the default level; the traceback only at debug.
            self._logger.warning(
                "the reviewer raised; the review is rejected (approver %s, error %s)", name, _error_type(e)
            )
            self._logger.debug("reviewer traceback (approver %s)", name, exc_info=True)
            return False
        return v is True

    async def _identity(self, env: _Env, principal: str) -> str:
        """The canonical person behind a principal. Without a resolver, raw ids are compared (best effort). A resolver
        function that raises, returns anything but a non-empty string, or exceeds ``identities_timeout_ms`` fails the
        review (H4): it never falls back to raw ids. A mapping without an entry for the principal means the raw id."""
        r = self._identities
        if r is None:
            return principal
        if isinstance(r, Mapping):
            table = cast("Mapping[str, str]", r)  # type: ignore[redundant-cast]
            v: object = table.get(principal)
            return v if isinstance(v, str) and v else principal
        try:
            work: Awaitable[object] = (
                cast("Awaitable[object]", r(principal))
                if inspect.iscoroutinefunction(r)
                else asyncio.to_thread(r, principal)
            )
            v = await _maybe(await within(env.clock, self._identities_timeout_ms, work))
        except ClockTimeout as e:
            raise _IdentityUnavailable("The identities resolver timed out") from e
        except Exception as e:
            self._logger.warning("the identities resolver raised; the review is rejected (%s)", _error_type(e))
            raise _IdentityUnavailable("The identities resolver failed") from e
        if not isinstance(v, str) or not v:
            raise _IdentityUnavailable("The identities resolver returned no identity")
        return v

    async def cancel(self, approval_id: str, reason: str, *, by: str = "system") -> Approval:
        """Cancel a pending approval. Terminal approvals are returned unchanged."""
        env = self._env()
        for _ in range(MAX_CAS_RETRIES):
            a = await self._load_or_raise(env, approval_id)
            nxt = cancel_transition(a, reason, env.clock.now(), by)
            if nxt is None:
                return a
            out = await self._public_io(env.store.update(nxt, a.version))
            if isinstance(out, Conflict):
                continue
            await self._finalize(env, out)
            return out
        raise HitlError("hitl.contention", "Could not cancel under contention; try again")

    async def _public_io(self, coro: Awaitable[R]) -> R:
        try:
            return await coro
        except Exception as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e

    async def _load_or_raise(self, env: _Env, approval_id: str) -> Approval:
        try:
            a = await self._load(env, approval_id)
        except _StoreFailure as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e.__cause__
        if a is None:
            raise HitlError("hitl.not_found", f"No approval {approval_id}")
        return a

    async def get(self, approval_id: str) -> Approval | None:
        """Read one approval (lazy expiry applied)."""
        try:
            return await self._load(self._env(), approval_id)
        except _StoreFailure as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e.__cause__

    async def pending(
        self, *, tenant: TenantSelector = ANY_TENANT, tool: str | None = None, limit: int = 50
    ) -> AsyncIterator[Approval]:
        """Pending approvals, newest first, across pages."""
        env = self._env()
        cursor: str | None = None
        while True:
            page = await env.store.list(status="pending", tenant=tenant, tool=tool, limit=limit, cursor=cursor)
            for a in page.items:
                fresh = await self.get(a.id)
                if fresh is not None and fresh.status == "pending":
                    yield fresh
            cursor = page.next
            if cursor is None:
                return

    async def sweep(self, limit: int = 500) -> int:
        """Expire overdue approvals now (lazy expiry makes this optional). Returns how many changed."""
        env = self._env()
        due = await env.store.due_for_expiry(iso_timestamp(env.clock.now()), limit)
        n = 0
        for a in due:
            after = await self.get(a.id)
            if after is not None and after.status != "pending":
                n += 1
        # H7: pending approvals delivered to channels with status pull get their missed answers.
        if any(isinstance(c, Statuses) for c in self._channels.values()) or isinstance(
            self._console_from_env(), Statuses
        ):
            page = await env.store.list(status="pending", limit=limit)
            for a in page.items:
                try:
                    after = await self._pull_status(env, a)
                except Exception:
                    self._logger.warning("status pull during sweep failed (approval %s)", a.id, exc_info=True)
                    continue
                if after.status != "pending":
                    n += 1
        # D1: executions never settled within the reservation TTL are released and recorded as unsettled.
        # N9: overdue means unsettled past the reservation TTL AND with an expired lease, so an effect whose holder
        # keeps renewing is never recorded unsettled while it runs.
        stale = await env.store.due_executions(
            iso_timestamp(env.clock.now() - self._reservation_ttl_ms), limit, now=env.clock.now()
        )
        for e in stale:
            settled = await self._settle_as(
                e.key, ok=False, error_type="hitl.unsettled", tenant=e.action.tenant, owner=None, system=True
            )
            if settled.changed:
                n += 1
        return n

    # ---------------------------------------------------------------- tools

    def wrap(
        self,
        tool: Tool[R],
        *,
        resource: Callable[[Any], str | None] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> Tool[R]:
        """ToolMiddleware: authorize, then execute with the frozen (or edited) args, and settle limits and receipts.
        Raises ``ActionDenied`` or ``ApprovalPending`` when not granted. Already gated tools are returned as is.
        Per-call options travel in ``ToolContext.attributes["hitl"]`` (actor, tenant, context, resource, wait,
        key, adapter, scope, consume, resume, trace)."""
        mark = gated_by(tool)
        if mark is not None and mark.gate is self:
            return tool
        inner = cast("Tool[R]", mark.tool if mark is not None else tool)
        schema = dict(inner.input_schema) if inner.input_schema else None
        defaults_context = dict(context or {})

        async def gatekeeper(call: ToolCall, next_: ToolNext) -> object:
            per: dict[str, Any] = dict(call.context.attributes.get("hitl") or {})
            res = per.pop("resource", None)
            if res is None and resource is not None:
                with contextlib.suppress(Exception):
                    res = resource(call.args)
            ctx: dict[str, Any] = {**defaults_context, **(per.pop("context", None) or {})}
            actor = per.pop("actor", None)
            tenant = per.pop("tenant", None)
            action: dict[str, Any] = {"tool": inner.name, "args": call.args}
            if call.context.call_id is not None:
                action["call_id"] = call.context.call_id
            if actor is not None:
                action["actor"] = actor.to_json() if isinstance(actor, Actor) else actor
            if tenant is not None:
                action["tenant"] = tenant
            if res is not None:
                action["resource"] = res
            if ctx:
                action["context"] = ctx
            # Per-call attributes never pick the execution identity: consume and key are host options only.
            known = {"wait", "adapter", "scope", "resume", "trace", "sink"}
            opts = {k: v for k, v in per.items() if k in known}
            # Middlewares run inside the tool's recording span, so the open span is the ``tool_call`` event.
            span_id = current_span_id()
            if span_id is not None and "tool_call_id" not in opts:
                opts["tool_call_id"] = span_id
            auth = await self.authorize(action, input_schema=schema, **opts)
            auth.raise_for_status()
            # H6-3: core passes args JCS-equal to the call's validated args straight through and validates other args
            # (an approver's edit) once; those must survive validation unchanged, so what runs is what was approved.
            granted = auth.args
            validate = getattr(inner, "_validate", None)
            if validate is not None and freeze_args(granted).digest != freeze_args(call.args).digest:
                try:
                    stable = freeze_args(validate(granted)).args == granted
                except Exception:
                    stable = False
                if not stable:
                    unstable = HitlError(
                        "hitl.args_unstable",
                        f"{inner.name}'s input validation changes the approved args, so they cannot run as approved",
                    )
                    await auth.failed(unstable)
                    raise unstable
            stop = auth.keep_alive()
            try:
                result = await next_(granted, call.context)
            except BaseException as e:
                stop()
                await auth.failed(e)
                raise
            stop()
            await auth.succeeded()
            return result

        wrapped = wrap_tool(inner, tool_middleware(gatekeeper))
        object.__setattr__(wrapped, _MARK, _GatedMark(self, inner))
        return wrapped

    @overload
    def __call__(self, fn: Callable[P, Coroutine[Any, Any, R]], /) -> AsyncGatedFunction[P, R]: ...  # type: ignore[overload-overlap]  # pyright: ignore[reportOverlappingOverload]
    @overload
    def __call__(self, fn: Callable[P, R], /) -> GatedFunction[P, R]: ...
    @overload
    def __call__(
        self,
        fn: None = None,
        /,
        *,
        name: str | None = None,
        description: str | None = None,
        resource: Callable[[Any], str | None] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> _Decorator: ...
    def __call__(
        self,
        fn: Callable[..., Any] | None = None,
        /,
        *,
        name: str | None = None,
        description: str | None = None,
        resource: Callable[[Any], str | None] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> Any:
        """Gate a function: ``@gate`` or ``@gate(name=..., resource=lambda args: f"order:{args['order_id']}")``.
        Sync functions stay sync, async stay async; both keep their signature. ``.tool`` is the gated core Tool."""

        def decorate(f: Callable[..., Any]) -> Any:  # noqa: ANN401
            base: Tool[Any] = core_tool(name=name, description=description)(f)
            gated = self.wrap(base, resource=resource, context=context)
            cls: type[Any] = AsyncGatedFunction if inspect.iscoroutinefunction(f) else GatedFunction
            out: Any = cls(f, gated, self)
            return out

        return decorate(fn) if fn is not None else decorate

    # ---------------------------------------------------------------- webhooks

    def webhooks(self, *, base_path: str = "", max_body_bytes: int = 1_000_000) -> WebhookApp:
        """One inbound handler for every channel with a receiver: an ASGI app (mount it under ``/hitl``), plus
        ``await app.handle(method, path, headers, body)`` for anything else. Routes by the channel name in the path.
        Reads the raw body before anything parses it."""
        from ._webhooks import WebhookApp

        return WebhookApp(self, base_path=base_path, max_body_bytes=max_body_bytes)

    async def _dispatch(self, channel: Channel, request: InboundRequest) -> InboundResponse:
        """Verify, parse, respond, reply. Used by ``WebhookApp``."""
        if not isinstance(channel, Receives):
            return _json(404, {"error": "not_found"})
        receiver = channel.receiver()
        try:
            env = self._env()
            status_path = re.fullmatch(r"/approvals/([^/]+)", request.path)
            if request.method == "GET" and status_path is not None:
                return await self._status_read(channel, receiver, request, unquote(status_path.group(1)), env)
            verified = await receiver.verify(request, env.clock.now())
            if isinstance(verified, Rejected):
                self._logger.warning("rejected a %s callback: %s (%s)", channel.name, verified.code, verified.reason)
                return _json(verified.status, {"error": verified.code})
            parsed = await receiver.parse(verified)
            if isinstance(parsed, InboundResponse):
                return parsed
            assert isinstance(parsed, InboundReview)  # noqa: S101 - receiver contract
            result = await self._respond_in(
                env, parsed.approval_id, parsed.review, trusted=False, via="channel", for_approver=parsed.approver
            )
            if isinstance(receiver, Replies):
                return await receiver.reply(result, verified)
            body: dict[str, Any] = {"status": result.status}
            if result.approval is not None:
                body["approval_status"] = result.approval.status
            if result.code is not None:
                body["code"] = result.code
            return _json(404 if result.status == "not_found" else 200, body)
        except HitlError as e:
            if e.code == "hitl.review_invalid":
                return _json(400, {"error": e.code})
            self._report(e)
            return _json(500, {"error": "internal"})
        except Exception as e:
            err = HitlError("hitl.webhook_failed", "A channel callback failed")
            err.__cause__ = e
            self._report(err)
            return _json(500, {"error": "internal"})

    async def _status_read(
        self, channel: Channel, receiver: object, request: InboundRequest, approval_id: str, env: _Env
    ) -> InboundResponse:
        """``GET <channel>/approvals/<id>`` (Console H7): authenticated, and only approvals this channel was asked
        about; the document carries lifecycle fields, never args."""
        if not isinstance(receiver, VerifiesStatus):
            return _json(404, {"error": "not_found"})
        verified = await receiver.verify_status(request, approval_id, env.clock.now())
        if isinstance(verified, Rejected):
            self._logger.warning("rejected a %s status read: %s (%s)", channel.name, verified.code, verified.reason)
            return _json(verified.status, {"error": verified.code})
        a = await self.get(approval_id)
        if a is None or not any(d.channel == channel.name for d in a.deliveries):
            return _json(404, {"error": "not_found"})
        doc = status_doc(a)
        if isinstance(receiver, StatusReplies):
            return await receiver.status_reply(doc, verified)
        return _json(200, {"type": "approval.status", "data": doc})

    def __repr__(self) -> str:
        policy = self._policy if self._policy is not None else "<per tenant>"
        return f"Gate(policy={policy!r}, store={self._store.name!r}, channels={list(self._channels)!r})"


@dataclass(slots=True)
class _Opts:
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
    """The host passed ``execution_key`` (a durable identity): re-entrant. Keys the gate derives are leased (C1)."""
    tool_call_id: str | None = None
    """The caller's tool call id (never the ambient span): the guarded event id for ``same: $.call_id``."""
    span: SpanLike = NOOP
    limit_tries: int = 0


@dataclass(frozen=True, slots=True)
class _FakeApprover:
    name: str
    fake: FakeScope
    kind: Literal["human", "code"] = "code"

    async def review(self, request: ApprovalRequest, ctx: ApproverContext) -> ReviewInput | Deferred:
        return await self.fake.answer_request(request, ctx)


def _json(status: int, body: object) -> InboundResponse:
    import json

    return InboundResponse(status, json.dumps(body), {"content-type": "application/json"})


_schema_cache: dict[str, CompiledMatcher | None] = {}


def _validate_args(schema: Mapping[str, Any], args: object, masked: Masked | None = None) -> str | None:
    """Validate args against a tool's JSON Schema with core's ``json_schema`` matcher. Returns the problem, one line
    per failure with paths over the action (``args.card``); lines about masked values are rebuilt without the value
    (H6-4)."""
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


# ---------------------------------------------------------------- gated functions


class _GatedBase(Generic[P, R]):
    __wrapped__: Callable[..., Any]

    def __init__(self, fn: Callable[..., Any], gated: Tool[Any], gate: Gate) -> None:
        self.tool: Tool[Any] = gated
        """The gated core Tool: pass it to any adapter."""
        functools.update_wrapper(cast("Any", self), fn)
        # Frameworks introspect the wrapper (LangChain, Pydantic): give it the function's own annotations and
        # signature, so nothing resolves this class's annotations (Python 3.14 evaluates annotations lazily).
        object.__setattr__(self, "__annotations__", dict(getattr(fn, "__annotations__", {}) or {}))
        object.__setattr__(self, "__signature__", inspect.signature(fn))
        object.__setattr__(self, _MARK, gated_by(gated))
        self._gate = gate

    @property
    def name(self) -> str:
        return self.tool.name

    def __repr__(self) -> str:
        return f"<gated {self.tool.name}>"


class GatedFunction(_GatedBase[P, R]):
    """A sync function behind a gate. Calling it authorizes (raising ``ActionDenied`` / ``ApprovalPending``), then runs
    it with the frozen or edited args."""

    def __call__(self, *args: P.args, **kwargs: P.kwargs) -> R:
        call = cast("Callable[..., Coroutine[Any, Any, R]]", self.tool)
        return _drained(self._gate, call(*args, **kwargs))


class AsyncGatedFunction(_GatedBase[P, R]):
    """An async function behind a gate."""

    async def __call__(self, *args: P.args, **kwargs: P.kwargs) -> R:
        call = cast("Callable[..., Coroutine[Any, Any, R]]", self.tool)
        return await call(*args, **kwargs)


class _Decorator:
    """What ``@gate(...)`` with options returns."""

    @overload
    def __call__(self, fn: Callable[P, Coroutine[Any, Any, R]], /) -> AsyncGatedFunction[P, R]: ...  # type: ignore[overload-overlap]  # pyright: ignore[reportOverlappingOverload]
    @overload
    def __call__(self, fn: Callable[P, R], /) -> GatedFunction[P, R]: ...
    def __call__(self, fn: Callable[..., Any], /) -> Any: ...


# ---------------------------------------------------------------- sync forms


def _drained(gate: Gate, coro: Coroutine[Any, Any, R]) -> R:
    """Run ``coro`` from sync code. Hook retries it starts move to the SyncGate's background loop, so the call
    returns after the first attempt and the retries outlive the call's own loop."""

    async def run() -> R:
        _BACKGROUND.set(gate.sync._submit)  # pyright: ignore[reportPrivateUsage]
        return await coro

    return run_sync(run())


class _BackgroundLoop:
    """One daemon thread running an event loop, started on first use, for retries begun by sync calls."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._futures: set[concurrent.futures.Future[None]] = set()

    def submit(self, coro: Coroutine[Any, Any, None]) -> Callable[[], object]:
        with self._lock:
            if self._loop is None:
                loop = asyncio.new_event_loop()
                thread = threading.Thread(target=loop.run_forever, name="viewport-hitl-retries", daemon=True)
                thread.start()
                self._loop, self._thread = loop, thread
                atexit.register(_drain_at_exit, weakref.ref(self))
            fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
            self._futures.add(fut)
        fut.add_done_callback(self._futures.discard)
        return fut.cancel

    def idle(self, timeout: float | None) -> bool:
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            with self._lock:
                pending = [f for f in self._futures if not f.done()]
                loop = self._loop
            if not pending:
                return True
            if deadline is not None and time.monotonic() >= deadline:
                return False
            if loop is not None:
                # Wake the loop: a FakeClock advanced from another thread resolves sleepers without waking it.
                loop.call_soon_threadsafe(lambda: None)
            concurrent.futures.wait(pending, timeout=0.01)

    def close(self) -> None:
        with self._lock:
            loop, thread = self._loop, self._thread
            self._loop = self._thread = None
            futures = list(self._futures)
        for f in futures:
            f.cancel()
        if loop is not None and thread is not None:
            loop.call_soon_threadsafe(loop.stop)
            thread.join(timeout=5)
            loop.close()


def _drain_at_exit(ref: weakref.ref[_BackgroundLoop]) -> None:
    bg = ref()
    if bg is not None:
        bg.idle(timeout=2.0)


class SyncGrants:
    """Blocking forms of ``gate.grants``."""

    def __init__(self, gate: Gate) -> None:
        self._gate = gate

    def revoke(self, grant_id: str) -> bool:
        return run_sync(self._gate.grants.revoke(grant_id))

    def list(self, action: Action | Mapping[str, Any]) -> builtins.list[Grant]:
        return run_sync(self._gate.grants.list(action))


class SyncGate:
    """Blocking forms of every async gate operation, for sync code (Flask handlers, scripts, workers). An
    ``on_decided`` hook's first attempt runs inline; its retries run on one background daemon thread (started on
    first use) so a sync ``respond`` never blocks on a failing hook. ``idle()`` drains them, ``close()`` stops it.

    A sync host that executes durably passes ``execution_key`` (or ``adapter`` plus a ``call_id``) to ``redeem``
    or ``authorize``, executes, then settles from any process sharing the store::

        auth = gate.sync.redeem(action, adapter="worker", scope=job_id)
        if auth.granted:
            run(auth.args)
            gate.sync.settle(auth.execution_key, ok=True)  # or gate.sync.succeeded(auth) in this process
    """

    def __init__(self, gate: Gate) -> None:
        self._gate = gate
        self._background = _BackgroundLoop()
        self.grants = SyncGrants(gate)
        """``gate.sync.grants.revoke(grant_id)`` and ``gate.sync.grants.list(action)``."""

    def evaluate(self, action: Action | Mapping[str, Any]) -> Decision:
        return run_sync(self._gate.evaluate(action))

    def policy_for(self, tenant: str | None = None) -> Policy:
        """``gate.policy_for``: the policy in force for ``tenant``."""
        return run_sync(self._gate.policy_for(tenant))

    def authorize(self, action: Action | Mapping[str, Any], **options: Any) -> Authorization:  # noqa: ANN401
        """``gate.authorize`` with the same keyword options."""
        return _drained(self._gate, self._gate.authorize(action, **options))

    def redeem(
        self,
        action: Action | Mapping[str, Any],
        *,
        key: str | None = None,
        adapter: str | None = None,
        scope: str | None = None,
        input_schema: Mapping[str, Any] | None = None,
        secrets_schema: Mapping[str, Any] | None = None,
        sink: SinkLike | None = None,
        tool_call_id: str | None = None,
        execution_key: str | None = None,
    ) -> Authorization:
        """``gate.redeem``: consume the existing approval for this action (or its approved edit); never creates."""
        return run_sync(
            self._gate.redeem(
                action,
                key=key,
                adapter=adapter,
                scope=scope,
                input_schema=input_schema,
                secrets_schema=secrets_schema,
                sink=sink,
                tool_call_id=tool_call_id,
                execution_key=execution_key,
            )
        )

    def settle(
        self, execution_key: str, *, ok: bool, error_type: str | None = None, tenant: str | None = None
    ) -> ExecutionSettled:
        """``gate.settle``: settle an execution by key from any process sharing the store (D1). Idempotent."""
        return run_sync(self._gate.settle(execution_key, ok=ok, error_type=error_type, tenant=tenant))

    def clear_pending_history(
        self, execution_key: str, *, by: str, tenant: str | None = None, scopes: Sequence[str] | None = None
    ) -> int:
        """``gate.clear_pending_history``: finalize stuck pending history as abandoned (operator action)."""
        return run_sync(self._gate.clear_pending_history(execution_key, by=by, tenant=tenant, scopes=scopes))

    def clear_history_taint(self, scope: str, *, by: str) -> None:
        """``gate.clear_history_taint``: an operator clears a lost-history taint (R4)."""
        run_sync(self._gate.clear_history_taint(scope, by=by))

    def rotate_redact_key(self, tenant: str | None = None) -> None:
        """``gate.rotate_redact_key``: replace the stored redaction key for a tenant (R1)."""
        run_sync(self._gate.rotate_redact_key(tenant))

    def renew(self, execution_key: str, *, owner: str) -> bool:
        """``gate.renew``: extend a derived key's lease while ``owner`` still holds it (N2)."""
        return run_sync(self._gate.renew(execution_key, owner=owner))

    def succeeded(self, authorization: Authorization) -> None:
        """``await authorization.succeeded()`` for sync code: commit reservations, write the ``executed`` receipt."""
        run_sync(authorization.succeeded())

    def failed(self, authorization: Authorization, error: BaseException | None = None) -> None:
        """``await authorization.failed(error)`` for sync code: release reservations, record the error type."""
        run_sync(authorization.failed(error))

    def respond(
        self,
        approval_id: str,
        review: ReviewInput | Review | Mapping[str, Any],
        *,
        trusted: bool = False,
        via: DecidedVia | None = None,
    ) -> RespondResult:
        return _drained(self._gate, self._gate.respond(approval_id, review, trusted=trusted, via=via))

    def cancel(self, approval_id: str, reason: str, *, by: str = "system") -> Approval:
        return _drained(self._gate, self._gate.cancel(approval_id, reason, by=by))

    def get(self, approval_id: str) -> Approval | None:
        return run_sync(self._gate.get(approval_id))

    def pending(
        self, *, tenant: TenantSelector = ANY_TENANT, tool: str | None = None, limit: int = 50
    ) -> builtins.list[Approval]:
        """Every pending approval, newest first (``limit`` is the page size)."""

        async def collect() -> builtins.list[Approval]:
            return [a async for a in self._gate.pending(tenant=tenant, tool=tool, limit=limit)]

        return run_sync(collect())

    def sweep(self, limit: int = 500) -> int:
        return _drained(self._gate, self._gate.sweep(limit))

    def _submit(self, coro: Coroutine[Any, Any, None]) -> Callable[[], object]:
        return self._background.submit(coro)

    def idle(self, timeout: float | None = None) -> bool:
        """Wait for hook retries started by sync calls (seconds; None: no bound). True when none is left. With a
        FakeClock, advance it first: retries sleep on it. At exit, retries get a short bound (2s)."""
        return self._background.idle(timeout)

    def close(self) -> None:
        """Stop the background retry loop, cancelling retries still waiting. Sync calls after it start a new one."""
        self._background.close()


__all__ = [
    "ApproverRef",
    "AsyncGatedFunction",
    "Gate",
    "GateMode",
    "GatedFunction",
    "Grants",
    "HookRetry",
    "IdentityResolver",
    "InvariantOptions",
    "PolicyInfo",
    "PolicyResolver",
    "Reviewer",
    "Scorer",
    "SyncGate",
    "SyncGrants",
    "gated_by",
]
