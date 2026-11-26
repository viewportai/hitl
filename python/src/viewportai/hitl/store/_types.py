"""Store interfaces (DESIGN 8) as ``typing.Protocol``s with async methods. Every approval write is compare-and-set on
``version``; creation is idempotent by ``idempotency_key``; receipt appends are compare-and-set on the chain head.
``hitl.testing.store_contract`` is the public conformance suite for third-party stores."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Final, NamedTuple, Protocol, TypeAlias, runtime_checkable

from .._conflict import Conflict
from .._errors import HitlError

if TYPE_CHECKING:
    import builtins
    from collections.abc import AsyncIterator, Mapping, Sequence

    from .._types import Approval, ApprovalStatus, Execution, Grant, HeldReservation
    from ..receipts import ChainHead, Receipt


class TenantFilter(Enum):
    """``ANY_TENANT``: do not filter by tenant."""

    ANY = "any"


ANY_TENANT: Final = TenantFilter.ANY
"""``list(tenant=ANY_TENANT)`` (the default) does not filter by tenant; ``tenant=None`` lists untenanted approvals."""

TenantSelector: TypeAlias = "str | Sequence[str | None] | TenantFilter | None"
"""``ApprovalStore.list(tenant=...)``: one tenant, a list (``None`` is the tenant-less partition; an empty list
matches nothing), or ``ANY_TENANT``. Stores filter in the query itself, never after fetching."""


def tenant_matches(selector: TenantSelector, tenant: str | None) -> bool:
    """Does ``tenant`` pass a ``list(tenant=...)`` selector? (For in-memory stores; SQL stores filter in SQL.)"""
    if selector is ANY_TENANT:
        return True
    if selector is None or isinstance(selector, str):
        return selector == tenant
    return tenant in tuple(selector)


def tenant_list(selector: TenantSelector) -> tuple[str | None, ...] | None:
    """The selector as a tuple of tenants, or ``None`` for ``ANY_TENANT``."""
    if selector is ANY_TENANT:
        return None
    if selector is None or isinstance(selector, str):
        return (selector,)
    return tuple(selector)


class Created(NamedTuple):
    approval: Approval
    created: bool


@dataclass(frozen=True, slots=True)
class Page:
    """One page of approvals, newest first; ``next`` is an opaque cursor or ``None`` at the end."""

    items: tuple[Approval, ...]
    next: str | None = None


@dataclass(frozen=True, slots=True)
class ReserveResult:
    """``ok`` with a reservation ``id``, or not ok with the ``usage`` that would be exceeded."""

    ok: bool
    id: str | None = None
    usage: float = 0.0


@dataclass(frozen=True, slots=True)
class GrantQuery:
    tenant: str | None
    scope_keys: Sequence[str] = field(default_factory=tuple[str, ...])
    tool: str = ""
    now_iso: str = ""


class ApprovalStore(Protocol):
    """Durable approvals."""

    async def create_or_get(self, approval: Approval) -> Created: ...
    async def get(self, approval_id: str) -> Approval | None: ...
    async def find_by_key(self, key: str) -> Approval | None: ...
    async def update(self, approval: Approval, expected_version: int) -> Approval | Conflict:
        """Write ``approval`` only if the stored version equals ``expected_version`` (and the new one is greater)."""
        ...

    async def list(
        self,
        *,
        status: ApprovalStatus | None = None,
        tenant: TenantSelector = ANY_TENANT,
        tool: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> Page:
        """Newest first."""
        ...

    async def due_for_expiry(self, now_iso: str, limit: int) -> builtins.list[Approval]:
        """Pending approvals whose ``expires_at`` is at or before ``now_iso``."""
        ...


@runtime_checkable
class WatchableStore(Protocol):
    """Optional push of new versions of one approval (the gate polls otherwise)."""

    def watch(self, approval_id: str) -> AsyncIterator[Approval]: ...


@runtime_checkable
class SecretStore(Protocol):
    """Small named secrets (the redaction key, review R1). Optional for third-party stores; ``memory()``, ``sqlite()``
    and ``postgres()`` implement it."""

    async def get_secret(self, name: str) -> str | None: ...
    async def put_secret_if_absent(self, name: str, value: str) -> str:
        """Insert unless present; returns the stored value (the first writer's under a race)."""
        ...

    async def put_secret(self, name: str, value: str) -> None:
        """Replace (explicit rotation only)."""
        ...


class LimitStore(Protocol):
    """Sliding-window usage for ``limit`` rules, with two-phase reservations so concurrent calls cannot overspend."""

    async def reserve(
        self, *, key: str, amount: float, max: float, window_ms: float, ttl_ms: float, now: float
    ) -> ReserveResult:
        """Atomically: if usage(key) + amount <= max, record a reservation. ``max=math.inf`` records unchecked."""
        ...

    async def commit(self, reservation_id: str, now: float, held: HeldReservation | None = None) -> None:
        """Make a reservation count for good. With ``held``, a reservation whose row is gone (cleaned after its TTL)
        is written back as committed (M1: upsert by reservation id), so an executed effect is never forgotten.
        ``hold(reservation_id)`` (optional) keeps a reservation from expiring while its execution is unsettled."""
        ...

    async def release(self, reservation_id: str) -> None: ...
    async def usage(self, key: str, window_ms: float, now: float) -> float:
        """Committed usage plus live reservations within the window."""
        ...


class GrantStore(Protocol):
    """Remembered approvals."""

    async def put_grant(self, grant: Grant) -> None: ...
    async def find_grants(self, query: GrantQuery) -> builtins.list[Grant]: ...
    async def revoke_grant(self, grant_id: str, now_iso: str) -> bool: ...


@dataclass(frozen=True, slots=True)
class HistoryEntry:
    """One remembered event for look-back invariants."""

    id: str
    scope: str
    """``<tenant or ->|<scope kind>:<key>``, e.g. ``acme|thread:t-9``."""
    at: float
    """Epoch ms from the gate's clock."""
    event: dict[str, Any]
    """A ``tool_call`` or ``approval`` event projection: type, tool_name, call_id, status, referenced args."""

    def to_json(self) -> dict[str, Any]:
        return {"id": self.id, "scope": self.scope, "at": self.at, "event": self.event}

    @staticmethod
    def from_json(doc: Mapping[str, Any]) -> HistoryEntry:
        return HistoryEntry(id=str(doc["id"]), scope=str(doc["scope"]), at=float(doc["at"]), event=dict(doc["event"]))


class HistoryStore(Protocol):
    """Per-scope event history for ``after`` / ``not_after`` invariants, bounded by retention and a per-scope cap.

    Optional (F3): ``update_history(id, event)`` replaces one entry's event in place (a write-ahead ``pending`` entry is
    finalized at settle) and returns False when no entry has that id; without it the gate appends at settle instead.

    Optional (R4): ``taint(scope, reason)`` marks a scope's history incomplete (an append was lost),
    ``tainted_scopes(scopes)`` returns which of these scopes are tainted, and ``clear_taint(scope)`` clears one (an
    operator action). The gate also keeps taints in process."""

    async def append_history(
        self, entry: HistoryEntry, *, now: float, retention_ms: float | None, max_entries: int
    ) -> None:
        """Append, then drop entries at or before ``now - retention_ms`` and all but the newest ``max_entries``."""
        ...

    async def read_history(self, scope: str) -> builtins.list[HistoryEntry]:
        """Entries of one scope, oldest first (by ``at``, then insertion)."""
        ...


class ExecutionPut(NamedTuple):
    execution: Execution
    created: bool


class ExecutionSettled(NamedTuple):
    execution: Execution
    changed: bool
    """False when it was already settled (or, for a leased key, when the caller no longer owns it)."""
    reason: str | None = None
    """``hitl.execution_lost`` when a stale holder tried to settle a leased key (N2)."""


def lease_live(e: Execution, by: float | None) -> bool:
    """Is a non-re-entrant execution's lease still live at ``by``? (Sweep's settle re-check, R7.)"""
    return by is not None and e.reentrant is not True and e.lease_until is not None and e.lease_until > by


class ExecutionStore(Protocol):
    """Executions by key (DESIGN D1): put-if-absent at consume, compare-and-set at settle. Shared by every process on
    the store."""

    async def put_execution(self, execution: Execution, *, lease_ms: float | None = None) -> ExecutionPut:
        """Insert unless the key exists. Returns the stored record and whether this call created it. With
        ``lease_ms``, a store with its own clock (Postgres) sets ``lease_until`` from that clock (N3); others keep the
        value the gate computed. ``takeover_execution(key, expected_owner, owner, lease_ms, *, now, expired)``
        (optional) compare-and-sets the holder: only when ``consumed``, owned by ``expected_owner`` and, with
        ``expired``, past its lease (the store's clock where it has one, else ``now``); it sets
        ``lease_until = now + lease_ms``. Renewing is the same call with ``expected_owner == owner`` and
        ``expired=False``."""
        ...

    async def get_execution(self, key: str) -> Execution | None: ...
    async def settle_execution(
        self,
        key: str,
        *,
        ok: bool,
        settled_at: str,
        error_type: str | None = None,
        owner: str | None = None,
        lease_expired_by: float | None = None,
    ) -> ExecutionSettled | None:
        """``consumed`` to ``settled``, once. ``changed`` is False when it was already settled, or when ``owner`` is
        given and is not the execution's current owner (N2: a stale holder never settles the winner's execution).
        ``lease_expired_by`` (sweep, R7): settle only if the lease has lapsed by this time (Postgres: its own clock) or
        the execution is a re-entrant host key, so a takeover between selecting and settling is never recorded
        unsettled.
        ``None`` when the key is unknown."""
        ...

    async def delete_execution(self, key: str) -> None:
        """Remove a ``consumed`` execution (its consume lost a race). Settled executions are kept."""
        ...

    async def due_executions(
        self, before_iso: str, limit: int, *, now: float | None = None
    ) -> builtins.list[Execution]:
        """Unsettled executions consumed at or before ``before_iso`` whose lease has also run out (N9): ``lease_until``
        absent or at or before ``now`` (Postgres: its own clock). A lease that is being renewed is never swept.
        Host-key (``reentrant``) executions are not leased and are due by ``consumed_at`` alone."""
        ...


class ReceiptStore(Protocol):
    """Append-only hash chains, one per tenant (FOUNDATIONS 12.2): a receipt with ``tenant`` goes on that tenant's
    chain, one without on the default chain, so tenants never contend on one head. ``append`` is compare-and-set on
    the head of the receipt's chain. ``chains()`` (tenants with a chain, sorted) is optional."""

    async def append(self, receipt: Receipt, expected_head: str | None) -> Receipt | Conflict: ...
    async def head(self, chain: str | None = None) -> ChainHead | None:
        """The head of one chain (default: the tenant-less chain)."""
        ...

    def read(self, from_seq: int = 1, *, chain: str | None = None, limit: int | None = None) -> AsyncIterator[Receipt]:
        """One chain from ``from_seq``, at most ``limit`` entries (a page; the next starts at the last ``seq + 1``)."""
        ...


class HitlStore(ApprovalStore, LimitStore, GrantStore, HistoryStore, ExecutionStore, Protocol):
    """What ``Gate(store=...)`` takes. ``memory()``, ``sqlite()`` and ``postgres()`` implement all of it."""

    @property
    def name(self) -> str: ...
    @property
    def receipts(self) -> ReceiptStore | None:
        """Receipts in the same database, when the store offers them."""
        ...

    async def close(self) -> None: ...


def encode_cursor(at: str, approval_id: str) -> str:
    return base64.b64encode(json.dumps([at, approval_id], separators=(",", ":")).encode()).decode()


def decode_cursor(cursor: str) -> tuple[str, str]:
    try:
        v: object = json.loads(base64.b64decode(cursor, validate=True))
    except ValueError as e:
        raise HitlError("hitl.cursor_invalid", "invalid list cursor") from e
    if isinstance(v, list) and len(v) == 2 and all(isinstance(x, str) for x in v):  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
        return str(v[0]), str(v[1])  # pyright: ignore[reportUnknownArgumentType]
    raise HitlError("hitl.cursor_invalid", "invalid list cursor")


__all__ = [
    "ANY_TENANT",
    "ApprovalStore",
    "Conflict",
    "Created",
    "ExecutionPut",
    "ExecutionSettled",
    "ExecutionStore",
    "GrantQuery",
    "GrantStore",
    "HistoryEntry",
    "HistoryStore",
    "HitlStore",
    "LimitStore",
    "Page",
    "ReceiptStore",
    "ReserveResult",
    "SecretStore",
    "TenantFilter",
    "TenantSelector",
    "WatchableStore",
    "decode_cursor",
    "encode_cursor",
    "lease_live",
    "tenant_list",
    "tenant_matches",
]
