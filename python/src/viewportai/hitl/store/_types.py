"""Store interfaces (DESIGN 8) as ``typing.Protocol``s with async methods. Every approval write is compare-and-set on
``version``; creation is idempotent by ``idempotency_key``; receipt appends are compare-and-set on the chain head.
``hitl.testing.store_contract`` is the public conformance suite for third-party stores."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Final, NamedTuple, Protocol, runtime_checkable

from .._conflict import Conflict
from .._errors import HitlError

if TYPE_CHECKING:
    import builtins
    from collections.abc import AsyncIterator, Sequence

    from .._types import Approval, ApprovalStatus, Grant
    from ..receipts import ChainHead, Receipt


class TenantFilter(Enum):
    """``ANY_TENANT``: do not filter by tenant."""

    ANY = "any"


ANY_TENANT: Final = TenantFilter.ANY
"""``list(tenant=ANY_TENANT)`` (the default) does not filter by tenant; ``tenant=None`` lists untenanted approvals."""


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
        tenant: str | TenantFilter | None = ANY_TENANT,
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


class LimitStore(Protocol):
    """Sliding-window usage for ``limit`` rules, with two-phase reservations so concurrent calls cannot overspend."""

    async def reserve(
        self, *, key: str, amount: float, max: float, window_ms: float, ttl_ms: float, now: float
    ) -> ReserveResult:
        """Atomically: if usage(key) + amount <= max, record a reservation. ``max=math.inf`` records unchecked."""
        ...

    async def commit(self, reservation_id: str, now: float) -> None: ...
    async def release(self, reservation_id: str) -> None: ...
    async def usage(self, key: str, window_ms: float, now: float) -> float:
        """Committed usage plus live reservations within the window."""
        ...


class GrantStore(Protocol):
    """Remembered approvals."""

    async def put_grant(self, grant: Grant) -> None: ...
    async def find_grants(self, query: GrantQuery) -> builtins.list[Grant]: ...
    async def revoke_grant(self, grant_id: str, now_iso: str) -> bool: ...


class ReceiptStore(Protocol):
    """An append-only hash chain. ``append`` is compare-and-set on the chain head."""

    async def append(self, receipt: Receipt, expected_head: str | None) -> Receipt | Conflict: ...
    async def head(self) -> ChainHead | None: ...
    def read(self, from_seq: int = 1) -> AsyncIterator[Receipt]: ...


class HitlStore(ApprovalStore, LimitStore, GrantStore, Protocol):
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
    "GrantQuery",
    "GrantStore",
    "HitlStore",
    "LimitStore",
    "Page",
    "ReceiptStore",
    "ReserveResult",
    "TenantFilter",
    "WatchableStore",
    "decode_cursor",
    "encode_cursor",
]
