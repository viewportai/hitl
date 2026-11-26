"""The in-process store (DESIGN 8): approvals, limits, grants and receipts. The default; ideal for tests and single
processes. Thread safe and loop agnostic, so sync gated functions (which run on a helper loop) share it safely.
Records are kept as JSON and parsed on read, like a database: nothing a caller mutates reaches the store."""

from __future__ import annotations

import asyncio
import json
import math
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from viewportai.core import new_id

from .._types import Approval, ApprovalStatus, Execution, Grant, HeldReservation
from ..receipts import ChainHead, Receipt
from ._types import (
    ANY_TENANT,
    Conflict,
    Created,
    ExecutionPut,
    ExecutionSettled,
    GrantQuery,
    HistoryEntry,
    Page,
    ReserveResult,
    lease_live,
    tenant_matches,
)

if TYPE_CHECKING:
    import builtins
    from collections.abc import AsyncIterator, Sequence

    from ._types import TenantSelector


def _dump(a: Approval | Grant) -> str:
    return json.dumps(a.to_json(), separators=(",", ":"))


@dataclass(slots=True)
class _Usage:
    id: str
    key: str
    amount: float
    at: float
    state: str
    expires_at: float


class MemoryReceipts:
    """Receipts in memory: one chain per tenant."""

    def __init__(self) -> None:
        self._chains: dict[str | None, list[str]] = {}
        self._lock = threading.Lock()

    async def append(self, receipt: Receipt, expected_head: str | None) -> Receipt | Conflict:
        chain = receipt.get("tenant")
        with self._lock:
            items = self._chains.setdefault(chain if isinstance(chain, str) else None, [])
            head = json.loads(items[-1])["entry_digest"] if items else None
            if head != expected_head:
                return Conflict()
            items.append(json.dumps(receipt, separators=(",", ":")))
            return receipt

    async def head(self, chain: str | None = None) -> ChainHead | None:
        with self._lock:
            items = self._chains.get(chain)
            if not items:
                return None
            last = json.loads(items[-1])
            return ChainHead(int(last["seq"]), str(last["entry_digest"]))

    async def read(
        self, from_seq: int = 1, *, chain: str | None = None, limit: int | None = None
    ) -> AsyncIterator[Receipt]:
        with self._lock:
            items = list(self._chains.get(chain, ()))
        n = 0
        for line in items:
            if limit is not None and n >= limit:
                return
            r: dict[str, Any] = json.loads(line)
            if int(r["seq"]) >= from_seq:
                n += 1
                yield r

    async def chains(self) -> builtins.list[str]:
        """Tenants that have a chain, sorted."""
        with self._lock:
            return sorted(k for k in self._chains if k is not None)


class MemoryStore:
    """``hitl.memory()``: the default store."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._approvals: dict[str, str] = {}
        self._by_key: dict[str, str] = {}
        self._usage: list[_Usage] = []
        self._grants: dict[str, str] = {}
        self._listeners: dict[str, list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[Approval]]]] = {}
        self._receipts = MemoryReceipts()
        self._history: dict[str, list[str]] = {}
        self._executions: dict[str, str] = {}
        self._secrets: dict[str, str] = {}
        self._taints: dict[str, str] = {}

    @property
    def name(self) -> str:
        return "memory"

    @property
    def receipts(self) -> MemoryReceipts:
        return self._receipts

    async def close(self) -> None:
        return None

    # ---------------------------------------------------------------- approvals

    async def create_or_get(self, approval: Approval) -> Created:
        with self._lock:
            existing = self._by_key.get(approval.idempotency_key)
            if existing is not None:
                return Created(Approval.model_validate_json(self._approvals[existing]), False)
            self._approvals[approval.id] = _dump(approval)
            self._by_key[approval.idempotency_key] = approval.id
            return Created(Approval.model_validate_json(self._approvals[approval.id]), True)

    async def get(self, approval_id: str) -> Approval | None:
        with self._lock:
            raw = self._approvals.get(approval_id)
        return Approval.model_validate_json(raw) if raw is not None else None

    async def find_by_key(self, key: str) -> Approval | None:
        with self._lock:
            aid = self._by_key.get(key)
            raw = self._approvals.get(aid) if aid is not None else None
        return Approval.model_validate_json(raw) if raw is not None else None

    async def find_by_key_prefix(self, prefix: str, limit: int) -> builtins.list[Approval]:
        """Approvals whose ``idempotency_key`` starts with ``prefix``, newest first, at most ``limit``."""
        with self._lock:
            raws = [self._approvals[aid] for key, aid in self._by_key.items() if key.startswith(prefix)]
        rows = [Approval.model_validate_json(r) for r in raws]
        rows.sort(key=lambda a: (a.requested_at, a.id), reverse=True)
        return rows[:limit]

    async def update(self, approval: Approval, expected_version: int) -> Approval | Conflict:
        with self._lock:
            raw = self._approvals.get(approval.id)
            current = Approval.model_validate_json(raw) if raw is not None else None
            if current is None or current.version != expected_version or approval.version <= expected_version:
                return Conflict(current)
            self._approvals[approval.id] = _dump(approval)
            stored = self._approvals[approval.id]
            listeners = list(self._listeners.get(approval.id, ()))
        for loop, queue in listeners:
            loop.call_soon_threadsafe(queue.put_nowait, Approval.model_validate_json(stored))
        return Approval.model_validate_json(stored)

    async def list(
        self,
        *,
        status: ApprovalStatus | None = None,
        tenant: TenantSelector = ANY_TENANT,
        tool: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> Page:
        with self._lock:
            records = [Approval.model_validate_json(r) for r in self._approvals.values()]
        rows = [
            a
            for a in records
            if (status is None or a.status == status)
            and tenant_matches(tenant, a.tenant)
            and (tool is None or a.action.tool == tool)
        ]
        rows.sort(key=lambda a: (a.requested_at, a.id), reverse=True)
        start = int(cursor) if cursor else 0
        items = tuple(rows[start : start + limit])
        return Page(items, str(start + limit) if start + limit < len(rows) else None)

    async def due_for_expiry(self, now_iso: str, limit: int) -> builtins.list[Approval]:
        with self._lock:
            records = [Approval.model_validate_json(r) for r in self._approvals.values()]
        return [a for a in records if a.status == "pending" and a.expires_at <= now_iso][:limit]

    async def watch(self, approval_id: str) -> AsyncIterator[Approval]:
        """New versions of one approval, pushed in process."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[Approval] = asyncio.Queue()
        entry = (loop, queue)
        with self._lock:
            self._listeners.setdefault(approval_id, []).append(entry)
        try:
            while True:
                yield await queue.get()
        finally:
            with self._lock:
                subs = self._listeners.get(approval_id, [])
                if entry in subs:
                    subs.remove(entry)
                if not subs:
                    self._listeners.pop(approval_id, None)

    # ---------------------------------------------------------------- limits

    def _live(self, key: str, window_ms: float, now: float) -> float:
        total = 0.0
        for u in self._usage:
            if u.key != key or u.at <= now - window_ms:
                continue
            if u.state == "committed" or u.expires_at > now:
                total += u.amount
        return total

    async def reserve(
        self, *, key: str, amount: float, max: float, window_ms: float, ttl_ms: float, now: float
    ) -> ReserveResult:
        with self._lock:
            used = self._live(key, window_ms, now)
            if not math.isinf(max) and used + amount > max:
                return ReserveResult(ok=False, usage=used)
            rid = new_id("rsv")
            self._usage.append(_Usage(rid, key, amount, now, "reserved", now + ttl_ms))
            return ReserveResult(ok=True, id=rid)

    async def commit(self, reservation_id: str, now: float, held: HeldReservation | None = None) -> None:
        with self._lock:
            found = False
            for u in self._usage:
                if u.id == reservation_id:
                    u.state = "committed"
                    found = True
            if not found and held is not None:
                self._usage.append(_Usage(reservation_id, held.key, held.amount, held.at, "committed", 0))

    async def hold(self, reservation_id: str) -> None:
        """M1: a reservation of an unsettled execution never expires."""
        with self._lock:
            for u in self._usage:
                if u.id == reservation_id and u.state == "reserved":
                    u.expires_at = math.inf

    async def release(self, reservation_id: str) -> None:
        with self._lock:
            self._usage = [u for u in self._usage if not (u.id == reservation_id and u.state == "reserved")]

    # ---------------------------------------------------------------- history taints (R4)

    async def taint(self, scope: str, reason: str) -> None:
        with self._lock:
            self._taints[scope] = reason

    async def tainted_scopes(self, scopes: Sequence[str]) -> builtins.list[str]:
        with self._lock:
            return [s for s in scopes if s in self._taints]

    async def clear_taint(self, scope: str) -> None:
        with self._lock:
            self._taints.pop(scope, None)

    # ---------------------------------------------------------------- secrets

    async def get_secret(self, name: str) -> str | None:
        with self._lock:
            return self._secrets.get(name)

    async def put_secret_if_absent(self, name: str, value: str) -> str:
        with self._lock:
            return self._secrets.setdefault(name, value)

    async def put_secret(self, name: str, value: str) -> None:
        with self._lock:
            self._secrets[name] = value

    async def usage(self, key: str, window_ms: float, now: float) -> float:
        with self._lock:
            return self._live(key, window_ms, now)

    # ---------------------------------------------------------------- history

    async def append_history(
        self, entry: HistoryEntry, *, now: float, retention_ms: float | None, max_entries: int
    ) -> None:
        with self._lock:
            items = [HistoryEntry.from_json(json.loads(x)) for x in self._history.get(entry.scope, [])]
            if all(e.id != entry.id for e in items):
                items.append(entry)
            items.sort(key=lambda e: e.at)  # stable: insertion order breaks ties
            if retention_ms is not None:
                items = [e for e in items if e.at > now - retention_ms]
            items = items[max(0, len(items) - max_entries) :]
            self._history[entry.scope] = [json.dumps(e.to_json(), separators=(",", ":")) for e in items]

    async def update_history(self, entry_id: str, event: dict[str, Any]) -> bool:
        with self._lock:
            for scope, raw in self._history.items():
                for i, x in enumerate(raw):
                    e = HistoryEntry.from_json(json.loads(x))
                    if e.id == entry_id:
                        nxt = HistoryEntry(id=e.id, scope=e.scope, at=e.at, event=dict(event))
                        raw[i] = json.dumps(nxt.to_json(), separators=(",", ":"))
                        self._history[scope] = raw
                        return True
        return False

    async def read_history(self, scope: str) -> builtins.list[HistoryEntry]:
        with self._lock:
            raw = list(self._history.get(scope, []))
        return [HistoryEntry.from_json(json.loads(x)) for x in raw]

    # ---------------------------------------------------------------- executions

    async def put_execution(self, execution: Execution, *, lease_ms: float | None = None) -> ExecutionPut:
        with self._lock:
            cur = self._executions.get(execution.key)
            if cur is not None:
                return ExecutionPut(Execution.model_validate_json(cur), False)
            self._executions[execution.key] = execution.model_dump_json()
            return ExecutionPut(Execution.model_validate_json(self._executions[execution.key]), True)

    async def get_execution(self, key: str) -> Execution | None:
        with self._lock:
            cur = self._executions.get(key)
        return Execution.model_validate_json(cur) if cur is not None else None

    async def takeover_execution(
        self, key: str, expected_owner: str | None, owner: str, lease_ms: float, *, now: float, expired: bool
    ) -> Execution | None:
        """Compare-and-set the holder of an unsettled execution (C1, N2, N3): only when it is ``consumed``, its
        ``owner`` equals ``expected_owner`` and, with ``expired``, its lease ran out (judged at ``now``, the gate's
        clock: one host), set ``owner`` and ``lease_until = now + lease_ms``. ``None`` otherwise."""
        with self._lock:
            cur = self._executions.get(key)
            if cur is None:
                return None
            e = Execution.model_validate_json(cur)
            if e.status != "consumed" or e.owner != expected_owner:
                return None
            if expired and e.lease_until is not None and now < e.lease_until:
                return None
            nxt = e.model_copy(update={"owner": owner, "lease_until": now + lease_ms})
            self._executions[key] = nxt.model_dump_json()
            return nxt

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
        with self._lock:
            cur = self._executions.get(key)
            if cur is None:
                return None
            e = Execution.model_validate_json(cur)
            if e.status == "settled":
                return ExecutionSettled(e, False)
            if owner is not None and e.owner != owner:
                return ExecutionSettled(e, False)
            if lease_live(e, lease_expired_by):
                return ExecutionSettled(e, False)
            nxt = e.model_copy(
                update={"status": "settled", "ok": ok, "settled_at": settled_at, "error_type": error_type}
            )
            self._executions[key] = nxt.model_dump_json()
            return ExecutionSettled(nxt, True)

    async def delete_execution(self, key: str) -> None:
        with self._lock:
            cur = self._executions.get(key)
            if cur is not None and Execution.model_validate_json(cur).status == "consumed":
                del self._executions[key]

    async def due_executions(
        self, before_iso: str, limit: int, *, now: float | None = None
    ) -> builtins.list[Execution]:
        with self._lock:
            rows = [Execution.model_validate_json(x) for x in self._executions.values()]
        return [
            e
            for e in rows
            if e.status == "consumed"
            and e.consumed_at <= before_iso
            and (now is None or e.reentrant is True or e.lease_until is None or e.lease_until <= now)
        ][:limit]

    # ---------------------------------------------------------------- grants

    async def put_grant(self, grant: Grant) -> None:
        with self._lock:
            self._grants[grant.id] = _dump(grant)

    async def find_grants(self, query: GrantQuery) -> builtins.list[Grant]:
        with self._lock:
            grants = [Grant.model_validate_json(g) for g in self._grants.values()]
        return sorted(
            (
                g
                for g in grants
                if g.tenant == query.tenant
                and g.tool == query.tool
                and f"{g.scope}:{g.scope_key}" in query.scope_keys
                and g.revoked_at is None
                and g.expires_at > query.now_iso
            ),
            key=lambda g: g.id,
        )

    async def revoke_grant(self, grant_id: str, now_iso: str) -> bool:
        with self._lock:
            raw = self._grants.get(grant_id)
            if raw is None:
                return False
            g = Grant.model_validate_json(raw)
            if g.revoked_at is not None:
                return False
            self._grants[grant_id] = _dump(g.model_copy(update={"revoked_at": now_iso}))
            return True


def memory() -> MemoryStore:
    """``hitl.memory()``: the default in-process store."""
    return MemoryStore()


__all__ = ["MemoryReceipts", "MemoryStore", "memory"]
