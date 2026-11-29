"""``hitl.sqlite(path)``: durable approvals, limits, grants and receipts in one SQLite file. WAL mode,
``BEGIN IMMEDIATE`` for every compare-and-set, ``UNIQUE(idempotency_key)``. Standard library ``sqlite3`` on a
dedicated worker thread (no extra dependency, never blocks the event loop). The schema is the TypeScript package's,
so both languages can share one file. Safe across processes sharing the file."""

from __future__ import annotations

import asyncio
import json
import math
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

from viewportai.core import new_id

from ._conflict import Conflict
from ._errors import HitlError
from ._types import Approval, ApprovalStatus, Execution, Grant, HeldReservation
from .receipts import ChainHead, Receipt
from .store import (
    ANY_TENANT,
    Created,
    ExecutionPut,
    ExecutionSettled,
    GrantQuery,
    HistoryEntry,
    Page,
    ReserveResult,
    decode_cursor,
    encode_cursor,
    lease_live,
    tenant_list,
)

if TYPE_CHECKING:
    import builtins
    from collections.abc import AsyncIterator, Callable, Sequence

    from .store._types import TenantSelector

T = TypeVar("T")

DEFAULT_PATH = ".viewport/hitl.sqlite"

SCHEMA = """
CREATE TABLE IF NOT EXISTS hitl_approvals (
  id TEXT PRIMARY KEY,
  idempotency_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL,
  tenant TEXT,
  tool TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  version INTEGER NOT NULL,
  doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hitl_approvals_status ON hitl_approvals (status, expires_at);
CREATE INDEX IF NOT EXISTS hitl_approvals_requested ON hitl_approvals (requested_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS hitl_limits (
  id TEXT PRIMARY KEY,
  key TEXT NOT NULL,
  amount REAL NOT NULL,
  at REAL NOT NULL,
  state TEXT NOT NULL,
  expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS hitl_limits_key ON hitl_limits (key, at);
CREATE TABLE IF NOT EXISTS hitl_grants (
  id TEXT PRIMARY KEY,
  tenant TEXT,
  scope_key TEXT NOT NULL,
  tool TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hitl_grants_lookup ON hitl_grants (tool, scope_key);
CREATE TABLE IF NOT EXISTS hitl_history (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL,
  at REAL NOT NULL,
  doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hitl_history_scope ON hitl_history (scope, at, seq);
CREATE TABLE IF NOT EXISTS hitl_executions (
  key TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  consumed_at TEXT NOT NULL,
  doc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS hitl_executions_due ON hitl_executions (status, consumed_at);
CREATE TABLE IF NOT EXISTS hitl_taints (
  scope TEXT PRIMARY KEY,
  reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hitl_secrets (
  name TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hitl_receipts (
  seq INTEGER PRIMARY KEY,
  entry_digest TEXT NOT NULL,
  doc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hitl_tenant_receipts (
  tenant TEXT NOT NULL,
  seq INTEGER NOT NULL,
  entry_digest TEXT NOT NULL,
  doc TEXT NOT NULL,
  PRIMARY KEY (tenant, seq)
);
"""

_Listener = tuple[asyncio.AbstractEventLoop, "asyncio.Queue[Approval]"]
_listeners: dict[str, dict[str, list[_Listener]]] = {}
_listeners_lock = threading.Lock()


def _dump(v: Approval | Grant | Receipt) -> str:
    return json.dumps(v if isinstance(v, dict) else v.to_json(), separators=(",", ":"), ensure_ascii=False)


class SqliteReceipts:
    """Receipts in the same SQLite file: the default chain in ``hitl_receipts``, tenant chains in
    ``hitl_tenant_receipts`` keyed by (tenant, seq)."""

    def __init__(self, store: SqliteStore) -> None:
        self._s = store

    async def append(self, receipt: Receipt, expected_head: str | None) -> Receipt | Conflict:
        tenant = receipt.get("tenant")

        def run(db: sqlite3.Connection) -> Receipt | Conflict:
            if isinstance(tenant, str):
                row = db.execute(
                    "SELECT entry_digest FROM hitl_tenant_receipts WHERE tenant = ? ORDER BY seq DESC LIMIT 1",
                    (tenant,),
                ).fetchone()
            else:
                row = db.execute("SELECT entry_digest FROM hitl_receipts ORDER BY seq DESC LIMIT 1").fetchone()
            if (row[0] if row else None) != expected_head:
                return Conflict()
            if isinstance(tenant, str):
                db.execute(
                    "INSERT INTO hitl_tenant_receipts (tenant, seq, entry_digest, doc) VALUES (?, ?, ?, ?)",
                    (tenant, receipt["seq"], receipt["entry_digest"], _dump(receipt)),
                )
            else:
                db.execute(
                    "INSERT INTO hitl_receipts (seq, entry_digest, doc) VALUES (?, ?, ?)",
                    (receipt["seq"], receipt["entry_digest"], _dump(receipt)),
                )
            return receipt

        return await self._s._tx(run)  # pyright: ignore[reportPrivateUsage]

    async def head(self, chain: str | None = None) -> ChainHead | None:
        if chain is None:
            row = await self._s._one("SELECT seq, entry_digest FROM hitl_receipts ORDER BY seq DESC LIMIT 1", ())  # pyright: ignore[reportPrivateUsage]
        else:
            row = await self._s._one(  # pyright: ignore[reportPrivateUsage]
                "SELECT seq, entry_digest FROM hitl_tenant_receipts WHERE tenant = ? ORDER BY seq DESC LIMIT 1",
                (chain,),
            )
        return ChainHead(int(row[0]), str(row[1])) if row else None

    async def read(
        self, from_seq: int = 1, *, chain: str | None = None, limit: int | None = None
    ) -> AsyncIterator[Receipt]:
        nxt = max(1, from_seq)
        left = limit if limit is not None else math.inf
        while left > 0:
            page = int(min(500, left))
            if chain is None:
                rows = await self._s._all(  # pyright: ignore[reportPrivateUsage]
                    "SELECT doc FROM hitl_receipts WHERE seq >= ? ORDER BY seq LIMIT ?", (nxt, page)
                )
            else:
                rows = await self._s._all(  # pyright: ignore[reportPrivateUsage]
                    "SELECT doc FROM hitl_tenant_receipts WHERE tenant = ? AND seq >= ? ORDER BY seq LIMIT ?",
                    (chain, nxt, page),
                )
            for (doc,) in rows:
                r: Receipt = json.loads(doc)
                yield r
            left -= len(rows)
            if len(rows) < page:
                return
            nxt = int(json.loads(rows[-1][0])["seq"]) + 1

    async def chains(self) -> builtins.list[str]:
        """Tenants that have a chain, sorted."""
        rows = await self._s._all("SELECT DISTINCT tenant FROM hitl_tenant_receipts ORDER BY tenant", ())  # pyright: ignore[reportPrivateUsage]
        return [str(r[0]) for r in rows]


_SETUP_RETRY_S = 5.0
"""How long opening a new file keeps retrying a WAL switch or schema setup that another opener holds up."""


class SqliteStore:
    """SQLite store. Construct with ``hitl.sqlite(path)``; the connection opens lazily on first use."""

    def __init__(self, path: str | Path = DEFAULT_PATH, *, busy_timeout_ms: int = 5000, readonly: bool = False) -> None:
        self.path = str(path)
        self._busy_timeout_ms = busy_timeout_ms
        self.readonly = readonly
        """Opened read-only: the file must exist, no migrations, every write raises
        ``HitlError("hitl.read_only")``."""
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="viewport-hitl-sqlite")
        self._db: sqlite3.Connection | None = None
        self._receipts = SqliteReceipts(self)

    @property
    def name(self) -> str:
        return "sqlite"

    @property
    def receipts(self) -> SqliteReceipts:
        return self._receipts

    # ---------------------------------------------------------------- plumbing (runs on the worker thread)

    def _conn(self) -> sqlite3.Connection:
        if self._db is None:
            if self.readonly:
                try:
                    db = sqlite3.connect(
                        f"{Path(self.path).resolve().as_uri()}?mode=ro",
                        uri=True,
                        isolation_level=None,
                        timeout=self._busy_timeout_ms / 1000,
                    )
                    db.execute(f"PRAGMA busy_timeout = {max(0, int(self._busy_timeout_ms))}")
                    db.execute("PRAGMA query_only = ON")
                    db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
                except sqlite3.Error as e:
                    raise HitlError("hitl.store_unavailable", f"Could not open {self.path}") from e
                self._db = db
                return db
            if self.path != ":memory:":
                Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            db = sqlite3.connect(self.path, isolation_level=None, timeout=self._busy_timeout_ms / 1000)
            try:
                # busy_timeout first: the WAL switch and the schema need locks other openers may hold.
                db.execute(f"PRAGMA busy_timeout = {max(0, int(self._busy_timeout_ms))}")
                self._setup(db)
            except sqlite3.Error as e:
                db.close()  # a later call opens again
                raise HitlError("hitl.store_unavailable", f"Could not open {self.path}: {e}") from e
            except BaseException:
                db.close()
                raise
            self._db = db
        return self._db

    def _setup(self, db: sqlite3.Connection) -> None:
        """WAL, sync mode and schema. Several threads or processes opening a new file at once contend for the WAL
        switch, which SQLite may refuse as busy or locked without waiting: retried with backoff, about 5 s in all."""
        deadline = time.monotonic() + _SETUP_RETRY_S
        delay = 0.01
        while True:
            try:
                if self.path != ":memory:":
                    db.execute("PRAGMA journal_mode = WAL")
                # FULL: an approval marked used is on disk before consume returns, so a power loss never lets it run
                # twice.
                db.execute("PRAGMA synchronous = FULL")
                db.executescript(SCHEMA)
                return
            except sqlite3.OperationalError as e:
                text = str(e).lower()
                if ("locked" not in text and "busy" not in text) or time.monotonic() >= deadline:
                    raise
                time.sleep(delay)
                delay = min(delay * 2, 0.25)

    async def _run(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._executor, lambda: fn(self._conn()))

    def _writable(self) -> None:
        if self.readonly:
            raise HitlError("hitl.read_only", f"The sqlite store {self.path} was opened read-only")

    async def _write(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        self._writable()
        return await self._run(fn)

    async def _tx(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """``BEGIN IMMEDIATE``: the write lock is taken up front, so read-check-write is atomic across processes."""
        self._writable()

        def run(db: sqlite3.Connection) -> T:
            db.execute("BEGIN IMMEDIATE")
            try:
                out = fn(db)
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")
            return out

        return await self._run(run)

    async def _one(self, sql: str, params: tuple[Any, ...]) -> Any:  # noqa: ANN401 - a row
        return await self._run(lambda db: db.execute(sql, params).fetchone())

    async def _all(self, sql: str, params: tuple[Any, ...]) -> builtins.list[Any]:
        return await self._run(lambda db: db.execute(sql, params).fetchall())

    async def update_history(self, entry_id: str, event: dict[str, Any]) -> bool:
        def run(db: sqlite3.Connection) -> bool:
            row = db.execute("SELECT doc FROM hitl_history WHERE id = ?", (entry_id,)).fetchone()
            if not row:
                return False
            doc = json.loads(row[0])
            doc["event"] = event
            db.execute("UPDATE hitl_history SET doc = ? WHERE id = ?", (json.dumps(doc), entry_id))
            return True

        return await self._tx(run)

    # ---------------------------------------------------------------- history taints

    async def taint(self, scope: str, reason: str) -> None:
        await self._write(
            lambda db: db.execute(
                "INSERT INTO hitl_taints (scope, reason) VALUES (?, ?) "
                "ON CONFLICT (scope) DO UPDATE SET reason = excluded.reason",
                (scope, reason),
            )
        )

    async def tainted_scopes(self, scopes: Sequence[str]) -> builtins.list[str]:
        if not scopes:
            return []
        marks = ", ".join("?" for _ in scopes)
        rows = await self._all(f"SELECT scope FROM hitl_taints WHERE scope IN ({marks})", tuple(scopes))
        return [str(r[0]) for r in rows]

    async def clear_taint(self, scope: str) -> None:
        await self._write(lambda db: db.execute("DELETE FROM hitl_taints WHERE scope = ?", (scope,)))

    # ---------------------------------------------------------------- secrets

    async def get_secret(self, name: str) -> str | None:
        """Refused on a read-only store: dashboards and auditors never read secrets."""
        self._writable()
        row = await self._one("SELECT value FROM hitl_secrets WHERE name = ?", (name,))
        return str(row[0]) if row else None

    async def put_secret_if_absent(self, name: str, value: str) -> str:
        def run(db: sqlite3.Connection) -> str:
            db.execute(
                "INSERT INTO hitl_secrets (name, value) VALUES (?, ?) ON CONFLICT (name) DO NOTHING", (name, value)
            )
            return str(db.execute("SELECT value FROM hitl_secrets WHERE name = ?", (name,)).fetchone()[0])

        return await self._tx(run)

    async def put_secret(self, name: str, value: str) -> None:
        await self._write(
            lambda db: db.execute(
                "INSERT INTO hitl_secrets (name, value) VALUES (?, ?) "
                "ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                (name, value),
            )
        )

    def _notify(self, a: Approval) -> None:
        with _listeners_lock:
            subs = list(_listeners.get(self.path, {}).get(a.id, ()))
        for loop, queue in subs:
            loop.call_soon_threadsafe(queue.put_nowait, a)

    async def close(self) -> None:
        def shut(_: sqlite3.Connection | None = None) -> None:
            if self._db is not None:
                self._db.close()
                self._db = None

        loop = asyncio.get_running_loop()
        await loop.run_in_executor(self._executor, shut)

    # ---------------------------------------------------------------- approvals

    async def create_or_get(self, approval: Approval) -> Created:
        def run(db: sqlite3.Connection) -> Created:
            cur = db.execute(
                "INSERT INTO hitl_approvals (id, idempotency_key, status, tenant, tool, requested_at, expires_at, "
                "version, doc) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (idempotency_key) DO NOTHING",
                (
                    approval.id,
                    approval.idempotency_key,
                    approval.status,
                    approval.tenant,
                    approval.action.tool,
                    approval.requested_at,
                    approval.expires_at,
                    approval.version,
                    _dump(approval),
                ),
            )
            if cur.rowcount == 1:
                return Created(approval, True)
            row = db.execute(
                "SELECT doc FROM hitl_approvals WHERE idempotency_key = ?", (approval.idempotency_key,)
            ).fetchone()
            return Created(Approval.model_validate_json(row[0]), False)

        return await self._tx(run)

    async def get(self, approval_id: str) -> Approval | None:
        row = await self._one("SELECT doc FROM hitl_approvals WHERE id = ?", (approval_id,))
        return Approval.model_validate_json(row[0]) if row else None

    async def find_by_key(self, key: str) -> Approval | None:
        row = await self._one("SELECT doc FROM hitl_approvals WHERE idempotency_key = ?", (key,))
        return Approval.model_validate_json(row[0]) if row else None

    async def find_by_key_prefix(self, prefix: str, limit: int) -> builtins.list[Approval]:
        """Approvals whose ``idempotency_key`` starts with ``prefix``, newest first, at most ``limit``."""
        # A range over the UNIQUE index (BINARY collation compares UTF-8 bytes), then an exact prefix check.
        rows = await self._all(
            "SELECT doc FROM hitl_approvals WHERE idempotency_key >= ? AND idempotency_key < ? "
            "ORDER BY requested_at DESC, id DESC LIMIT ?",
            (prefix, prefix + "\U0010ffff", limit),
        )
        out = [Approval.model_validate_json(r[0]) for r in rows]
        return [a for a in out if a.idempotency_key.startswith(prefix)]

    async def update(self, approval: Approval, expected_version: int) -> Approval | Conflict:
        def current(db: sqlite3.Connection) -> Conflict:
            row = db.execute("SELECT doc FROM hitl_approvals WHERE id = ?", (approval.id,)).fetchone()
            return Conflict(Approval.model_validate_json(row[0]) if row else None)

        def run(db: sqlite3.Connection) -> Approval | Conflict:
            if approval.version <= expected_version:
                return current(db)
            cur = db.execute(
                "UPDATE hitl_approvals SET status = ?, tenant = ?, expires_at = ?, version = ?, doc = ? "
                "WHERE id = ? AND version = ?",
                (
                    approval.status,
                    approval.tenant,
                    approval.expires_at,
                    approval.version,
                    _dump(approval),
                    approval.id,
                    expected_version,
                ),
            )
            return approval if cur.rowcount == 1 else current(db)

        out = await self._tx(run)
        if not isinstance(out, Conflict):
            self._notify(out)
        return out

    async def list(
        self,
        *,
        status: ApprovalStatus | None = None,
        tenant: TenantSelector = ANY_TENANT,
        tool: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> Page:
        where: list[str] = []
        params: list[Any] = []
        if status is not None:
            where.append("status = ?")
            params.append(status)
        tenants = tenant_list(tenant)
        if tenants is not None:
            named = [t for t in tenants if t is not None]
            parts = [f"tenant IN ({', '.join('?' for _ in named)})"] if named else []
            if None in tenants:
                parts.append("tenant IS NULL")
            where.append(f"({' OR '.join(parts)})" if parts else "0")
            params.extend(named)
        if tool is not None:
            where.append("tool = ?")
            params.append(tool)
        if cursor:
            at, aid = decode_cursor(cursor)
            where.append("(requested_at < ? OR (requested_at = ? AND id < ?))")
            params.extend([at, at, aid])
        n = max(1, min(limit, 1000))
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        sql = f"SELECT doc FROM hitl_approvals {clause} ORDER BY requested_at DESC, id DESC LIMIT ?"
        rows = await self._all(sql, (*params, n + 1))
        items = tuple(Approval.model_validate_json(r[0]) for r in rows[:n])
        nxt = encode_cursor(items[-1].requested_at, items[-1].id) if len(rows) > n and items else None
        return Page(items, nxt)

    async def due_for_expiry(self, now_iso: str, limit: int) -> builtins.list[Approval]:
        rows = await self._all(
            "SELECT doc FROM hitl_approvals WHERE status = 'pending' AND expires_at <= ? ORDER BY expires_at LIMIT ?",
            (now_iso, limit),
        )
        return [Approval.model_validate_json(r[0]) for r in rows]

    async def watch(self, approval_id: str) -> AsyncIterator[Approval]:
        """New versions of one approval written through any store on this file in this process (other processes are
        seen by the gate's polling)."""
        entry: _Listener = (asyncio.get_running_loop(), asyncio.Queue())
        with _listeners_lock:
            _listeners.setdefault(self.path, {}).setdefault(approval_id, []).append(entry)
        try:
            while True:
                yield await entry[1].get()
        finally:
            with _listeners_lock:
                subs = _listeners.get(self.path, {}).get(approval_id, [])
                if entry in subs:
                    subs.remove(entry)
                if not subs:
                    _listeners.get(self.path, {}).pop(approval_id, None)

    # ---------------------------------------------------------------- limits

    @staticmethod
    def _usage_in(db: sqlite3.Connection, key: str, window_ms: float, now: float) -> float:
        row = db.execute(
            "SELECT COALESCE(SUM(amount), 0) FROM hitl_limits WHERE key = ? AND at > ? "
            "AND (state = 'committed' OR expires_at > ?)",
            (key, now - window_ms, now),
        ).fetchone()
        return float(row[0])

    async def reserve(
        self, *, key: str, amount: float, max: float, window_ms: float, ttl_ms: float, now: float
    ) -> ReserveResult:
        def run(db: sqlite3.Connection) -> ReserveResult:
            db.execute("DELETE FROM hitl_limits WHERE key = ? AND state = 'reserved' AND expires_at <= ?", (key, now))
            used = self._usage_in(db, key, window_ms, now)
            if not math.isinf(max) and used + amount > max:
                return ReserveResult(ok=False, usage=used)
            rid = new_id("rsv")
            db.execute(
                "INSERT INTO hitl_limits (id, key, amount, at, state, expires_at) VALUES (?, ?, ?, ?, 'reserved', ?)",
                (rid, key, amount, now, now + ttl_ms),
            )
            return ReserveResult(ok=True, id=rid)

        return await self._tx(run)

    async def commit(self, reservation_id: str, now: float, held: HeldReservation | None = None) -> None:
        if held is None:
            await self._write(
                lambda db: db.execute("UPDATE hitl_limits SET state = 'committed' WHERE id = ?", (reservation_id,))
            )
            return
        # Upsert, so a reservation cleaned after its TTL still counts once committed.
        await self._write(
            lambda db: db.execute(
                "INSERT INTO hitl_limits (id, key, amount, at, state, expires_at) VALUES (?, ?, ?, ?, 'committed', 0) "
                "ON CONFLICT (id) DO UPDATE SET state = 'committed'",
                (reservation_id, held.key, held.amount, held.at),
            )
        )

    async def hold(self, reservation_id: str) -> None:
        """A reservation of an unsettled execution never expires (8.64e15 is the largest Date)."""
        await self._write(
            lambda db: db.execute(
                "UPDATE hitl_limits SET expires_at = 8.64e15 WHERE id = ? AND state = 'reserved'", (reservation_id,)
            )
        )

    async def release(self, reservation_id: str) -> None:
        await self._write(
            lambda db: db.execute("DELETE FROM hitl_limits WHERE id = ? AND state = 'reserved'", (reservation_id,))
        )

    async def usage(self, key: str, window_ms: float, now: float) -> float:
        return await self._run(lambda db: self._usage_in(db, key, window_ms, now))

    # ---------------------------------------------------------------- history

    async def append_history(
        self, entry: HistoryEntry, *, now: float, retention_ms: float | None, max_entries: int
    ) -> None:
        def run(db: sqlite3.Connection) -> None:
            db.execute(
                "INSERT OR IGNORE INTO hitl_history (id, scope, at, doc) VALUES (?, ?, ?, ?)",
                (entry.id, entry.scope, entry.at, json.dumps(entry.to_json(), separators=(",", ":"))),
            )
            if retention_ms is not None:
                db.execute("DELETE FROM hitl_history WHERE scope = ? AND at <= ?", (entry.scope, now - retention_ms))
            db.execute(
                "DELETE FROM hitl_history WHERE scope = ? AND seq NOT IN "
                "(SELECT seq FROM hitl_history WHERE scope = ? ORDER BY at DESC, seq DESC LIMIT ?)",
                (entry.scope, entry.scope, max_entries),
            )

        await self._tx(run)

    async def read_history(self, scope: str) -> builtins.list[HistoryEntry]:
        rows = await self._all("SELECT doc FROM hitl_history WHERE scope = ? ORDER BY at, seq", (scope,))
        return [HistoryEntry.from_json(json.loads(r[0])) for r in rows]

    # ---------------------------------------------------------------- executions

    async def put_execution(self, execution: Execution, *, lease_ms: float | None = None) -> ExecutionPut:
        def run(db: sqlite3.Connection) -> ExecutionPut:
            cur = db.execute(
                "INSERT INTO hitl_executions (key, status, consumed_at, doc) VALUES (?, ?, ?, ?) "
                "ON CONFLICT (key) DO NOTHING",
                (execution.key, execution.status, execution.consumed_at, execution.model_dump_json()),
            )
            if cur.rowcount == 1:
                return ExecutionPut(execution, True)
            row = db.execute("SELECT doc FROM hitl_executions WHERE key = ?", (execution.key,)).fetchone()
            return ExecutionPut(Execution.model_validate_json(row[0]), False)

        return await self._tx(run)

    async def get_execution(self, key: str) -> Execution | None:
        row = await self._one("SELECT doc FROM hitl_executions WHERE key = ?", (key,))
        return Execution.model_validate_json(row[0]) if row else None

    async def takeover_execution(
        self, key: str, expected_owner: str | None, owner: str, lease_ms: float, *, now: float, expired: bool
    ) -> Execution | None:
        """Compare-and-set the holder of an unsettled execution inside one write transaction. One host:
        the lease is judged at ``now`` (the gate's clock)."""

        def run(db: sqlite3.Connection) -> Execution | None:
            row = db.execute("SELECT doc FROM hitl_executions WHERE key = ? AND status = 'consumed'", (key,)).fetchone()
            if not row:
                return None
            e = Execution.model_validate_json(row[0])
            if e.owner != expected_owner:
                return None
            if expired and e.lease_until is not None and now < e.lease_until:
                return None
            nxt = e.model_copy(update={"owner": owner, "lease_until": now + lease_ms})
            db.execute(
                "UPDATE hitl_executions SET doc = ? WHERE key = ? AND status = 'consumed'",
                (json.dumps(nxt.to_json(), separators=(",", ":")), key),
            )
            return nxt

        return await self._tx(run)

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
        def run(db: sqlite3.Connection) -> ExecutionSettled | None:
            row = db.execute("SELECT doc FROM hitl_executions WHERE key = ?", (key,)).fetchone()
            if not row:
                return None
            e = Execution.model_validate_json(row[0])
            if e.status == "settled":
                return ExecutionSettled(e, False)
            if owner is not None and e.owner != owner:
                return ExecutionSettled(e, False)
            if lease_live(e, lease_expired_by):
                return ExecutionSettled(e, False)
            nxt = e.model_copy(
                update={"status": "settled", "ok": ok, "settled_at": settled_at, "error_type": error_type}
            )
            db.execute(
                "UPDATE hitl_executions SET status = 'settled', doc = ? WHERE key = ? AND status = 'consumed'",
                (nxt.model_dump_json(), key),
            )
            return ExecutionSettled(nxt, True)

        return await self._tx(run)

    async def delete_execution(self, key: str) -> None:
        await self._write(
            lambda db: db.execute("DELETE FROM hitl_executions WHERE key = ? AND status = 'consumed'", (key,))
        )

    async def due_executions(
        self, before_iso: str, limit: int, *, now: float | None = None
    ) -> builtins.list[Execution]:
        rows = await self._all(
            "SELECT doc FROM hitl_executions WHERE status = 'consumed' AND consumed_at <= ? AND (? IS NULL OR "
            "json_extract(doc, '$.reentrant') = 1 OR json_extract(doc, '$.lease_until') IS NULL OR "
            "json_extract(doc, '$.lease_until') <= ?) ORDER BY consumed_at LIMIT ?",
            (before_iso, now, now, limit),
        )
        return [Execution.model_validate_json(r[0]) for r in rows]

    # ---------------------------------------------------------------- grants

    async def put_grant(self, grant: Grant) -> None:
        await self._write(
            lambda db: db.execute(
                "INSERT OR REPLACE INTO hitl_grants (id, tenant, scope_key, tool, expires_at, revoked_at, doc) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    grant.id,
                    grant.tenant,
                    f"{grant.scope}:{grant.scope_key}",
                    grant.tool,
                    grant.expires_at,
                    grant.revoked_at,
                    _dump(grant),
                ),
            )
        )

    async def find_grants(self, query: GrantQuery) -> builtins.list[Grant]:
        if not query.scope_keys:
            return []
        marks = ", ".join("?" for _ in query.scope_keys)
        rows = await self._all(
            f"SELECT doc FROM hitl_grants WHERE tool = ? AND tenant IS ? AND scope_key IN ({marks}) "
            "AND revoked_at IS NULL AND expires_at > ? ORDER BY id",
            (query.tool, query.tenant, *query.scope_keys, query.now_iso),
        )
        return [Grant.model_validate_json(r[0]) for r in rows]

    async def revoke_grant(self, grant_id: str, now_iso: str) -> bool:
        def run(db: sqlite3.Connection) -> bool:
            row = db.execute("SELECT doc FROM hitl_grants WHERE id = ? AND revoked_at IS NULL", (grant_id,)).fetchone()
            if not row:
                return False
            g = Grant.model_validate_json(row[0]).model_copy(update={"revoked_at": now_iso})
            db.execute("UPDATE hitl_grants SET revoked_at = ?, doc = ? WHERE id = ?", (now_iso, _dump(g), grant_id))
            return True

        return await self._tx(run)


def sqlite(path: str | Path = DEFAULT_PATH, *, busy_timeout_ms: int = 5000, readonly: bool = False) -> SqliteStore:
    """``hitl.sqlite(".viewport/hitl.sqlite")``: approvals, limits, grants and receipts in one file.
    ``readonly=True`` (dashboards, auditors): the file must exist and every write raises ``hitl.read_only``."""
    return SqliteStore(path, busy_timeout_ms=busy_timeout_ms, readonly=readonly)


__all__ = ["DEFAULT_PATH", "SCHEMA", "SqliteReceipts", "SqliteStore", "sqlite"]
