"""``hitl.postgres(dsn)``: approvals, limits, grants and receipts in PostgreSQL, on psycopg 3 async (the
``[postgres]`` extra). Compare-and-set is ``UPDATE ... WHERE id = %s AND version = %s``, creation is ``INSERT ... ON
CONFLICT (idempotency_key) DO NOTHING``, limit reservations and receipt appends serialize on transaction-scoped
advisory locks, and waiters are woken with ``LISTEN/NOTIFY`` (polling stays as a backstop). Same tables as the
TypeScript package."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import re
import weakref
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any, Final, LiteralString, TypeVar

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
    tenant_list,
)

if TYPE_CHECKING:
    import builtins
    from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Sequence

    from psycopg import AsyncConnection

    from .store._types import TenantSelector

T = TypeVar("T")
CHANNEL = "viewport_hitl_approvals"
_PREFIX = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,40}")


def _psycopg() -> Any:  # noqa: ANN401 - the optional module
    try:
        import psycopg
    except ImportError as e:  # pragma: no cover - depends on the environment
        raise HitlError(
            "hitl.store_unavailable",
            "The postgres store needs psycopg 3: install the postgres extra "
            "(from a hitl checkout: uv sync --extra postgres)",
        ) from e
    return psycopg


def _sql(text: str) -> LiteralString:
    """Our SQL with the validated table prefix interpolated (the prefix is checked against ``[A-Za-z_][A-Za-z0-9_]*``;
    values always travel as parameters)."""
    return text  # pyright: ignore[reportReturnType]


_NOW_MS: Final = "(extract(epoch from clock_timestamp()) * 1000)"
"""The database clock in epoch milliseconds."""


def _doc(v: object) -> Any:  # noqa: ANN401 - JSON
    return json.loads(v) if isinstance(v, str | bytes) else v


class PostgresReceipts:
    """The default chain in ``<prefix>receipts``; tenant chains in ``<prefix>tenant_receipts``. One advisory lock per
    chain, so tenants never wait on each other."""

    def __init__(self, store: PostgresStore) -> None:
        self._s = store

    async def append(self, receipt: Receipt, expected_head: str | None) -> Receipt | Conflict:
        t = self._s.tables["receipts"]
        tt = self._s.tables["tenant_receipts"]
        tenant = receipt.get("tenant")
        tenant = tenant if isinstance(tenant, str) else None

        async def run(c: AsyncConnection[Any]) -> Receipt | Conflict:
            lock = f"viewport_hitl_receipts:{t}:{'' if tenant is None else f't:{tenant}'}"
            await c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lock,))
            if tenant is None:
                cur = await c.execute(_sql(f"SELECT entry_digest FROM {t} ORDER BY seq DESC LIMIT 1"))
            else:
                cur = await c.execute(
                    _sql(f"SELECT entry_digest FROM {tt} WHERE tenant = %s ORDER BY seq DESC LIMIT 1"), (tenant,)
                )
            row = await cur.fetchone()
            if (row[0] if row else None) != expected_head:
                return Conflict()
            if tenant is None:
                await c.execute(
                    _sql(f"INSERT INTO {t} (seq, entry_digest, doc) VALUES (%s, %s, %s::jsonb)"),
                    (receipt["seq"], receipt["entry_digest"], json.dumps(receipt)),
                )
            else:
                await c.execute(
                    _sql(f"INSERT INTO {tt} (tenant, seq, entry_digest, doc) VALUES (%s, %s, %s, %s::jsonb)"),
                    (tenant, receipt["seq"], receipt["entry_digest"], json.dumps(receipt)),
                )
            return receipt

        return await self._s._tx(run)  # pyright: ignore[reportPrivateUsage]

    async def head(self, chain: str | None = None) -> ChainHead | None:
        if chain is None:
            t = self._s.tables["receipts"]
            row = await self._s._one(f"SELECT seq, entry_digest FROM {t} ORDER BY seq DESC LIMIT 1", ())  # pyright: ignore[reportPrivateUsage]
        else:
            tt = self._s.tables["tenant_receipts"]
            row = await self._s._one(  # pyright: ignore[reportPrivateUsage]
                f"SELECT seq, entry_digest FROM {tt} WHERE tenant = %s ORDER BY seq DESC LIMIT 1", (chain,)
            )
        return ChainHead(int(row[0]), str(row[1])) if row else None

    async def read(
        self, from_seq: int = 1, *, chain: str | None = None, limit: int | None = None
    ) -> AsyncIterator[Receipt]:
        t = self._s.tables["receipts"]
        tt = self._s.tables["tenant_receipts"]
        nxt = max(1, from_seq)
        left = limit if limit is not None else math.inf
        while left > 0:
            page = int(min(500, left))
            if chain is None:
                rows = await self._s._all(f"SELECT doc FROM {t} WHERE seq >= %s ORDER BY seq LIMIT %s", (nxt, page))  # pyright: ignore[reportPrivateUsage]
            else:
                rows = await self._s._all(  # pyright: ignore[reportPrivateUsage]
                    f"SELECT doc FROM {tt} WHERE tenant = %s AND seq >= %s ORDER BY seq LIMIT %s", (chain, nxt, page)
                )
            for (doc,) in rows:
                yield dict(_doc(doc))
            left -= len(rows)
            if len(rows) < page:
                return
            nxt = int(_doc(rows[-1][0])["seq"]) + 1

    async def chains(self) -> builtins.list[str]:
        """Tenants that have a chain, sorted."""
        tt = self._s.tables["tenant_receipts"]
        rows = await self._s._all(f"SELECT DISTINCT tenant FROM {tt} ORDER BY tenant", ())  # pyright: ignore[reportPrivateUsage]
        return [str(r[0]) for r in rows]


_log = logging.getLogger("viewportai.hitl")

LISTEN_BACKOFF_S: Final = (0.1, 30.0)
"""Reconnect backoff of the shared LISTEN connection, first and longest wait in seconds."""


class _Listener:
    """One LISTEN connection per store and event loop, outside the query pool, fanning notifications out to
    waiters by approval id. It reconnects with backoff when the connection fails; while it is down waiters are simply
    not woken, and the gate's polling (always running as a backstop) carries them. After a reconnect all waiters are
    woken once, so a decision that landed while it was down is read promptly."""

    def __init__(self, store: PostgresStore) -> None:
        self._store = store
        self._waiters: dict[str, set[asyncio.Event]] = {}
        self._task: asyncio.Task[None] | None = None
        self.connected = asyncio.Event()

    def add(self, approval_id: str) -> asyncio.Event:
        ev = asyncio.Event()
        self._waiters.setdefault(approval_id, set()).add(ev)
        if self._task is None or self._task.done():
            self._task = asyncio.ensure_future(self._run())
        return ev

    def remove(self, approval_id: str, ev: asyncio.Event) -> None:
        group = self._waiters.get(approval_id)
        if group is not None:
            group.discard(ev)
            if not group:
                del self._waiters[approval_id]
        if not self._waiters and self._task is not None:
            self._task.cancel()
            self._task = None
            self.connected.clear()

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
        self.connected.clear()

    def _wake_all(self) -> None:
        for group in self._waiters.values():
            for ev in group:
                ev.set()

    async def _run(self) -> None:
        first, longest = LISTEN_BACKOFF_S
        backoff = first
        reconnect = False
        while True:
            conn: AsyncConnection[Any] | None = None
            try:
                conn = await self._store._new_conn()  # pyright: ignore[reportPrivateUsage]
                await conn.execute(_sql(f"LISTEN {CHANNEL}"))
                backoff = first
                self.connected.set()
                if reconnect:
                    self._wake_all()
                async for note in conn.notifies():
                    for ev in self._waiters.get(note.payload, ()):
                        ev.set()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                _log.warning(
                    "postgres LISTEN connection failed (%s); waiters poll until it reconnects", type(e).__name__
                )
            finally:
                reconnect = True
                self.connected.clear()
                if conn is not None:
                    with contextlib.suppress(Exception):
                        await conn.close()
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, longest)


def _finish_all(conns: list[AsyncConnection[Any]]) -> None:
    """Close connections whose event loop is gone, synchronously (an async close needs that loop)."""
    while conns:
        conn = conns.pop()  # held until finished: dropped first, it would be collected (and warn) still open
        with contextlib.suppress(Exception):
            conn.pgconn.finish()


class PostgresStore:
    """PostgreSQL store. Construct with ``hitl.postgres(dsn)``; tables are created on first use. Connections are
    pooled per event loop (psycopg async connections belong to one loop), up to ``max_connections`` idle each."""

    def __init__(
        self,
        dsn: str,
        *,
        prefix: str = "hitl_",
        max_connections: int = 10,
        connect: Callable[[], Awaitable[AsyncConnection[Any]]] | None = None,
        readonly: bool = False,
    ) -> None:
        if not _PREFIX.fullmatch(prefix):
            raise HitlError("hitl.store_invalid", "postgres prefix must be letters, digits and _")
        self.dsn = dsn
        self.tables = {
            k: f"{prefix}{k}"
            for k in (
                "approvals",
                "limits",
                "grants",
                "receipts",
                "tenant_receipts",
                "secrets",
                "taints",
                "history",
                "executions",
            )
        }
        self.readonly = readonly
        """Opened read-only: no migrations, every write raises ``HitlError("hitl.read_only")``, and
        connections the store opens run with ``default_transaction_read_only``. Pair it with a read-only role."""
        self._max = max_connections
        self._connect_fn = connect
        self._idle: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, list[AsyncConnection[Any]]] = (
            weakref.WeakKeyDictionary()
        )
        self._migrated = False
        self._receipts = PostgresReceipts(self)
        self._listeners: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, _Listener] = weakref.WeakKeyDictionary()

    @property
    def name(self) -> str:
        return "postgres"

    @property
    def receipts(self) -> PostgresReceipts:
        return self._receipts

    # ---------------------------------------------------------------- plumbing

    async def _new_conn(self) -> AsyncConnection[Any]:
        if self._connect_fn is not None:
            return await self._connect_fn()
        if self.readonly:
            ro: AsyncConnection[Any] = await _psycopg().AsyncConnection.connect(
                self.dsn, autocommit=True, options="-c default_transaction_read_only=on"
            )
            return ro
        conn: AsyncConnection[Any] = await _psycopg().AsyncConnection.connect(self.dsn, autocommit=True)
        return conn

    @asynccontextmanager
    async def _conn(self) -> AsyncGenerator[AsyncConnection[Any]]:
        loop = asyncio.get_running_loop()
        idle = self._idle.get(loop)
        if idle is None:
            idle = self._idle[loop] = []
            # A short-lived loop (gate.sync, asyncio.run per call) ends with its pool idle: close those connections
            # when the loop goes, so none is left open for the garbage collector.
            weakref.finalize(loop, _finish_all, idle)
        conn = idle.pop() if idle else await self._new_conn()
        if not self._migrated and not self.readonly:
            await self._migrate(conn)
        ok = False
        try:
            yield conn
            ok = True
        finally:
            if ok and not conn.closed and len(idle) < self._max:
                idle.append(conn)
            else:
                await conn.close()

    async def _migrate(self, conn: AsyncConnection[Any]) -> None:
        a, li, g, r, h = (self.tables[k] for k in ("approvals", "limits", "grants", "receipts", "history"))
        x = self.tables["executions"]
        async with conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock(hashtext('viewport_hitl_migrate'))")
            for sql in (
                f"CREATE TABLE IF NOT EXISTS {a} (id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, "
                "status TEXT NOT NULL, tenant TEXT, tool TEXT NOT NULL, requested_at TEXT NOT NULL, "
                "expires_at TEXT NOT NULL, version INTEGER NOT NULL, doc JSONB NOT NULL)",
                f"CREATE INDEX IF NOT EXISTS {a}_status ON {a} (status, expires_at)",
                f"CREATE INDEX IF NOT EXISTS {a}_requested ON {a} (requested_at DESC, id DESC)",
                f"CREATE TABLE IF NOT EXISTS {li} (id TEXT PRIMARY KEY, key TEXT NOT NULL, amount DOUBLE PRECISION "
                "NOT NULL, at DOUBLE PRECISION NOT NULL, state TEXT NOT NULL, expires_at DOUBLE PRECISION NOT NULL)",
                f"CREATE INDEX IF NOT EXISTS {li}_key ON {li} (key, at)",
                f"CREATE TABLE IF NOT EXISTS {g} (id TEXT PRIMARY KEY, tenant TEXT, scope_key TEXT NOT NULL, "
                "tool TEXT NOT NULL, expires_at TEXT NOT NULL, revoked_at TEXT, doc JSONB NOT NULL)",
                f"CREATE INDEX IF NOT EXISTS {g}_lookup ON {g} (tool, scope_key)",
                f"CREATE TABLE IF NOT EXISTS {h} (seq BIGSERIAL PRIMARY KEY, id TEXT NOT NULL UNIQUE, "
                "scope TEXT NOT NULL, at DOUBLE PRECISION NOT NULL, doc JSONB NOT NULL)",
                f"CREATE INDEX IF NOT EXISTS {h}_scope ON {h} (scope, at, seq)",
                f"CREATE TABLE IF NOT EXISTS {x} (key TEXT PRIMARY KEY, status TEXT NOT NULL, "
                "consumed_at TEXT NOT NULL, doc JSONB NOT NULL)",
                f"CREATE INDEX IF NOT EXISTS {x}_due ON {x} (status, consumed_at)",
                f"CREATE TABLE IF NOT EXISTS {r} (seq BIGINT PRIMARY KEY, entry_digest TEXT NOT NULL, "
                "doc JSONB NOT NULL)",
                f"CREATE TABLE IF NOT EXISTS {self.tables['secrets']} (name TEXT PRIMARY KEY, value TEXT NOT NULL)",
                f"CREATE TABLE IF NOT EXISTS {self.tables['taints']} (scope TEXT PRIMARY KEY, reason TEXT NOT NULL)",
                f"CREATE TABLE IF NOT EXISTS {self.tables['tenant_receipts']} (tenant TEXT NOT NULL, "
                "seq BIGINT NOT NULL, entry_digest TEXT NOT NULL, doc JSONB NOT NULL, PRIMARY KEY (tenant, seq))",
            ):
                await conn.execute(_sql(sql))
        self._migrated = True

    def _writable(self) -> None:
        if self.readonly:
            raise HitlError("hitl.read_only", "The postgres store was opened read-only")

    async def _wone(self, sql: str, params: tuple[Any, ...]) -> Any:  # noqa: ANN401 - a row
        self._writable()
        return await self._one(sql, params)

    async def _tx(self, fn: Callable[[AsyncConnection[Any]], Awaitable[T]]) -> T:
        self._writable()
        async with self._conn() as c, c.transaction():
            return await fn(c)

    async def _one(self, sql: str, params: tuple[Any, ...]) -> Any:  # noqa: ANN401 - a row
        async with self._conn() as c:
            return await (await c.execute(_sql(sql), params)).fetchone()

    async def _all(self, sql: str, params: tuple[Any, ...]) -> builtins.list[Any]:
        async with self._conn() as c:
            return await (await c.execute(_sql(sql), params)).fetchall()

    async def _exec(self, sql: str, params: tuple[Any, ...]) -> int:
        self._writable()
        async with self._conn() as c:
            return (await c.execute(_sql(sql), params)).rowcount

    async def drop_tables(self) -> None:
        """Drop this store's tables (tests and teardown)."""
        await self._exec(f"DROP TABLE IF EXISTS {', '.join(self.tables.values())}", ())
        self._migrated = False

    async def close(self) -> None:
        loop = asyncio.get_running_loop()
        listener = self._listeners.pop(loop, None)
        if listener is not None:
            await listener.stop()
        for conns in list(self._idle.values()):
            while conns:
                await conns.pop().close()

    # ---------------------------------------------------------------- approvals

    async def create_or_get(self, approval: Approval) -> Created:
        t = self.tables["approvals"]
        row = await self._wone(
            f"INSERT INTO {t} (id, idempotency_key, status, tenant, tool, requested_at, expires_at, version, doc) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb) ON CONFLICT (idempotency_key) DO NOTHING RETURNING doc",
            (
                approval.id,
                approval.idempotency_key,
                approval.status,
                approval.tenant,
                approval.action.tool,
                approval.requested_at,
                approval.expires_at,
                approval.version,
                json.dumps(approval.to_json()),
            ),
        )
        if row:
            return Created(Approval.model_validate(_doc(row[0])), True)
        existing = await self.find_by_key(approval.idempotency_key)
        if existing is None:
            raise HitlError("hitl.store_unavailable", "approval vanished between insert and read")
        return Created(existing, False)

    async def get(self, approval_id: str) -> Approval | None:
        row = await self._one(f"SELECT doc FROM {self.tables['approvals']} WHERE id = %s", (approval_id,))
        return Approval.model_validate(_doc(row[0])) if row else None

    async def find_by_key(self, key: str) -> Approval | None:
        row = await self._one(f"SELECT doc FROM {self.tables['approvals']} WHERE idempotency_key = %s", (key,))
        return Approval.model_validate(_doc(row[0])) if row else None

    async def find_by_key_prefix(self, prefix: str, limit: int) -> builtins.list[Approval]:
        """Approvals whose ``idempotency_key`` starts with ``prefix``, newest first, at most ``limit``."""
        rows = await self._all(
            f"SELECT doc FROM {self.tables['approvals']} WHERE starts_with(idempotency_key, %s) "
            "ORDER BY requested_at DESC, id DESC LIMIT %s",
            (prefix, limit),
        )
        return [Approval.model_validate(_doc(r[0])) for r in rows]

    async def update(self, approval: Approval, expected_version: int) -> Approval | Conflict:
        t = self.tables["approvals"]
        if approval.version > expected_version:
            row = await self._wone(
                f"UPDATE {t} SET status = %s, tenant = %s, expires_at = %s, version = %s, doc = %s::jsonb "
                "WHERE id = %s AND version = %s RETURNING doc",
                (
                    approval.status,
                    approval.tenant,
                    approval.expires_at,
                    approval.version,
                    json.dumps(approval.to_json()),
                    approval.id,
                    expected_version,
                ),
            )
            if row:
                await self._exec("SELECT pg_notify(%s, %s)", (CHANNEL, approval.id))
                return Approval.model_validate(_doc(row[0]))
        return Conflict(await self.get(approval.id))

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
            where.append("status = %s")
            params.append(status)
        tenants = tenant_list(tenant)
        if tenants is not None:
            named = [t for t in tenants if t is not None]
            parts = ["tenant = ANY(%s::text[])"] if named else []
            if None in tenants:
                parts.append("tenant IS NULL")
            where.append(f"({' OR '.join(parts)})" if parts else "FALSE")
            if named:
                params.append(named)
        if tool is not None:
            where.append("tool = %s")
            params.append(tool)
        if cursor:
            at, aid = decode_cursor(cursor)
            where.append("(requested_at, id) < (%s, %s)")
            params.extend([at, aid])
        n = max(1, min(limit, 1000))
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        rows = await self._all(
            f"SELECT doc FROM {self.tables['approvals']} {clause} ORDER BY requested_at DESC, id DESC LIMIT %s",
            (*params, n + 1),
        )
        items = tuple(Approval.model_validate(_doc(r[0])) for r in rows[:n])
        nxt = encode_cursor(items[-1].requested_at, items[-1].id) if len(rows) > n and items else None
        return Page(items, nxt)

    async def due_for_expiry(self, now_iso: str, limit: int) -> builtins.list[Approval]:
        rows = await self._all(
            f"SELECT doc FROM {self.tables['approvals']} WHERE status = 'pending' AND expires_at <= %s "
            "ORDER BY expires_at LIMIT %s",
            (now_iso, limit),
        )
        return [Approval.model_validate(_doc(r[0])) for r in rows]

    def _listener(self) -> _Listener:
        loop = asyncio.get_running_loop()
        listener = self._listeners.get(loop)
        if listener is None:
            listener = self._listeners[loop] = _Listener(self)
        return listener

    async def watch(self, approval_id: str) -> AsyncIterator[Approval]:
        """Pushes new versions of one approval via ``LISTEN/NOTIFY``. Every waiter of this store (per event loop)
        shares one listening connection outside the query pool, so waiters never hold connections."""
        listener = self._listener()
        ev = listener.add(approval_id)
        try:
            while True:
                await ev.wait()
                ev.clear()
                a = await self.get(approval_id)
                if a is not None:
                    yield a
        finally:
            listener.remove(approval_id, ev)

    async def update_history(self, entry_id: str, event: dict[str, Any]) -> bool:
        n = await self._exec(
            f"UPDATE {self.tables['history']} SET doc = jsonb_set(doc, '{{event}}', %s::jsonb) WHERE id = %s",
            (json.dumps(event), entry_id),
        )
        return n > 0

    # ---------------------------------------------------------------- history taints

    async def taint(self, scope: str, reason: str) -> None:
        await self._exec(
            f"INSERT INTO {self.tables['taints']} (scope, reason) VALUES (%s, %s) "
            "ON CONFLICT (scope) DO UPDATE SET reason = EXCLUDED.reason",
            (scope, reason),
        )

    async def tainted_scopes(self, scopes: Sequence[str]) -> builtins.list[str]:
        if not scopes:
            return []
        rows = await self._all(
            f"SELECT scope FROM {self.tables['taints']} WHERE scope = ANY(%s::text[])", (list(scopes),)
        )
        return [str(r[0]) for r in rows]

    async def clear_taint(self, scope: str) -> None:
        await self._exec(f"DELETE FROM {self.tables['taints']} WHERE scope = %s", (scope,))

    # ---------------------------------------------------------------- secrets

    async def get_secret(self, name: str) -> str | None:
        """Refused on a read-only store: dashboards and auditors never read secrets."""
        self._writable()
        row = await self._one(f"SELECT value FROM {self.tables['secrets']} WHERE name = %s", (name,))
        return str(row[0]) if row else None

    async def put_secret_if_absent(self, name: str, value: str) -> str:
        await self._exec(
            f"INSERT INTO {self.tables['secrets']} (name, value) VALUES (%s, %s) ON CONFLICT (name) DO NOTHING",
            (name, value),
        )
        got = await self.get_secret(name)
        if got is None:
            raise HitlError("hitl.store_unavailable", "secret vanished between insert and read")
        return got

    async def put_secret(self, name: str, value: str) -> None:
        await self._exec(
            f"INSERT INTO {self.tables['secrets']} (name, value) VALUES (%s, %s) "
            "ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value",
            (name, value),
        )

    # ---------------------------------------------------------------- limits

    async def _usage_with(self, c: AsyncConnection[Any], key: str, window_ms: float, now: float) -> float:
        row = await (
            await c.execute(
                f"SELECT COALESCE(SUM(amount), 0) FROM {self.tables['limits']} WHERE key = %s AND at > %s "  # pyright: ignore[reportArgumentType]
                "AND (state = 'committed' OR expires_at > %s)",
                (key, now - window_ms, now),
            )
        ).fetchone()
        return float(row[0]) if row else 0.0

    async def reserve(
        self, *, key: str, amount: float, max: float, window_ms: float, ttl_ms: float, now: float
    ) -> ReserveResult:
        t = self.tables["limits"]

        async def run(c: AsyncConnection[Any]) -> ReserveResult:
            await c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"viewport_hitl_limit:{key}",))
            await c.execute(
                _sql(f"DELETE FROM {t} WHERE key = %s AND state = 'reserved' AND expires_at <= %s"), (key, now)
            )
            used = await self._usage_with(c, key, window_ms, now)
            if not math.isinf(max) and used + amount > max:
                return ReserveResult(ok=False, usage=used)
            rid = new_id("rsv")
            await c.execute(
                _sql(
                    f"INSERT INTO {t} (id, key, amount, at, state, expires_at) VALUES (%s, %s, %s, %s, 'reserved', %s)"
                ),
                (rid, key, amount, now, now + ttl_ms),
            )
            return ReserveResult(ok=True, id=rid)

        return await self._tx(run)

    async def commit(self, reservation_id: str, now: float, held: HeldReservation | None = None) -> None:
        t = self.tables["limits"]
        if held is None:
            await self._exec(f"UPDATE {t} SET state = 'committed' WHERE id = %s", (reservation_id,))
            return
        # Upsert, so a reservation cleaned after its TTL still counts once committed.
        await self._exec(
            f"INSERT INTO {t} (id, key, amount, at, state, expires_at) VALUES (%s, %s, %s, %s, 'committed', 0) "
            "ON CONFLICT (id) DO UPDATE SET state = 'committed'",
            (reservation_id, held.key, held.amount, held.at),
        )

    async def hold(self, reservation_id: str) -> None:
        """A reservation of an unsettled execution never expires (8.64e15 is the largest Date)."""
        await self._exec(
            f"UPDATE {self.tables['limits']} SET expires_at = 8.64e15 WHERE id = %s AND state = 'reserved'",
            (reservation_id,),
        )

    async def release(self, reservation_id: str) -> None:
        await self._exec(f"DELETE FROM {self.tables['limits']} WHERE id = %s AND state = 'reserved'", (reservation_id,))

    async def usage(self, key: str, window_ms: float, now: float) -> float:
        async with self._conn() as c:
            return await self._usage_with(c, key, window_ms, now)

    # ---------------------------------------------------------------- history

    async def append_history(
        self, entry: HistoryEntry, *, now: float, retention_ms: float | None, max_entries: int
    ) -> None:
        h = self.tables["history"]

        async def run(c: AsyncConnection[Any]) -> None:
            await c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"viewport_hitl_history:{h}:{entry.scope}",))
            await c.execute(
                _sql(
                    f"INSERT INTO {h} (id, scope, at, doc) VALUES (%s, %s, %s, %s::jsonb) ON CONFLICT (id) DO NOTHING"
                ),
                (entry.id, entry.scope, entry.at, json.dumps(entry.to_json())),
            )
            if retention_ms is not None:
                await c.execute(
                    _sql(f"DELETE FROM {h} WHERE scope = %s AND at <= %s"), (entry.scope, now - retention_ms)
                )
            await c.execute(
                _sql(
                    f"DELETE FROM {h} WHERE scope = %s AND seq NOT IN "
                    f"(SELECT seq FROM {h} WHERE scope = %s ORDER BY at DESC, seq DESC LIMIT %s)"
                ),
                (entry.scope, entry.scope, max_entries),
            )

        await self._tx(run)

    async def read_history(self, scope: str) -> builtins.list[HistoryEntry]:
        rows = await self._all(f"SELECT doc FROM {self.tables['history']} WHERE scope = %s ORDER BY at, seq", (scope,))
        return [HistoryEntry.from_json(_doc(r[0])) for r in rows]

    # ---------------------------------------------------------------- executions

    async def put_execution(self, execution: Execution, *, lease_ms: float | None = None) -> ExecutionPut:
        """With ``lease_ms``, ``lease_until`` comes from the database clock."""
        x = self.tables["executions"]
        if lease_ms is None:
            row = await self._wone(
                f"INSERT INTO {x} (key, status, consumed_at, doc) VALUES (%s, %s, %s, %s::jsonb) "
                "ON CONFLICT (key) DO NOTHING RETURNING doc",
                (execution.key, execution.status, execution.consumed_at, execution.model_dump_json()),
            )
        else:
            row = await self._wone(
                f"INSERT INTO {x} (key, status, consumed_at, doc) VALUES (%s, %s, %s, "
                f"%s::jsonb || jsonb_build_object('lease_until', {_NOW_MS} + %s::double precision)) "
                "ON CONFLICT (key) DO NOTHING RETURNING doc",
                (execution.key, execution.status, execution.consumed_at, execution.model_dump_json(), lease_ms),
            )
        if row:
            return ExecutionPut(Execution.model_validate(_doc(row[0])), True)
        cur = await self.get_execution(execution.key)
        if cur is None:
            raise HitlError("hitl.store_unavailable", "execution vanished between insert and read")
        return ExecutionPut(cur, False)

    async def get_execution(self, key: str) -> Execution | None:
        row = await self._one(f"SELECT doc FROM {self.tables['executions']} WHERE key = %s", (key,))
        return Execution.model_validate(_doc(row[0])) if row else None

    async def takeover_execution(
        self, key: str, expected_owner: str | None, owner: str, lease_ms: float, *, now: float, expired: bool
    ) -> Execution | None:
        """Compare-and-set the holder of an unsettled execution in one UPDATE. Lease arithmetic runs on
        the database clock (``clock_timestamp()``), so gates with skewed clocks agree; ``now`` is unused here."""
        del now
        row = await self._wone(
            f"UPDATE {self.tables['executions']} SET doc = doc || jsonb_build_object('owner', %s::text, "
            f"'lease_until', {_NOW_MS} + %s::double precision) "
            "WHERE key = %s AND status = 'consumed' AND (doc->>'owner') IS NOT DISTINCT FROM %s "
            f"AND (NOT %s::boolean OR (doc->>'lease_until') IS NULL "
            f"OR (doc->>'lease_until')::double precision <= {_NOW_MS}) RETURNING doc",
            (owner, lease_ms, key, expected_owner, expired),
        )
        return Execution.model_validate(_doc(row[0])) if row else None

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
        patch: dict[str, Any] = {"status": "settled", "ok": ok, "settled_at": settled_at}
        if error_type is not None:
            patch["error_type"] = error_type
        row = await self._wone(
            f"UPDATE {self.tables['executions']} SET status = 'settled', doc = doc || %s::jsonb "
            "WHERE key = %s AND status = 'consumed' AND (%s::text IS NULL OR doc->>'owner' = %s) "
            "AND (NOT %s::boolean OR (doc->>'reentrant') = 'true' OR (doc->>'lease_until') IS NULL "
            f"OR (doc->>'lease_until')::double precision <= {_NOW_MS}) RETURNING doc",
            (json.dumps(patch), key, owner, owner, lease_expired_by is not None),
        )
        if row:
            return ExecutionSettled(Execution.model_validate(_doc(row[0])), True)
        cur = await self.get_execution(key)
        return ExecutionSettled(cur, False) if cur is not None else None

    async def delete_execution(self, key: str) -> None:
        await self._exec(f"DELETE FROM {self.tables['executions']} WHERE key = %s AND status = 'consumed'", (key,))

    async def due_executions(
        self, before_iso: str, limit: int, *, now: float | None = None
    ) -> builtins.list[Execution]:
        # The lease is judged on the database clock.
        lease = (
            ""
            if now is None
            else " AND ((doc->>'reentrant') = 'true' OR (doc->>'lease_until') IS NULL "
            f"OR (doc->>'lease_until')::double precision <= {_NOW_MS})"
        )
        rows = await self._all(
            f"SELECT doc FROM {self.tables['executions']} WHERE status = 'consumed' AND consumed_at <= %s{lease} "
            "ORDER BY consumed_at LIMIT %s",
            (before_iso, limit),
        )
        return [Execution.model_validate(_doc(r[0])) for r in rows]

    # ---------------------------------------------------------------- grants

    async def put_grant(self, grant: Grant) -> None:
        await self._exec(
            f"INSERT INTO {self.tables['grants']} (id, tenant, scope_key, tool, expires_at, revoked_at, doc) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb) ON CONFLICT (id) DO UPDATE SET tenant = EXCLUDED.tenant, "
            "scope_key = EXCLUDED.scope_key, tool = EXCLUDED.tool, expires_at = EXCLUDED.expires_at, "
            "revoked_at = EXCLUDED.revoked_at, doc = EXCLUDED.doc",
            (
                grant.id,
                grant.tenant,
                f"{grant.scope}:{grant.scope_key}",
                grant.tool,
                grant.expires_at,
                grant.revoked_at,
                json.dumps(grant.to_json()),
            ),
        )

    async def find_grants(self, query: GrantQuery) -> builtins.list[Grant]:
        if not query.scope_keys:
            return []
        rows = await self._all(
            f"SELECT doc FROM {self.tables['grants']} WHERE tool = %s AND tenant IS NOT DISTINCT FROM %s "
            "AND scope_key = ANY(%s) AND revoked_at IS NULL AND expires_at > %s ORDER BY id",
            (query.tool, query.tenant, list(query.scope_keys), query.now_iso),
        )
        return [Grant.model_validate(_doc(r[0])) for r in rows]

    async def revoke_grant(self, grant_id: str, now_iso: str) -> bool:
        n = await self._exec(
            f"UPDATE {self.tables['grants']} SET revoked_at = %s, "
            "doc = jsonb_set(doc, '{revoked_at}', to_jsonb(%s::text)) WHERE id = %s AND revoked_at IS NULL",
            (now_iso, now_iso, grant_id),
        )
        return n == 1


def postgres(
    dsn: str,
    *,
    prefix: str = "hitl_",
    max_connections: int = 10,
    connect: Callable[[], Awaitable[AsyncConnection[Any]]] | None = None,
    readonly: bool = False,
) -> PostgresStore:
    """``hitl.postgres(os.environ["DATABASE_URL"])``. ``readonly=True`` for dashboards and auditors."""
    return PostgresStore(dsn, prefix=prefix, max_connections=max_connections, connect=connect, readonly=readonly)


__all__ = ["CHANNEL", "PostgresReceipts", "PostgresStore", "postgres"]
