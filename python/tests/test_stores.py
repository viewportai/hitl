from __future__ import annotations

import os
import threading
import time
from typing import TYPE_CHECKING

import pytest

from viewportai import hitl
from viewportai.hitl import Conflict
from viewportai.hitl._sqlite import SqliteStore
from viewportai.hitl._sync import run_sync
from viewportai.hitl.testing import sample_approval, store_contract

if TYPE_CHECKING:
    from pathlib import Path

DSN = os.environ.get("VIEWPORT_HITL_TEST_POSTGRES_DSN")


async def test_memory_store_contract() -> None:
    await store_contract(hitl.memory)


async def test_sqlite_store_contract(tmp_path: Path) -> None:
    await store_contract(lambda: hitl.sqlite(tmp_path / "hitl.sqlite"))


async def test_sqlite_in_memory_contract() -> None:
    await store_contract(lambda: hitl.sqlite(":memory:"))


@pytest.mark.skipif(DSN is None, reason="VIEWPORT_HITL_TEST_POSTGRES_DSN is not set")
async def test_postgres_store_contract() -> None:
    from viewportai.hitl._postgres import PostgresStore

    prefix = f"hitl_t{time.time_ns() % 10**9}_"

    async def drop(store: hitl.HitlStore) -> None:
        assert isinstance(store, PostgresStore)
        await store.drop_tables()

    await store_contract(lambda: hitl.postgres(DSN or "", prefix=prefix), cleanup=drop)


def test_sqlite_cas_across_threads_and_connections(tmp_path: Path) -> None:
    """Many threads, each with its own connection to one file: exactly one CAS winner."""
    path = tmp_path / "race.sqlite"
    a = run_sync(SqliteStore(path).create_or_get(sample_approval())).approval
    results: list[object] = []
    lock = threading.Lock()
    start = threading.Barrier(12)

    def writer(i: int) -> None:
        store = SqliteStore(path)
        start.wait()
        out = run_sync(store.update(a.model_copy(update={"version": 2, "decided_by": f"w{i}"}), 1))
        with lock:
            results.append(out)
        run_sync(store.close())

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(not isinstance(r, Conflict) for r in results) == 1


def test_sqlite_reservations_across_threads(tmp_path: Path) -> None:
    path = tmp_path / "limits.sqlite"
    oks: list[bool] = []
    lock = threading.Lock()
    start = threading.Barrier(16)

    def writer() -> None:
        store = SqliteStore(path)
        start.wait()
        r = run_sync(store.reserve(key="k", amount=1, max=5, window_ms=60_000, ttl_ms=60_000, now=1000))
        with lock:
            oks.append(r.ok)
        run_sync(store.close())

    threads = [threading.Thread(target=writer) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(oks) == 5


def test_root_factories_are_plain_functions_and_their_classes_are_exported() -> None:
    """``hitl.postgres(dsn)``, ``hitl.sqlite(path)`` and the channel factories are ordinary functions at the package
    root (no callable modules), next to the classes they return."""
    import inspect

    pairs = {
        "sqlite": "SqliteStore",
        "postgres": "PostgresStore",
        "slack": "SlackChannel",
        "webhook": "WebhookChannel",
        "web": "WebChannel",
        "console": "ConsoleChannel",
        "terminal": "TerminalChannel",
    }
    for factory, cls in pairs.items():
        fn = getattr(hitl, factory)
        assert inspect.isfunction(fn), f"hitl.{factory} is {type(fn).__name__}, not a function"
        assert inspect.isclass(getattr(hitl, cls)), f"hitl.{cls} is not a class"
        assert factory in hitl.__all__ and cls in hitl.__all__
    assert isinstance(hitl.sqlite(":memory:"), hitl.SqliteStore)
    assert isinstance(hitl.terminal(tty=True), hitl.TerminalChannel)
