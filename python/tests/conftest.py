from __future__ import annotations

import asyncio
import os
from typing import TYPE_CHECKING, Any

import pytest

from viewportai.hitl._sqlite import SqliteStore

if TYPE_CHECKING:
    from collections.abc import Iterator

pytest_plugins = ["viewportai.hitl.pytest_plugin"]

pytest_plugins += ["pytester"]

# Gates on shared stores need a redaction key; tests that check the error unset it.
os.environ.setdefault("VIEWPORT_REDACT_KEY", "test-redaction-master-key-0001-for-the-suite")


@pytest.fixture(autouse=True)
def _close_sqlite_stores(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Close every SQLite store a test opened, so no connection is left for the garbage collector (Python 3.13+
    warns: unclosed database). Leaks fail the suite through pyproject's filterwarnings."""
    opened: list[SqliteStore] = []
    init = SqliteStore.__init__

    def tracked(self: SqliteStore, *args: Any, **kwargs: Any) -> None:
        init(self, *args, **kwargs)
        opened.append(self)

    monkeypatch.setattr(SqliteStore, "__init__", tracked)
    yield
    for store in opened:
        asyncio.run(store.close())
