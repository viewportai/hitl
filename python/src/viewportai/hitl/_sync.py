"""Run a coroutine from sync code. Without a running loop it runs on a fresh loop in this thread; inside a running
loop (a sync tool called from async code) it runs on a worker thread so the caller's loop is never re-entered. The
caller's context (fake scopes, the ambient sink) travels with it."""

from __future__ import annotations

import asyncio
import contextvars
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any, TypeVar

if TYPE_CHECKING:
    from collections.abc import Coroutine

T = TypeVar("T")

_pool = ThreadPoolExecutor(max_workers=32, thread_name_prefix="viewport-hitl-sync")


def run_sync(coro: Coroutine[Any, Any, T]) -> T:
    """Run ``coro`` to completion and return its result."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    ctx = contextvars.copy_context()
    return _pool.submit(ctx.run, asyncio.run, coro).result()


__all__ = ["run_sync"]
