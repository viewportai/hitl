"""Gated functions, the blocking ``gate.sync`` API and ``gate.grants``."""

from __future__ import annotations

import asyncio
import atexit
import concurrent.futures
import functools
import inspect
import threading
import time
import weakref
from typing import TYPE_CHECKING, Any, Generic, cast, overload

from viewportai.core import (
    FunctionTool,
    SinkLike,
    Tool,
    iso_timestamp,
)

from .._sync import run_sync
from .._types import (
    Action,
    Approval,
    DecidedVia,
    Grant,
    Review,
    ReviewInput,
    as_action,
)
from ..approval import (
    scope_keys,
)
from ..store import (
    ANY_TENANT,
    ExecutionSettled,
    GrantQuery,
)

if TYPE_CHECKING:
    import builtins
    from collections.abc import Callable, Coroutine, Mapping, Sequence

    from .._authorization import Authorization
    from .._types import Execution
    from ..channel import (
        RespondResult,
    )
    from ..policy import Decision, Policy
    from ..store._types import TenantSelector
    from ._context import GateContext
    from ._facade import Gate
from ._support import (
    BACKGROUND,
    GATED_MARK,
    P,
    R,
    gated_by,
)


class Grants:
    """Remembered approvals: ``await gate.grants.revoke(grant_id)``."""

    def __init__(self, c: GateContext) -> None:
        self._c = c

    async def revoke(self, grant_id: str) -> bool:
        env = self._c.env()
        return await env.store.revoke_grant(grant_id, iso_timestamp(env.clock.now()))

    async def list(self, action: Action | Mapping[str, Any]) -> builtins.list[Grant]:
        env = self._c.env()
        a = as_action(action)
        return await env.store.find_grants(
            GrantQuery(
                tenant=a.tenant if a.tenant is not None else self._c.tenant,
                scope_keys=scope_keys(a),
                tool=a.tool,
                now_iso=iso_timestamp(env.clock.now()),
            )
        )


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
        object.__setattr__(self, GATED_MARK, gated_by(gated))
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
        # The tool's async call path (a plain-def core tool's own __call__ runs to completion on its own loop): the
        # gate drives it here, so retries it starts move to the SyncGate's background loop.
        tool = self.tool
        base = cast("Callable[..., Coroutine[Any, Any, R]]", FunctionTool.__call__)  # pyright: ignore[reportUnknownMemberType]
        if isinstance(tool, FunctionTool):
            call: Callable[..., Coroutine[Any, Any, R]] = functools.partial(base, tool)
        else:
            call = cast("Callable[..., Coroutine[Any, Any, R]]", tool)
        return _drained(self._gate, call(*args, **kwargs))


class AsyncGatedFunction(_GatedBase[P, R]):
    """An async function behind a gate."""

    async def __call__(self, *args: P.args, **kwargs: P.kwargs) -> R:
        call = cast("Callable[..., Coroutine[Any, Any, R]]", self.tool)
        return await call(*args, **kwargs)


class Decorator:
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
        BACKGROUND.set(gate.sync._submit)  # pyright: ignore[reportPrivateUsage]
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
        """``gate.settle``: settle an execution by key from any process sharing the store. Idempotent."""
        return run_sync(self._gate.settle(execution_key, ok=ok, error_type=error_type, tenant=tenant))

    def clear_pending_history(
        self, execution_key: str, *, by: str, tenant: str | None = None, scopes: Sequence[str] | None = None
    ) -> int:
        """``gate.clear_pending_history``: finalize stuck pending history as abandoned (operator action)."""
        return run_sync(self._gate.clear_pending_history(execution_key, by=by, tenant=tenant, scopes=scopes))

    def clear_history_taint(self, scope: str, *, by: str) -> None:
        """``gate.clear_history_taint``: an operator clears a lost-history taint."""
        run_sync(self._gate.clear_history_taint(scope, by=by))

    def rotate_redact_key(self, tenant: str | None = None) -> None:
        """``gate.rotate_redact_key``: replace the stored redaction key for a tenant."""
        run_sync(self._gate.rotate_redact_key(tenant))

    def consume(
        self, approval_id: str, *, execution_key: str, tenant: str | None = None, args: object = None
    ) -> Authorization:
        """``gate.consume``: consume an approved approval by id under ``execution_key``."""
        return _drained(
            self._gate, self._gate.consume(approval_id, execution_key=execution_key, tenant=tenant, args=args)
        )

    def execution(self, key: str, *, tenant: str | None = None) -> Execution | None:
        """``gate.execution``: an execution record by key, tenant-checked."""
        return run_sync(self._gate.execution(key, tenant=tenant))

    def renew(self, execution_key: str, *, owner: str, tenant: str | None = None) -> bool:
        """``gate.renew``: extend a derived key's lease while ``owner`` still holds it."""
        return run_sync(self._gate.renew(execution_key, owner=owner, tenant=tenant))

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
