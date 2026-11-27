"""GateContext: what every part of a gate shares. Its options and state, the store IO wrapper, the receipt log, the
clock and ids, configured channels and approvers, policy resolution per tenant, error reporting and background task
tracking. Created once by the Gate; the redaction component lives here because every part masks."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import os
import sys
from collections.abc import Awaitable, Callable, Coroutine, Mapping, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Literal, cast

from viewportai.core import (
    SYSTEM_CLOCK,
    Clock,
    IdGenerator,
    SinkLike,
    SpecIssue,
    UlidIds,
    iso_timestamp,
    jcs_digest,
    parse_duration,
)

from .._clock import ClockTimeout, sleep_on, within
from .._errors import HitlError, PolicyError
from .._scope import FakeScope, current_fake
from ..approvers import Approver, approvers_by_name
from ..channel import (
    Channel,
    Delivers,
    Prompts,
)
from ..policy import Policy, PolicyInput, lint_policy
from ..receipts import ReceiptLog
from ..store import (
    HitlStore,
    MemoryStore,
    ReceiptStore,
)

if TYPE_CHECKING:
    import logging

    from .._authorization import Authorization
    from .._types import (
        Action,
        Approval,
        Effect,
    )
from ._redaction import Redaction
from ._support import (
    BACKGROUND,
    DEFAULT_RESERVATION_TTL,
    DEFAULT_TIMEOUT,
    LOG,
    NO_POLICY,
    Env,
    GateMode,
    HookRetry,
    IdentityResolver,
    InvariantOptions,
    PolicyResolver,
    PolicyUnavailable,
    R,
    ReceiptFailure,
    Reviewer,
    Scorer,
    StoreFailure,
    maybe_await,
)


class GateContext:
    """Shared state and services of one gate. Components read state here and call each other through their methods."""

    run_in_thread: Callable[[Coroutine[Any, Any, None]], Callable[[], object]]
    """Runs a coroutine on the background thread of ``gate.sync``, for renewals a blocking tool cannot starve."""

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
        self.policy_input = policy
        self.default: Effect | None = default
        self.store: HitlStore = store if store is not None else MemoryStore()
        self.clock: Clock = clock or SYSTEM_CLOCK
        self.ids: IdGenerator = ids or UlidIds(clock=self.clock)
        self.channels: dict[str, Channel] = {c.name: c for c in channels}
        self.approvers: dict[str, Approver] = approvers_by_name(approvers)
        self.scorers: dict[str, Scorer] = dict(scorers or {})
        self.scorers_strict = scorers is not None
        self.default_channel = default_channel
        self.receipts_required = receipts_required
        self.mode: GateMode = mode
        self.identities = identities
        self.identities_timeout_ms = identities_timeout_ms
        self.reviewer = reviewer
        self.reviewer_timeout_ms = reviewer_timeout_ms
        self.scorer_timeout_ms = scorer_timeout_ms
        self.tainted_scopes: set[str] = set()
        """Scopes whose invariant history was lost in this process."""
        self.deny_message = deny_message
        self.on_error = on_error
        self.logger = logger or LOG
        self.redaction = Redaction(self, redact=redact, redact_key=redact_key)
        self.sink = sink
        self.context = dict(context or {})
        self.tenant = tenant
        self.default_timeout_ms = parse_duration(default_timeout)
        self.reservation_ttl_ms = parse_duration(reservation_ttl)
        self.poll_ms = poll_ms
        self.invariant_options = invariants or InvariantOptions()
        self.fake = _fake
        self.decided_hooks: list[Callable[[Approval], object]] = [on_decided] if on_decided else []
        self.hook_retry = hook_retry or HookRetry()
        self.status_every_ms = parse_duration(status_interval)
        self.execution_lease_ms = parse_duration(execution_lease)
        parse_duration(self.hook_retry.backoff)  # fail at construction, not at the first retry
        self.background: set[asyncio.Task[None]] = set()
        self.recording: dict[str, list[asyncio.Future[None]]] = {}
        self.implicit_console: Channel | None = None
        self.warned: set[str] = set()
        self.observed: dict[tuple[str, ...], None] = {}
        self.terminal: Channel | bool | None = False
        self.receipt_log = self._make_receipts(receipts)
        if policy_resolver is not None and policy is not None:
            raise HitlError("hitl.gate_options", "pass policy or policy_resolver, not both")
        self.policy_resolver = policy_resolver
        self.policy_resolver_timeout_ms = policy_resolver_timeout_ms
        self.policy_cache: dict[str, Policy] = {}
        """Resolved policies by content key (Policy digest, document JCS digest, path), never by tenant."""
        self.last_resolved: dict[str | None, Policy] = {}
        """The last policy resolved per tenant, for the synchronous ``request()`` only."""
        self.policy: Policy | None = None if policy_resolver is not None else self.load_policy()

    def _make_receipts(self, r: str | os.PathLike[str] | ReceiptStore | bool | None) -> ReceiptLog | None:
        if r is None or r is False:
            return None
        if r is True:
            store = self.store.receipts
            if store is None:
                raise HitlError(
                    "hitl.receipts_unavailable",
                    f'store "{self.store.name}" has no receipts; pass a path or a ReceiptStore',
                )
        elif isinstance(r, str | os.PathLike):
            from ..receipts import FileReceipts

            store = FileReceipts(r)
        else:
            store = r
        return ReceiptLog(
            store,
            lambda: self.ids.next("rcp"),
            lambda: iso_timestamp(self.clock.now()),
            sleep=lambda ms: sleep_on(self.clock, ms),
        )

    def load_policy(self) -> Policy:
        return self._build_policy(self.policy_input)

    def _build_policy(self, source: PolicyInput | None) -> Policy:
        """Load and validate any policy input with the gate's options (approvers, scorers, reviewer)."""
        policy = (
            source
            if isinstance(source, Policy)
            else Policy.resolve(
                source,
                default=self.default,
                known_approvers=self.approvers.keys(),
                known_scorers=self.scorers.keys() if self.scorers_strict else None,
            )
        )
        self._check_shared_secrets(policy)
        if self.reviewer is None:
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

    async def resolve_policy(self, tenant: str | None, clock: Clock) -> Policy:
        """Call the resolver (with a timeout on the clock), then reuse a cached parse by content."""
        resolver = cast("PolicyResolver", self.policy_resolver)
        try:
            work: Awaitable[object] = (
                cast("Awaitable[object]", resolver(tenant))
                if inspect.iscoroutinefunction(resolver)
                else asyncio.to_thread(resolver, tenant)
            )
            got = await maybe_await(await within(clock, self.policy_resolver_timeout_ms, work))
        except (asyncio.CancelledError, KeyboardInterrupt):
            raise
        except ClockTimeout as e:
            raise PolicyUnavailable(
                tenant, HitlError("hitl.policy_unavailable", "the policy resolver timed out")
            ) from e
        except BaseException as e:
            raise PolicyUnavailable(tenant, e) from e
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
            raise PolicyUnavailable(
                tenant, TypeError("the policy resolver returned neither a Policy, a path nor a document")
            )
        policy = self.policy_cache.get(key) if key is not None else None
        if policy is None:
            try:
                policy = self._build_policy(cast("PolicyInput", got))
            except Exception as e:
                raise PolicyUnavailable(tenant, e) from e
            if key is not None:
                if len(self.policy_cache) >= 256:
                    del self.policy_cache[next(iter(self.policy_cache))]
                self.policy_cache[key] = policy
        if len(self.last_resolved) >= 4096 and tenant not in self.last_resolved:
            del self.last_resolved[next(iter(self.last_resolved))]
        self.last_resolved[tenant] = policy
        return policy

    async def env_for(self, tenant: str | None) -> Env:
        """The environment with the policy for ``tenant``. Raises ``PolicyUnavailable`` when the resolver fails."""
        base = self.env()
        if self.policy is not None:
            return base
        return replace(base, policy=await self.resolve_policy(tenant, base.clock), resolved=True, tenant=tenant)

    def policy_unavailable(self, e: PolicyUnavailable) -> HitlError:
        err = HitlError("hitl.policy_unavailable", str(e), details={"tenant": e.tenant})
        err.__cause__ = e.cause
        self.report(err)
        return err

    def env(self) -> Env:
        fake = self.fake or current_fake()
        policy = self.policy if self.policy is not None else NO_POLICY
        if fake is not None:
            return Env(fake.store, fake.clock, None, fake, policy)
        return Env(self.store, self.clock, self.receipt_log, None, policy)

    def report(self, error: HitlError) -> None:
        self.logger.error(error.message, extra={"code": error.code})
        if self.on_error is not None:
            try:
                self.on_error(error)
            except Exception:
                self.logger.warning("on_error hook raised", exc_info=True)

    async def io(self, coro: Awaitable[R]) -> R:
        try:
            return await coro
        except (asyncio.CancelledError, KeyboardInterrupt):
            raise
        except Exception as e:
            raise StoreFailure(e) from e

    async def receipt(self, env: Env, entry: Mapping[str, Any], *, required: bool) -> None:
        if env.receipts is None:
            return
        try:
            await env.receipts.append(entry)
        except Exception as e:
            err = HitlError("hitl.receipt_failed", f"Could not write a {entry.get('kind')} receipt")
            err.__cause__ = e
            self.report(err)
            if required and self.receipts_required:
                raise ReceiptFailure(e) from e

    def terminal_channel(self) -> Channel | None:
        if self.terminal is False:
            self.terminal = None
            if sys.stdin.isatty() and sys.stdout.isatty():
                from .._terminal import terminal

                self.terminal = terminal()
        return self.terminal if isinstance(self.terminal, Channel) else None  # pyright: ignore[reportUnnecessaryIsInstance]

    def console_from_env(self) -> Channel | None:
        """The Console channel from ``VIEWPORT_HITL_CONSOLE_URL``, only for a gate configured with no channels in code
        (an env var never overrides code). A broken setting is reported and yields none (fail closed)."""
        if self.channels or not os.environ.get("VIEWPORT_HITL_CONSOLE_URL"):
            return None
        if self.implicit_console is None:
            try:
                from .._console import console

                self.implicit_console = console()
            except Exception as e:
                err = e if isinstance(e, HitlError) else HitlError("hitl.channel_config", "console channel")
                if err is not e:
                    err.__cause__ = e
                self.report(err)
                return None
        return self.implicit_console

    def channel_named(self, name: str) -> Channel | None:
        """A channel by name: configured ones, then the implicit Console channel."""
        ch = self.channels.get(name)
        if ch is None and self.implicit_console is not None and self.implicit_console.name == name:
            return self.implicit_console
        return ch

    def inbound_channels(self) -> Mapping[str, Channel]:
        implicit = self.console_from_env()
        return {implicit.name: implicit} if implicit is not None else self.channels

    def default_channel_obj(self) -> Channel | None:
        if self.default_channel is not None:
            ch = self.channels.get(self.default_channel)
            if ch is None and self.default_channel == "terminal":
                return self.terminal_channel()
            if ch is None and self.default_channel == "console":
                return self.console_from_env()
            return ch
        # No channels in code: Console from the environment, then the terminal on a TTY, else none (hitl.no_approver).
        if not self.channels:
            return self.console_from_env() or self.terminal_channel()
        term = self.channels.get("terminal") or self.terminal_channel()
        if term is not None:
            return term
        usable = [c for c in self.channels.values() if isinstance(c, Delivers | Prompts)]
        return usable[0] if len(usable) == 1 else None

    def default_channel_name(self) -> str | None:
        ch = self.default_channel_obj()
        return ch.name if ch is not None else None

    def _check_shared_secrets(self, policy: Policy) -> None:
        """A quorum over a shared-secret webhook channel can never be met by distinct people: a load error."""
        kinds = {c.name: str(getattr(c, "kind", "") or "") for c in self.channels.values()}
        found = lint_policy(policy, channel_kinds=kinds, default_channel=self.default_channel_name())
        errors = [f for f in found if f.code == "shared_secret_quorum"]
        if errors:
            raise PolicyError(
                [
                    SpecIssue(path=f.path, code=f.code, message=f.message, file=f.file, line=f.line, column=f.column)
                    for f in errors
                ]
            )

    def track(self, coro: Coroutine[Any, Any, None]) -> Callable[[], object]:
        """Run ``coro`` in the background (``idle()`` awaits it). Returns a function that cancels it."""
        handoff = BACKGROUND.get()
        if handoff is not None:
            return handoff(coro)
        task = asyncio.ensure_future(coro)
        self.background.add(task)
        task.add_done_callback(self.background.discard)
        return task.cancel

    async def retry_hook(self, env: Env, hook: Callable[[Approval], object], a: Approval, first: Exception) -> None:
        """At-least-once ``on_decided``: retried with doubling backoff on the clock, then ``hitl.hook_failed``."""
        attempts = max(1, int(self.hook_retry.attempts))
        delay = parse_duration(self.hook_retry.backoff)
        last: Exception = first
        for attempt in range(2, attempts + 1):
            with contextlib.suppress(Exception):
                await sleep_on(env.clock, delay)
            delay = min(delay * 2, 300_000)
            try:
                await maybe_await(hook(a))
                return
            except Exception as e:
                last = e
                self.logger.warning(
                    "an on_decided hook raised; retrying (approval %s, attempt %d)", a.id, attempt, exc_info=True
                )
        err = HitlError(
            "hitl.hook_failed",
            f"An on_decided hook failed {attempts} times for {a.id}",
            details={"approval_id": a.id, "attempts": attempts},
        )
        err.__cause__ = last
        self.report(err)

    async def public_io(self, coro: Awaitable[R]) -> R:
        try:
            return await coro
        except Exception as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e
