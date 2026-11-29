"""The Gate: policy + approvers + channels + store + receipts + clock. Stateless itself: everything that
must survive a restart lives in the store, so any process holding an equivalent gate can answer, resume or sweep.

Errors, unknown results, store failures and missing approvers deny. An unanswered approval denies by default
(``on_timeout: allow`` opts a rule out).

Module map. ``Gate`` is a thin facade over one shared context and its components (the twin of ``ts/src/gate.ts``):

- ``_context.py``     GateContext: options, state, store IO, receipts, clock, channels, policy resolution per tenant.
- ``_redaction.py``   Redaction: redaction keys, masking of stored and shown args, masked paths (held by the context).
- ``_evaluation.py``  Evaluation: normalization, risk, freezing, facts, the policy engine, events, refusals.
- ``_approvals.py``   Approvals: records, solicitation, waiting, status pull, respond, cancel, reads, grants.
- ``_executions.py``  Executions: decided approval to consume, leases, reservations, settle, history, sweep.
- ``_authorize.py``   AuthorizeFlow: ``authorize`` and ``redeem``, from a proposed action to an Authorization.
- ``_wrappers.py``    Gated functions, ``gate.sync`` and ``gate.grants``.
- ``_support.py``     Options, shared types and helpers.

Dependencies point one way: Gate -> AuthorizeFlow -> Executions -> Approvals -> Evaluation -> GateContext. Each
component takes what it calls in its constructor; shared state lives only in the context.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
from typing import TYPE_CHECKING, Any, Literal, cast, overload

from viewportai.core import (
    Clock,
    IdGenerator,
    SinkLike,
    Tool,
    ToolCall,
    ToolNext,
    current_span_id,
    tool_middleware,
    wrap_tool,
)
from viewportai.core import tool as core_tool

from .._digest import freeze_args
from .._errors import HitlError
from .._types import (
    Action,
    Actor,
    Approval,
    DecidedVia,
    Effect,
    Review,
    ReviewInput,
)
from ..approval import (
    ApprovalRequest,
    approval_request,
)
from ..store import (
    ANY_TENANT,
    ExecutionSettled,
    HitlStore,
    ReceiptStore,
)

if TYPE_CHECKING:
    import logging
    import os
    from collections.abc import AsyncIterator, Callable, Coroutine, Mapping, Sequence

    from .._authorization import Authorization
    from .._scope import FakeScope
    from .._types import Execution
    from .._webhooks import WebhookApp
    from ..approvers import Approver
    from ..channel import (
        Channel,
        InboundRequest,
        InboundResponse,
        RespondResult,
    )
    from ..policy import Decision, Policy, PolicyInput
    from ..store._types import TenantSelector
from ._approvals import Approvals
from ._authorize import AuthorizeFlow
from ._context import GateContext
from ._evaluation import Evaluation
from ._executions import Executions
from ._redaction import all_arg_paths, arg_paths_of
from ._support import (
    DEFAULT_RESERVATION_TTL,
    DEFAULT_TIMEOUT,
    GATED_MARK,
    GatedMark,
    GateMode,
    HookRetry,
    IdentityResolver,
    InvariantOptions,
    P,
    PolicyInfo,
    PolicyResolver,
    PolicyUnavailable,
    R,
    Reviewer,
    Scorer,
    error_type_of,
    gated_by,
)
from ._wrappers import AsyncGatedFunction, Decorator, GatedFunction, Grants, SyncGate


class Gate:
    """Puts a policy and, when needed, a human between an agent and its side effects::

        gate = hitl.Gate("policies/refunds.yaml")

        @gate
        def issue_refund(order_id: str, amount: float) -> str: ...

    ``hitl.Gate()`` loads ``policies/``; an inline mapping is a policy too (``hitl.Gate({"lookup_*": "allow"})``).
    """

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
        self._c = GateContext(
            policy,
            policy_resolver=policy_resolver,
            policy_resolver_timeout_ms=policy_resolver_timeout_ms,
            default=default,
            store=store,
            channels=channels,
            approvers=approvers,
            default_channel=default_channel,
            receipts=receipts,
            receipts_required=receipts_required,
            mode=mode,
            identities=identities,
            identities_timeout_ms=identities_timeout_ms,
            reviewer=reviewer,
            reviewer_timeout_ms=reviewer_timeout_ms,
            scorers=scorers,
            scorer_timeout_ms=scorer_timeout_ms,
            redact=redact,
            redact_key=redact_key,
            deny_message=deny_message,
            on_decided=on_decided,
            hook_retry=hook_retry,
            status_interval=status_interval,
            execution_lease=execution_lease,
            on_error=on_error,
            logger=logger,
            sink=sink,
            clock=clock,
            ids=ids,
            context=context,
            tenant=tenant,
            default_timeout=default_timeout,
            reservation_ttl=reservation_ttl,
            poll_ms=poll_ms,
            invariants=invariants,
            _fake=_fake,
        )
        self._evaluation = Evaluation(self._c)
        self._approvals = Approvals(self._c, self._evaluation)
        self._executions = Executions(self._c, self._evaluation, self._approvals)
        self._flow = AuthorizeFlow(self._c, self._evaluation, self._approvals, self._executions)
        self.grants = Grants(self._c)
        """Remembered approvals: ``await gate.grants.revoke(grant_id)``, ``await gate.grants.list(action)``."""
        self.sync = SyncGate(self)
        """Blocking forms for sync code: ``gate.sync.respond(approval_id, hitl.approve(by=...))``."""
        self._c.run_in_thread = self.sync._submit  # pyright: ignore[reportPrivateUsage]

    # ---------------------------------------------------------------- reading and registration
    async def clear_history_taint(self, scope: str, *, by: str) -> None:
        """Clear a history taint: an operator confirms the scope's history may be trusted again. Recorded as an
        ``operator_action`` receipt (``history.clear_taint``) on the scope's tenant chain."""
        return await self._executions.clear_history_taint(scope, by=by)

    async def clear_pending_history(
        self,
        execution_key: str,
        *,
        by: str,
        tenant: str | None = None,
        scopes: Sequence[str] | None = None,
    ) -> int:
        """Operator remedy for write-ahead history that stays pending (an execution whose settle never finalized it,
        or an orphan whose execution record was never written): finalize its entries as ``ok: false, abandoned: true``
        and write an ``operator_action`` receipt (``history.clear_pending``). Until then pending entries stay
        conservative. Scopes come from the execution record, or ``scopes`` for an orphan. Returns how many entries
        changed. Another tenant's key is ``HitlError("hitl.unknown_execution")``."""
        return await self._executions.clear_pending_history(execution_key, by=by, tenant=tenant, scopes=scopes)

    @property
    def clock(self) -> Clock:
        """The gate's clock (the fake clock inside ``fake_approvals``). Adapters time their own waits on it."""
        return self._c.env().clock

    @property
    def approval_timeout_ms(self) -> int:
        """The approval timeout used when neither the rule nor the approver sets one (``default_timeout``), in ms."""
        return self._c.default_timeout_ms

    @property
    def policy(self) -> Policy:
        """The loaded policy. A gate with ``policy_resolver`` has one per tenant: use ``await gate.policy_for(t)``."""
        if self._c.policy is None:
            raise HitlError(
                "hitl.policy_resolver", "This gate resolves a policy per tenant: use await gate.policy_for(tenant)"
            )
        return self._c.policy

    async def policy_for(self, tenant: str | None = None) -> Policy:
        """The policy in force for ``tenant`` (resolved and cached when the gate has a ``policy_resolver``). Raises
        ``HitlError("hitl.policy_unavailable")`` when the resolver fails."""
        if self._c.policy is not None:
            return self._c.policy
        try:
            return await self._c.resolve_policy(tenant, self._c.env().clock)
        except PolicyUnavailable as e:
            raise self._c.policy_unavailable(e) from e.cause

    @property
    def channels(self) -> Mapping[str, Channel]:
        """Channels by name."""
        return self._c.channels

    @property
    def store(self) -> HitlStore:
        return self._c.store

    @overload
    def scorer(self, name: str, fn: Scorer, /) -> Gate: ...

    @overload
    def scorer(self, name: str, /) -> Callable[[Scorer], Scorer]: ...

    def scorer(self, name: str, fn: Scorer | None = None, /) -> Gate | Callable[[Scorer], Scorer]:
        """Register a named risk scorer referenced from YAML ``risk: [...]``; works as ``@gate.scorer("pii")``."""
        if fn is not None:
            self._c.scorers[name] = fn
            return self

        def register(f: Scorer) -> Scorer:
            self._c.scorers[name] = f
            return f

        return register

    def on_decided(self, fn: Callable[[Approval], object]) -> Callable[[], None]:
        """Run ``fn`` (sync or async) after every terminal transition, wherever ``respond`` ran, at least once: a
        hook that raises is retried in the background with backoff on the gate's clock (``hook_retry``), so hooks
        must be idempotent (key on ``approval.id``). Returns an unsubscribe function. Hooks never change outcomes."""
        self._c.decided_hooks.append(fn)
        return lambda: self._c.decided_hooks.remove(fn) if fn in self._c.decided_hooks else None

    def reload(self) -> PolicyInfo:
        """Reload policies. A failed reload raises ``PolicyError`` and keeps the old policy. A resolver gate drops its
        cached parses instead (``digest`` is then empty)."""
        self._c.policy_cache.clear()
        self._c.last_resolved.clear()
        if self._c.policy is None:
            return PolicyInfo(digest="", files=(), rules=0)
        nxt = self._c.load_policy()
        self._c.policy = nxt
        return PolicyInfo(digest=nxt.digest, files=nxt.files, rules=len(nxt.rules))

    def request(self, approval: Approval, approver: str) -> ApprovalRequest:
        """The request a channel renders for one approver of an approval (custom channels, re-delivery)."""
        policy = self._c.policy if self._c.policy is not None else self._c.last_resolved.get(approval.tenant)
        return approval_request(approval, approver, policy.approvers.get(approver) if policy is not None else None)

    async def evaluate(self, action: Action | Mapping[str, Any]) -> Decision:
        """Policy only: loads facts (limit usage, grants), then runs the pure engine. Store failures deny."""
        return await self._evaluation.evaluate(action)

    # ---------------------------------------------------------------- authorize
    async def redeem(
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
        """The execution-time check for adapters with a native approval step: like ``authorize`` with
        ``consume=True``, but it only redeems an approval that already exists for this exact action and never creates
        one. Args tampered with after approval are refused (``hitl.not_approved``) without a new pending approval or
        a channel notification. Allowed actions still pass (and reserve limits); denied ones are refused."""
        return await self._flow.redeem(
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

    async def authorize(
        self,
        action: Action | Mapping[str, Any],
        *,
        wait: bool | None = None,
        key: str | None = None,
        adapter: str | None = None,
        scope: str | None = None,
        consume: bool = True,
        resume: Mapping[str, Any] | None = None,
        trace: Mapping[str, Any] | None = None,
        input_schema: Mapping[str, Any] | None = None,
        secrets_schema: Mapping[str, Any] | None = None,
        sink: SinkLike | None = None,
        create: bool = True,
        tool_call_id: str | None = None,
        execution_key: str | None = None,
        bind_execution_key: str | None = None,
    ) -> Authorization:
        """The full lifecycle: evaluate, create or find the approval, ask approvers, wait or suspend, consume. Never
        raises for denied, expired or pending outcomes. Raises ``HitlError("hitl.key_required")`` in suspend mode
        without a ``call_id`` or ``key``. ``input_schema`` validates args (a failure is ``hitl.invalid_args``) and
        declares secrets; ``secrets_schema`` only declares secrets (adapters pass the framework's schema,
        which may be laxer than the raw args). Cancelling the task stops waiting; it does not cancel the approval."""
        return await self._flow.authorize(
            action,
            wait=wait,
            key=key,
            adapter=adapter,
            scope=scope,
            consume=consume,
            resume=resume,
            trace=trace,
            input_schema=input_schema,
            secrets_schema=secrets_schema,
            sink=sink,
            create=create,
            tool_call_id=tool_call_id,
            execution_key=execution_key,
            bind_execution_key=bind_execution_key,
        )

    async def consume(
        self, approval_id: str, *, execution_key: str, tenant: str | None = None, args: object = None
    ) -> Authorization:
        """Consume an approved approval by id, in a process that has the id but not the original call (a gateway's
        verify-and-consume). Another tenant's id is ``hitl.not_found``. Requires the approval to be approved,
        re-evaluates the current policy with fresh facts on the approved args (the edited ones, if edited), reserves
        limits and records the execution under ``execution_key``. Re-entrant: the same key and approval return the
        same grant; another key on a consumed approval is ``hitl.already_used``; a bound approval takes only its key
        (``hitl.execution_key_mismatch``). When the stored args were redacted, pass ``args`` (they must digest to the
        approved ones)."""
        return await self._flow.consume_by_id(approval_id, execution_key=execution_key, tenant=tenant, args=args)

    async def execution(self, key: str, *, tenant: str | None = None) -> Execution | None:
        """An execution record by key, tenant-checked (another tenant's record reads as None): how a key ended, for
        an idempotent verify after settle (a retry or a reconcile)."""
        return await self._executions.execution(key, tenant=tenant)

    async def rotate_redact_key(self, tenant: str | None = None) -> None:
        """Replace the stored redaction key for a tenant (``redact_key="store"`` only; explicit rotation). Markers
        written before keep their old form; other processes pick the new key up within a minute."""
        return await self._c.redaction.rotate(tenant)

    def _inbound_channels(self) -> Mapping[str, Channel]:
        """What ``gate.webhooks()`` routes to: the configured channels, or the implicit Console channel."""
        return self._c.inbound_channels()

    async def renew(self, execution_key: str, *, owner: str, tenant: str | None = None) -> bool:
        """Extend a derived key's lease while its owner still holds it: compare-and-set on the owner. False when
        the lease was lost (taken over, settled or unknown)."""
        return await self._executions.renew(execution_key, owner=owner, tenant=tenant)

    async def settle(
        self,
        execution_key: str,
        *,
        ok: bool,
        error_type: str | None = None,
        tenant: str | None = None,
        owner: str | None = None,
    ) -> ExecutionSettled:
        """Settle an execution: commit (ok) or release (failed) its reservations, append invariant history and
        write the ``executed`` receipt, exactly once across processes sharing the store. Idempotent: ``changed`` is
        False when it was already settled. Execution keys are tenant-scoped: pass the action's ``tenant``. Unknown key
        (or another tenant's): ``HitlError("hitl.unknown_execution")``. A key the gate derived (leased) is settled
        only by its current ``owner`` (the Authorization passes it); a non-owner gets ``changed=False`` with
        ``reason="hitl.execution_lost"``, reported to on_error, so a stale holder never settles the winner's."""
        return await self._executions.settle(execution_key, ok=ok, error_type=error_type, tenant=tenant, owner=owner)

    async def idle(self) -> None:
        """Return when background work (``on_decided`` retries) has finished. Await it before shutting down; with
        a FakeClock, advance the clock first, since retries sleep on it. ``gate.sync`` forms do this for you."""
        loop = asyncio.get_running_loop()
        while mine := [t for t in self._c.background if t.get_loop() is loop and not t.done()]:
            await asyncio.gather(*mine, return_exceptions=True)

    # ---------------------------------------------------------------- respond, cancel, read
    async def respond(
        self,
        approval_id: str,
        review: ReviewInput | Review | Mapping[str, Any],
        *,
        trusted: bool = False,
        via: DecidedVia | None = None,
        for_approver: str | None = None,
    ) -> RespondResult:
        """Record one answer. Compare-and-set, idempotent by ``review.id``. Returns ``accepted``, ``duplicate``,
        ``conflict`` (someone already decided), ``rejected`` (not a member, self approval, wrong digest, expired) or
        ``not_found``. ``trusted`` counts the review for every requirement (trusted resume payloads);
        ``for_approver`` limits it to that approver's requirement (signed web links carry it)."""
        return await self._approvals.respond(approval_id, review, trusted=trusted, via=via, for_approver=for_approver)

    async def cancel(self, approval_id: str, reason: str, *, by: str = "system") -> Approval:
        """Cancel a pending approval. Terminal approvals are returned unchanged."""
        return await self._approvals.cancel(approval_id, reason, by=by)

    async def get(self, approval_id: str) -> Approval | None:
        """Read one approval (lazy expiry applied)."""
        return await self._approvals.get(approval_id)

    async def pending(
        self, *, tenant: TenantSelector = ANY_TENANT, tool: str | None = None, limit: int = 50
    ) -> AsyncIterator[Approval]:
        """Pending approvals, newest first, across pages."""
        async for item in self._approvals.pending(tenant=tenant, tool=tool, limit=limit):
            yield item

    async def sweep(self, limit: int = 500) -> int:
        """Expire overdue approvals now (lazy expiry makes this optional). Returns how many changed."""
        return await self._executions.sweep(limit)

    # ---------------------------------------------------------------- tools
    def wrap(
        self,
        tool: Tool[R],
        *,
        resource: Callable[[Any], str | None] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> Tool[R]:
        """ToolMiddleware: authorize, then execute with the frozen (or edited) args, and settle limits and receipts.
        Raises ``ActionDenied`` or ``ApprovalPending`` when not granted. Already gated tools are returned as is.
        Per-call options travel in ``ToolContext.attributes["hitl"]`` (actor, tenant, context, resource, wait,
        key, adapter, scope, consume, resume, trace)."""
        mark = gated_by(tool)
        if mark is not None and mark.gate is self:
            return tool
        inner = cast("Tool[R]", mark.tool if mark is not None else tool)
        schema = dict(inner.input_schema) if inner.input_schema else None
        defaults_context = dict(context or {})

        async def hitl(call: ToolCall, next_: ToolNext) -> object:  # the name core records as substituted_by
            per: dict[str, Any] = dict(call.context.attributes.get("hitl") or {})
            res = per.pop("resource", None)
            # A resource callback that raises must not drop the field a deny or ask rule may match on: fail closed.
            resource_error: Exception | None = None
            if res is None and resource is not None:
                try:
                    res = resource(call.args)
                except Exception as e:
                    resource_error = e
            ctx: dict[str, Any] = {**defaults_context, **(per.pop("context", None) or {})}
            actor = per.pop("actor", None)
            tenant = per.pop("tenant", None)
            action: dict[str, Any] = {"tool": inner.name, "args": call.args}
            if call.context.call_id is not None:
                action["call_id"] = call.context.call_id
            if actor is not None:
                action["actor"] = actor.to_json() if isinstance(actor, Actor) else actor
            if tenant is not None:
                action["tenant"] = tenant
            if res is not None:
                action["resource"] = res
            if ctx:
                action["context"] = ctx
            # Per-call attributes never pick the execution identity: consume and key are host options only.
            known = {"wait", "adapter", "scope", "resume", "trace", "sink"}
            opts = {k: v for k, v in per.items() if k in known}
            # Middlewares run inside the tool's recording span, so the open span is the ``tool_call`` event.
            span_id = current_span_id()
            if span_id is not None and "tool_call_id" not in opts:
                opts["tool_call_id"] = span_id
            # Core masks schema-declared secrets in what it records; policy ``secrets:`` (static or tenant-resolved)
            # only the gate knows, so it marks them before anything is decided: pending and refused calls are masked
            # too. A policy that cannot be resolved masks the whole arguments (authorize then refuses it): fail closed.
            mask = ["$"]
            with contextlib.suppress(Exception):
                env = await self._c.env_for(tenant if tenant is not None else self._c.tenant)
                mask = arg_paths_of(env.policy.secret_paths(inner.name))
            if mask:
                try:
                    call.mask([*(p for p in mask if p != "$"), *all_arg_paths(call.args)] if "$" in mask else mask)
                except BaseException:
                    # A path core cannot use (core.path_invalid) never fails open: mask everything, refuse the call.
                    call.mask(all_arg_paths(call.args))
                    raise
            if resource_error is not None:
                refused = await self._flow.refuse_host_failure(
                    action,
                    "hitl.resource_failed",
                    f"Not approved: the resource callback failed ({error_type_of(resource_error)})",
                    adapter=opts.get("adapter"),
                    scope=opts.get("scope"),
                    sink=opts.get("sink"),
                    tool_call_id=opts.get("tool_call_id"),
                )
                refused.raise_for_status()
            auth = await self._flow.authorize(action, input_schema=schema, **opts)
            auth.raise_for_status()
            # What runs is what was approved. Unedited, the call's own view runs (no substitution is recorded). An
            # approver's edit is validated by core into a fresh frozen view (core.tool_args_unstable when validating
            # again would change it), which must digest to the approved action; core then runs it and records it as
            # what ran, with the requested args' digest and this middleware as the substituter.
            granted = auth.args
            run_args: object = call.args
            if freeze_args(granted).digest != freeze_args(call.args).digest:
                try:
                    view = await call.revalidate(granted)
                except BaseException as e:
                    await auth.failed(e)
                    raise
                if auth.approval is not None:
                    presented = auth.action.model_copy(update={"args": freeze_args(view).args})
                    if self._evaluation.digest_for(presented, auth.approval) != auth.approval.target_digest:
                        mismatch = HitlError(
                            "hitl.digest_mismatch",
                            f"{inner.name}'s input validation turns the approved args into different ones, so they "
                            "cannot run as approved",
                        )
                        await auth.failed(mismatch)
                        raise mismatch
                run_args = view
            stop = auth.keep_alive()
            try:
                result = await next_(run_args, call.context)
            except BaseException as e:
                stop()
                await auth.failed(e)
                raise
            stop()
            await auth.succeeded()
            return result

        # loop_bound: the approval wait belongs to the event loop, so a plain-def gated tool is never run in place
        # under a running loop (core raises core.tool_sync_in_loop naming it); a gated sync function drives its own.
        wrapped = wrap_tool(inner, tool_middleware(loop_bound=True)(hitl))
        object.__setattr__(wrapped, GATED_MARK, GatedMark(self, inner))
        return wrapped

    @overload
    def __call__(self, fn: Callable[P, Coroutine[Any, Any, R]], /) -> AsyncGatedFunction[P, R]: ...  # type: ignore[overload-overlap]  # pyright: ignore[reportOverlappingOverload]

    @overload
    def __call__(self, fn: Callable[P, R], /) -> GatedFunction[P, R]: ...

    @overload
    def __call__(
        self,
        fn: None = None,
        /,
        *,
        name: str | None = None,
        description: str | None = None,
        resource: Callable[[Any], str | None] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> Decorator: ...

    def __call__(
        self,
        fn: Callable[..., Any] | None = None,
        /,
        *,
        name: str | None = None,
        description: str | None = None,
        resource: Callable[[Any], str | None] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> Any:
        """Gate a function: ``@gate`` or ``@gate(name=..., resource=lambda args: f"order:{args['order_id']}")``.
        Sync functions stay sync, async stay async; both keep their signature. ``.tool`` is the gated core Tool."""

        def decorate(f: Callable[..., Any]) -> Any:  # noqa: ANN401
            base: Tool[Any] = core_tool(name=name, description=description)(f)
            gated = self.wrap(base, resource=resource, context=context)
            cls: type[Any] = AsyncGatedFunction if inspect.iscoroutinefunction(f) else GatedFunction
            out: Any = cls(f, gated, self)
            return out

        return decorate(fn) if fn is not None else decorate

    # ---------------------------------------------------------------- webhooks
    def webhooks(self, *, base_path: str = "", max_body_bytes: int = 1_000_000) -> WebhookApp:
        """One inbound handler for every channel with a receiver: an ASGI app (mount it under ``/hitl``), plus
        ``await app.handle(method, path, headers, body)`` for anything else. Routes by the channel name in the path.
        Reads the raw body before anything parses it."""
        from .._webhooks import WebhookApp

        return WebhookApp(self, base_path=base_path, max_body_bytes=max_body_bytes)

    async def _dispatch(self, channel: Channel, request: InboundRequest) -> InboundResponse:
        """Verify, parse, respond, reply. Used by ``WebhookApp``."""
        return await self._approvals.dispatch(channel, request)

    def __repr__(self) -> str:
        policy = self._c.policy if self._c.policy is not None else "<per tenant>"
        return f"Gate(policy={policy!r}, store={self._c.store.name!r}, channels={list(self._c.channels)!r})"
