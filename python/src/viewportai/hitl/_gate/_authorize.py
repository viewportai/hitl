"""AuthorizeFlow: ``authorize`` and ``redeem``, from a proposed action to an Authorization. It normalizes and evaluates
through Evaluation, creates and solicits approvals through Approvals, and consumes through Executions."""

from __future__ import annotations

import re
from dataclasses import replace
from typing import TYPE_CHECKING, Any, cast

from viewportai.core import (
    SinkLike,
    ViewportError,
    current_span_id,
)

from .._authorization import Authorization
from .._errors import HitlError
from .._otel import span
from ..invariants import (
    history_for,
    record_approval,
)
from ..invariants._evaluate import HISTORY_UNAVAILABLE
from ..policy import refusal
from ..policy._lint import unknown_condition_field

if TYPE_CHECKING:
    from .._types import (
        Action,
        Approval,
    )
    from ._approvals import Approvals
    from ._context import GateContext
    from ._evaluation import Evaluation
    from ._executions import Executions
from collections.abc import Mapping

from ._support import (
    Env,
    Opts,
    PolicyUnavailable,
    ReceiptFailure,
    StoreFailure,
    about_call,
    bad_key,
    error_type_of,
    is_callid_key,
    stored_key,
    validate_args,
)

_DIGEST_SUFFIX = re.compile(r":sha256:[0-9a-f]{64}$")


class AuthorizeFlow:
    """The authorize / redeem flow of one gate.

    Depends on Evaluation, Approvals and Executions; nothing depends on it but the Gate.
    """

    def __init__(self, c: GateContext, evaluation: Evaluation, approvals: Approvals, executions: Executions) -> None:
        self._c = c
        self._evaluation = evaluation
        self._approvals = approvals
        self._executions = executions
        self._field_checks: dict[tuple[object, ...], str | None] = {}
        """Per (policy digest, tool, schema fields): an ask or deny condition naming a field the tool lacks."""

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
        return await self.authorize(
            action,
            wait=False,
            key=key,
            adapter=adapter,
            scope=scope,
            consume=True,
            create=False,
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
        a0 = self._evaluation.normalize_action(action)
        waiting = wait if wait is not None else self._c.mode == "wait"
        opts = Opts(
            wait=waiting,
            key=key,
            adapter=adapter,
            scope=scope,
            consume=consume,
            resume=dict(resume) if resume is not None else None,
            trace=dict(trace) if trace is not None else None,
            input_schema=input_schema,
            secrets_schema=secrets_schema,
            create=create,
            execution_key=execution_key if consume else None,
            explicit_key=consume and execution_key is not None,
            tool_call_id=tool_call_id,
            bind_execution_key=bind_execution_key,
            key_from_call_id=execution_key == "call_id",
            callid_passed=execution_key is not None and execution_key.startswith("callid:"),
        )
        try:
            env = await self._c.env_for(a0.tenant)
        except PolicyUnavailable as e:
            err = self._c.policy_unavailable(e)
            d = refusal("", err.message, 0)
            base = self._c.env()
            await self._c.receipt(
                base, self._evaluation.decision_entry(a0, None, d, "authorize", err.code), required=False
            )
            auth = self._evaluation.refuse(a0, d, err.code, err.message)
            self._evaluation.observe(base, auth, opts, sink=sink, tool_call_id=tool_call_id or current_span_id())
            return auth
        attrs: dict[str, Any] = {"gen_ai.tool.name": a0.tool, "viewport.hitl.policy_digest": env.policy.digest}
        if a0.call_id is not None:
            attrs["gen_ai.tool.call.id"] = a0.call_id
        with span("viewport.hitl.gate", attrs) as sp:
            opts.span = sp
            try:
                auth = await self._authorize_inner(env, a0, opts)
            except BaseException as e:
                sp.record_error(error_type_of(e))
                raise
            sp.set_attribute("viewport.hitl.effect", auth.decision.effect)
            sp.set_attribute("viewport.hitl.status", auth.status)
            sp.set_attribute("viewport.hitl.rules", list(auth.decision.rules))
            sp.set_attribute("viewport.hitl.risk", auth.decision.risk)
            if auth.approval is not None:
                sp.set_attribute("viewport.hitl.approval_id", auth.approval.id)
            if auth.status == "pending":
                sp.add_event(
                    "viewport.hitl.approval.requested",
                    {"viewport.hitl.approval_id": auth.approval.id if auth.approval else ""},
                )
            if auth.code:
                sp.record_error(auth.code)
        if auth.status != "pending":
            status = auth.status
            await self._executions.remember(
                env,
                bool(env.policy.invariants),
                lambda o: record_approval(
                    env.store,
                    env.policy.invariants,
                    auth.action,
                    status,
                    now=env.clock.now(),
                    ids=self._c.ids,
                    options=o,
                    tool_call_id=opts.tool_call_id,
                ),
                about_call(
                    auth.action.tool,
                    auth.action.call_id,
                    (hf[0] if (hf := history_for(env.policy.invariants, auth.action)) is not None else ()),
                ),
            )
        self._evaluation.observe(env, auth, opts, sink=sink, tool_call_id=tool_call_id or current_span_id())
        return auth

    def _unknown_field(self, env: Env, tool: str, schema: Mapping[str, Any]) -> str | None:
        props = schema.get("properties")
        names = (
            tuple(sorted(str(k) for k in cast("Mapping[str, object]", props))) if isinstance(props, Mapping) else None
        )
        extra = schema.get("additionalProperties")
        key = (env.policy.digest, tool, names, extra is True or isinstance(extra, Mapping))
        if key not in self._field_checks:
            if len(self._field_checks) > 1024:
                self._field_checks.clear()
            self._field_checks[key] = unknown_condition_field(env.policy, tool, schema)
        return self._field_checks[key]

    async def _authorize_inner(self, env: Env, a0: Action, opts: Opts) -> Authorization:
        digest0 = env.policy.digest
        # 1. Args that fail the tool's input schema are denied before any rule runs.
        if opts.input_schema:
            problem = validate_args(opts.input_schema, a0.args, self._c.redaction.masked(env, a0, opts))
            if problem is not None:
                d = refusal(digest0, f"Invalid args: {problem}")
                await self._c.receipt(
                    env, self._evaluation.decision_entry(a0, None, d, "authorize", "hitl.invalid_args"), required=False
                )
                return self._evaluation.refuse(a0, d, "hitl.invalid_args", d.reason)
            # An ask or deny condition on a field the tool does not have never applies: refuse rather than run ungated.
            misspelled = self._unknown_field(env, a0.tool, opts.input_schema)
            if misspelled is not None:
                d = refusal(digest0, misspelled)
                await self._c.receipt(
                    env,
                    self._evaluation.decision_entry(a0, None, d, "authorize", "hitl.policy_invalid"),
                    required=False,
                )
                return self._evaluation.refuse(a0, d, "hitl.policy_invalid", d.reason)
        a0 = a0.model_copy(update={"risk": await self._evaluation.score(env, a0)})
        # ``execution_key="call_id"``: a key derived from the action's call id, namespaced by tenant, adapter and scope
        # (``callid:<tenant>:<adapter>:<scope>:<call_id>``, ``-`` for an absent part). Call ids come from the client, so
        # it is a derived key: leased (one holder at a time), not re-entrant. The approval is bound to it.
        if opts.callid_passed:
            d = refusal(digest0, '"callid:" keys are derived by the gate: use execution_key="call_id"', a0.risk or 0)
            return self._evaluation.refuse(a0, d, "hitl.key_required", d.reason)
        if opts.key_from_call_id:
            if a0.call_id is None:
                d = refusal(digest0, 'execution_key "call_id" needs an action with a call_id', a0.risk or 0)
                return self._evaluation.refuse(a0, d, "hitl.key_required", d.reason)
            tenant = a0.tenant if a0.tenant is not None else "-"
            derived = f"callid:{tenant}:{opts.adapter or '-'}:{opts.scope or '-'}:{a0.call_id}"
            if opts.consume:
                opts.execution_key = derived
            opts.explicit_key = False
            if opts.bind_execution_key is None:
                opts.bind_execution_key = derived
        # A stored idempotency key (``<key>:<action digest>``) passed back as ``key`` finds its approval: the digest
        # suffix is the gate's, so it is not appended twice.
        if opts.key is not None:
            opts.key = _DIGEST_SUFFIX.sub("", opts.key)
        if a0.call_id is not None:
            discriminator: str | None = None
        elif opts.key is not None:
            discriminator = f"key:{opts.key}"
        elif opts.execution_key is not None:
            discriminator = f"exec:{opts.execution_key}"
        else:
            discriminator = self._c.ids.next("nonce")
        try:
            frozen = self._evaluation.freeze(env, a0, discriminator)
        except ViewportError as e:
            d = refusal(digest0, f"Invalid args: {e.message}", a0.risk or 0)
            return self._evaluation.refuse(a0, d, "hitl.invalid_args", d.reason)
        action = frozen.action
        try:
            # A consume under a known execution key is a re-entry (another process, or a retried step).
            if opts.consume:
                if opts.execution_key is None and opts.adapter is not None and action.call_id is not None:
                    opts.execution_key = f"{opts.adapter}:{opts.scope or '-'}:{action.call_id}:{frozen.digest}"
                if opts.execution_key is not None:
                    if bad_key(opts.execution_key):
                        d = refusal(digest0, "An execution key may not contain U+001F", action.risk or 0)
                        return self._evaluation.refuse(action, d, "hitl.key_required", d.reason)
                    # Stored per tenant, so tenants never share an execution key.
                    opts.execution_key = stored_key(opts.execution_key, action.tenant)
                    existing = await self._c.io(env.store.get_execution(opts.execution_key))
                    if existing is not None:
                        return await self._executions.reenter(env, existing, action, frozen)
            # 2. Evaluate with fresh facts.
            base_key = (
                opts.key
                if opts.key is not None
                else (
                    f"{opts.adapter or 'gate'}:{opts.scope or '-'}:"
                    f"{action.call_id if action.call_id is not None else discriminator}"
                )
            )
            key = f"{base_key}:{frozen.digest}"
            facts = await self._evaluation.facts(env, action, frozen, None, opts.tool_call_id)
            decision = self._evaluation.evaluate_with(env, action, facts, opts, frozen.args.secret_paths)
            # A call with an approval of its own resolves (and consumes) that approval, with its granted args: a grant
            # remembered by the same review never turns it into a plain allow of the original args.
            own: Approval | None = None
            if decision.effect == "allow" and any(r.startswith("grant:") for r in decision.rules):
                own = await self._find_current(env, key)
                if own is None and not (discriminator or "").startswith("nonce"):
                    own = await self._find_edited(env, f"{base_key}:", action)
                if own is not None:
                    decision = self._evaluation.evaluate_with(
                        env, action, replace(facts, grants=[]), opts, frozen.args.secret_paths
                    )
            await self._c.receipt(
                env, self._evaluation.decision_entry(action, frozen, decision, "authorize"), required=True
            )
            if decision.effect == "deny":
                return self._evaluation.refuse(
                    action,
                    decision,
                    HISTORY_UNAVAILABLE if HISTORY_UNAVAILABLE in decision.reason else None,
                    self._evaluation.refusal_message(None, decision, "denied"),
                )
            if decision.effect == "allow":
                if not opts.consume:
                    return Authorization(status="allowed", action=action, args=frozen.args.args, decision=decision)
                reserved = await self._executions.reserve(env, action, decision)
                if reserved is None:
                    return await self._retry_over_limit(env, a0, opts)
                put = await self._executions.put_execution(
                    env,
                    opts.execution_key,
                    action,
                    frozen.digest,
                    decision,
                    None,
                    reserved,
                    opts.tool_call_id,
                    reentrant=opts.explicit_key,
                )
                if not put.created:
                    await self._executions.release_all(env, reserved.ids)
                    return await self._executions.reenter(env, put.execution, action, frozen)
                return self._executions.granted(put.execution, action, frozen.args.args, decision, None)
            # 3. Ask: find or create the approval for this exact action.
            if not opts.wait and action.call_id is None and opts.key is None:
                raise HitlError(
                    "hitl.key_required",
                    "Suspend mode needs a call_id on the action or a caller key; the gate refuses to guess",
                )
            approval = own if own is not None else await self._find_current(env, key)
            if approval is None and not opts.create and not (discriminator or "").startswith("nonce"):
                approval = await self._find_edited(env, f"{base_key}:", action)
            if approval is None and not opts.create:
                return self._evaluation.refuse(
                    action,
                    decision,
                    "hitl.not_approved",
                    "Not approved: no approval exists for this exact action (were the args changed after approval?)",
                )
            if approval is None:
                created = await self._c.io(
                    env.store.create_or_get(
                        self._approvals.new_approval(
                            env,
                            action,
                            frozen,
                            decision,
                            key,
                            opts,
                            await self._c.redaction.key_for(env, action.tenant),
                        )
                    )
                )
                approval = created.approval
                if created.created:
                    await self._c.receipt(
                        env, self._approvals.approval_entry("approval_requested", approval), required=True
                    )
                    approval = await self._approvals.solicit(env, approval, wait=opts.wait)
            return await self._executions.settle_approval(env, approval, action, frozen, opts, 0)
        except StoreFailure as e:
            err = HitlError("hitl.store_unavailable", "The approval store is unavailable")
            err.__cause__ = e.__cause__
            self._c.report(err)
            d = refusal(digest0, "The approval store is unavailable", action.risk or 0)
            return self._evaluation.refuse(action, d, "hitl.store_unavailable", d.reason)
        except ReceiptFailure:
            d = refusal(digest0, "The audit receipt could not be written", action.risk or 0)
            return self._evaluation.refuse(action, d, "hitl.receipt_failed", d.reason)

    async def _retry_over_limit(self, env: Env, a0: Action, opts: Opts) -> Authorization:
        opts.limit_tries += 1
        if opts.limit_tries > 3:
            d = refusal(env.policy.digest, "Limit usage changed while authorizing; try again", a0.risk or 0)
            return self._evaluation.refuse(a0, d, "hitl.limit_contention", d.reason)
        return await self._authorize_inner(env, a0, opts)

    async def _find_edited(self, env: Env, prefix: str, action: Action) -> Approval | None:
        """Redeem with an approver's edited args: the approval of the same call (``prefix``) whose
        ``granted_digest`` is the digest of these args. Nothing matching: None (the caller refuses; nothing is created).
        """
        find = getattr(env.store, "find_by_key_prefix", None)
        if find is None:
            return None  # a store without prefix lookup refuses edited args at redeem (fail closed)
        candidates = cast("list[Approval]", await self._c.io(find(prefix, 16)))
        for c in candidates:
            current = await self._find_current(env, c.idempotency_key)
            if current is None or not current.granted_digest:
                continue
            try:
                presented = self._evaluation.digest_for(action, current)
            except ViewportError:
                continue
            if presented == current.granted_digest:
                return current
        return None

    async def _find_current(self, env: Env, key: str) -> Approval | None:
        """Follow ``superseded_by`` from the approval stored under ``key``."""
        a = await self._c.io(env.store.find_by_key(key))
        i = 0
        while a is not None and a.superseded_by and i < 32:
            a = await self._c.io(env.store.get(a.superseded_by))
            i += 1
        return await self._approvals.load(env, a.id) if a is not None else None

    async def consume_by_id(
        self, approval_id: str, *, execution_key: str, tenant: str | None = None, args: object = None
    ) -> Authorization:
        """Consume an approved approval by id, from any process that has the id (not the original call): load it
        (another tenant's id is not found), require approved, re-evaluate the current policy on the approved args,
        reserve limits and record the execution under ``execution_key``. Re-entrant like any consume: the same key and
        approval return the same grant; another key on a consumed approval is ``hitl.already_used``; a bound approval
        takes only its key."""
        if not execution_key or bad_key(execution_key):
            raise HitlError("hitl.key_required", "consume(approval_id) needs an execution_key (without U+001F)")
        who = tenant if tenant is not None else self._c.tenant
        env = await self._c.env_for(who)
        try:
            approval = await self._approvals.load(env, approval_id)
        except StoreFailure as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e.__cause__
        if approval is None or approval.tenant != who:
            raise HitlError("hitl.not_found", f"No approval {approval_id}")
        # The stored args are the approved ones unless redaction changed them; then the caller passes them, and the
        # digest check proves they are the approved args.
        if approval.granted_args is not None:
            run_args: object = approval.granted_args
        elif approval.redacted is True:
            run_args = args
        else:
            run_args = approval.action.args
        if run_args is None:
            raise HitlError(
                "hitl.args_required",
                "The stored args of this approval are redacted: pass the args to execute (they must digest to the "
                "approved ones)",
            )
        action = approval.action.model_copy(update={"args": run_args})
        try:
            frozen = self._evaluation.freeze(env, action, approval.nonce)
        except ViewportError as e:
            raise HitlError("hitl.invalid_args", f"Invalid args: {e.message}") from e
        opts = Opts(
            wait=False,
            key=None,
            adapter=None,
            scope=None,
            consume=True,
            resume=None,
            trace=None,
            input_schema=None,
            execution_key=stored_key(execution_key, who),
            # The bound call-id key (consume by id with the approval's bound_execution_key) stays leased.
            explicit_key=not is_callid_key(execution_key),
        )
        try:
            existing = await self._c.io(env.store.get_execution(stored_key(execution_key, who)))
            if existing is not None:
                return await self._executions.reenter(env, existing, frozen.action, frozen)
            return await self._executions.settle_approval(env, approval, frozen.action, frozen, opts, 0)
        except StoreFailure as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e.__cause__

    async def refuse_host_failure(
        self,
        action: Action | Mapping[str, Any],
        code: str,
        message: str,
        *,
        adapter: str | None = None,
        scope: str | None = None,
        sink: SinkLike | None = None,
        tool_call_id: str | None = None,
    ) -> Authorization:
        """Deny an action because a host callback that supplies a field policy may match on failed (a ``resource``
        callback that raised): fail closed, recorded as a deny receipt and outcome event like any refusal.
        ``message`` carries the error's type only, never its text."""
        a0 = self._evaluation.normalize_action(action)
        try:
            env = await self._c.env_for(a0.tenant)
        except PolicyUnavailable:
            env = self._c.env()
        d = refusal(env.policy.digest, message, 0)
        await self._c.receipt(env, self._evaluation.decision_entry(a0, None, d, "authorize", code), required=False)
        auth = self._evaluation.refuse(a0, d, code, message)
        opts = Opts(
            wait=False,
            key=None,
            adapter=adapter,
            scope=scope,
            consume=True,
            resume=None,
            trace=None,
            input_schema=None,
            tool_call_id=tool_call_id,
        )
        self._evaluation.observe(env, auth, opts, sink=sink, tool_call_id=tool_call_id or current_span_id())
        return auth
