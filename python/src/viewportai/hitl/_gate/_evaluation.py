"""Evaluation: action normalization, risk scores, freezing, facts, the policy engine, events and refusals. Depends
on the context only."""

from __future__ import annotations

import asyncio
import inspect
import math
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Literal, cast

from viewportai.core import (
    SinkLike,
    ViewportError,
    iso_timestamp,
)

from .._authorization import Authorization
from .._clock import within
from .._digest import action_digest, freeze_args, match_digest
from .._errors import HitlError
from .._events import emit_approval
from .._scope import FakeRecord
from .._time import parse_iso
from .._types import (
    Action,
    Approval,
    AuthorizationStatus,
    Grant,
    as_action,
)
from ..approval import (
    scope_keys,
)
from ..invariants import (
    InvariantFacts,
    load_invariant_facts,
    scope_id,
)
from ..policy import Decision, Facts, Rule, refusal
from ..policy._evaluate import limit_partition, rule_scope_matches
from ..store import (
    GrantQuery,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Mapping, Sequence

    from ..invariants._compiled import InvariantScope
    from ._context import GateContext
from ._support import (
    Env,
    Frozen,
    Opts,
    PolicyUnavailable,
    StoreFailure,
    error_type_of,
    maybe_await,
)


class Evaluation:
    """Decides: normalizes and freezes actions, gathers facts, evaluates the policy, emits events and refusals.

    Depends on the context only.
    """

    def __init__(self, c: GateContext) -> None:
        self._c = c

    def normalize_action(self, value: Action | Mapping[str, Any]) -> Action:
        try:
            a = as_action(value)
        except Exception as e:
            raise HitlError("hitl.action_invalid", f"an action needs a non-empty `tool` name: {e}") from e
        context = {**self._c.context, **(a.context or {})}
        tenant = a.tenant if a.tenant is not None else self._c.tenant
        # No JSON round trip here: values JSON cannot represent must reach freeze_args and be refused, not nulled.
        return a.model_copy(
            update={
                "args": a.args if a.args is not None else {},
                "tenant": tenant,
                "context": context or None,
            }
        )

    async def score(self, env: Env, action: Action) -> int:
        clock = env.clock
        total: float = action.risk if action.risk is not None else 0
        for name in env.policy.risk:
            fn = self._c.scorers.get(name)
            if fn is None:
                if name not in self._c.warned:
                    self._c.warned.add(name)
                    self._c.logger.error('risk scorer "%s" is not registered; it scores 100', name)
                total += 100
                continue
            try:
                work: Awaitable[object] = (
                    cast("Awaitable[object]", fn(action))
                    if inspect.iscoroutinefunction(fn)
                    else asyncio.to_thread(fn, action)
                )
                v = await maybe_await(await within(clock, self._c.scorer_timeout_ms, work))
                ok = isinstance(v, int | float) and not isinstance(v, bool) and math.isfinite(v)
                total += cast("float", v) if ok else 100
            except (asyncio.CancelledError, KeyboardInterrupt):
                raise
            except BaseException as e:
                self._c.logger.warning('risk scorer "%s" failed; it scores 100 (%s)', name, error_type_of(e))
                total += 100
        return max(0, min(100, round(total)))

    def freeze(self, env: Env, action: Action, discriminator: str | None) -> Frozen:
        f = freeze_args(action.args)
        frozen = action.model_copy(update={"args": f.args})
        bound = env.policy.bound_paths
        return Frozen(frozen, f, action_digest(frozen, f.digest, bound, discriminator), discriminator, bound)

    def digest_for(self, action: Action, approval: Approval) -> str:
        f = freeze_args(action.args)
        return action_digest(action.model_copy(update={"args": f.args}), f.digest, approval.bound_paths, approval.nonce)

    @staticmethod
    def limit_key(rule: Rule, action: Action) -> str:
        return f"{action.tenant if action.tenant is not None else '-'}|{rule.id}|{limit_partition(rule, action)}"

    async def facts(
        self,
        env: Env,
        action: Action,
        frozen: Frozen,
        self_status: Literal["approved"] | None = None,
        tool_call_id: str | None = None,
    ) -> Facts:
        now = env.clock.now()
        invariants = env.policy.invariants
        inv_facts: InvariantFacts | None = None
        if invariants:
            loaded = await self._c.io(load_invariant_facts(env.store, env.store, invariants, action, now))
            tainted: list[InvariantScope] = list(loaded.tainted)
            for inv in invariants:
                sid = scope_id(inv.scope, action)
                if sid is not None and sid in self._c.tainted_scopes and inv.scope not in tainted:
                    tainted.append(inv.scope)
            inv_facts = replace(
                loaded,
                tainted=tuple(tainted),
                own_outcomes=self._c.invariant_options.own_approvals,
                self_status=self_status,
                tool_call_id=tool_call_id,
            )
        usage: dict[str, float] = {}
        for rule in env.policy.rules:
            if rule.limit is None or not rule_scope_matches(rule, action):
                continue
            usage[rule.id] = await self._c.io(env.store.usage(self.limit_key(rule, action), rule.limit.per_ms, now))
        keys = scope_keys(action)
        grants: list[Grant] = []
        if keys:
            grants = await self._c.io(
                env.store.find_grants(
                    GrantQuery(tenant=action.tenant, scope_keys=keys, tool=action.tool, now_iso=iso_timestamp(now))
                )
            )
        return Facts(
            usage=usage,
            grants=grants,
            action_digest=match_digest(action, frozen.args.digest, frozen.bound_paths),
            invariants=inv_facts,
        )

    def evaluate_with(
        self, env: Env, action: Action, facts: Facts, opts: Opts | None = None, secret_paths: Sequence[str] = ()
    ) -> Decision:
        return env.policy.evaluate(
            action,
            facts,
            default_timeout_ms=self._c.default_timeout_ms,
            masked=self._c.redaction.masked(env, action, opts, secret_paths),
        )

    async def evaluate(self, action: Action | Mapping[str, Any]) -> Decision:
        a = self.normalize_action(action)
        try:
            env = await self._c.env_for(a.tenant)
        except PolicyUnavailable as e:
            return refusal("", self._c.policy_unavailable(e).message, 0)
        a = a.model_copy(update={"risk": await self.score(env, a)})
        try:
            frozen = self.freeze(env, a, None)
        except ViewportError as e:
            return refusal(env.policy.digest, f"Invalid args: {e.message}", a.risk or 0)
        try:
            return self.evaluate_with(env, frozen.action, await self.facts(env, frozen.action, frozen))
        except StoreFailure:
            return refusal(env.policy.digest, "The approval store is unavailable", a.risk or 0)

    def observe(
        self, env: Env, auth: Authorization, opts: Opts, *, sink: SinkLike | None, tool_call_id: str | None
    ) -> None:
        """One event per gated action at its outcome; the execution point owns it when a hook only checked. At
        suspension one ``pending`` event per approval; the terminal event carries the same ``approval_id``."""
        if auth.status == "pending":
            aid = auth.approval.id if auth.approval is not None else None
            if aid is None or ("pending", aid) in self._c.observed:
                return
            self._c.observed[("pending", aid)] = None
            self._emit(auth, sink=sink, tool_call_id=tool_call_id)
            return
        if not opts.consume and auth.granted:
            return
        # A hook and an execution wrapper can both reach the same outcome for one call: report it once. Keyed by
        # status too, so a later grant is never hidden behind an earlier refusal.
        if auth.action.call_id is not None:
            seen = (opts.adapter or "gate", opts.scope or "-", auth.action.tool, auth.action.call_id, auth.status)
            if seen in self._c.observed:
                return
            self._c.observed[seen] = None
            if len(self._c.observed) > 4096:
                del self._c.observed[next(iter(self._c.observed))]
        self._emit(auth, sink=sink, tool_call_id=tool_call_id)
        approval = auth.approval
        if env.fake is not None:
            env.fake.record(
                FakeRecord(
                    tool=auth.action.tool,
                    args=auth.action.args,
                    effect=auth.decision.effect,
                    status=auth.status,
                    rules=auth.decision.rules,
                    reason=auth.decision.reason,
                    risk=auth.decision.risk,
                    approval=approval,
                    asked=approval is not None,
                )
            )

    def _emit(self, auth: Authorization, *, sink: SinkLike | None, tool_call_id: str | None) -> None:
        approval = auth.approval
        wait_ms = (
            max(0.0, parse_iso(approval.decided_at) - parse_iso(approval.requested_at))
            if approval is not None and approval.decided_at
            else None
        )
        try:
            emit_approval(
                tool=auth.action.tool,
                call_id=auth.action.call_id,
                tenant=auth.action.tenant,
                tool_call_id=tool_call_id,
                status=auth.status,
                decision=auth.decision,
                approval=approval,
                wait_ms=wait_ms,
                sink=sink or self._c.sink,
            )
        except Exception:  # a broken sink never changes an outcome
            self._c.logger.warning("an event sink raised", exc_info=True)

    def refuse(
        self,
        action: Action,
        decision: Decision,
        code: str | None,
        message: str,
        approval: Approval | None = None,
        status: AuthorizationStatus = "denied",
    ) -> Authorization:
        base = Authorization(
            status=status,
            action=action,
            args=action.args,
            decision=decision,
            approval=approval,
            message=message,
            code=code,
        )
        if self._c.deny_message is None:
            return base
        text = message
        try:
            text = self._c.deny_message(base)
        except Exception:
            self._c.logger.warning("deny_message raised; using the default message", exc_info=True)
        base.message = text
        return base

    @staticmethod
    def refusal_message(approval: Approval | None, decision: Decision, status: AuthorizationStatus) -> str:
        if approval is not None and approval.message:
            return approval.message
        if decision.reason:
            return decision.reason if status in ("denied", "allowed") else f"Not approved: {status}. {decision.reason}"
        return f"Not approved: {status}"

    @staticmethod
    def action_fields(action: Action, frozen: Frozen | None) -> dict[str, Any]:
        try:
            args_digest = frozen.args.digest if frozen is not None else freeze_args(action.args).digest
        except ViewportError:
            args_digest = "sha256:unavailable"
        a: dict[str, Any] = {"tool": action.tool, "args_digest": args_digest}
        if frozen is not None:
            a["action_digest"] = frozen.digest
        if action.call_id is not None:
            a["call_id"] = action.call_id
        if action.actor is not None:
            a["actor_id"] = action.actor.id
        out: dict[str, Any] = {"action": a}
        if action.tenant is not None:
            out["tenant"] = action.tenant
        return out

    def decision_entry(
        self,
        action: Action,
        frozen: Frozen | None,
        d: Decision,
        phase: Literal["authorize", "consume"],
        code: str | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "kind": "decision",
            "phase": phase,
            **self.action_fields(action, frozen),
            "policy_digest": d.policy_digest,
            "rules": list(d.rules),
            "effect": d.effect,
            "risk": d.risk,
        }
        if code:
            entry["code"] = code
        return entry
