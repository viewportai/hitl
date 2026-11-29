"""Executions: settling a decided approval into a consume, execution records and re-entry, leases and keep-alive,
limit reservations, settle, invariant history and taints, sweep and history remedies. Depends on Evaluation and
Approvals."""

from __future__ import annotations

import contextlib
import math
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Literal, cast

from viewportai.core import (
    SYSTEM_CLOCK,
    ViewportError,
    emit,
    iso_timestamp,
    new_id,
    parse_duration,
)

from .._authorization import Authorization
from .._clock import sleep_on
from .._conflict import Conflict
from .._errors import HitlError
from .._time import parse_iso
from .._types import (
    Action,
    Approval,
    AuthorizationStatus,
    DecisionRecord,
    Execution,
    ExecutionAction,
    ExecutionHistory,
    HeldReservation,
    requirement_rules,
)
from ..approval._request import EDIT_TOUCHES_REDACTED, contains_marker
from ..channel import (
    Statuses,
)
from ..invariants import (
    HistoryOptions,
    append_history_event,
    history_for,
    reserve_invariants,
)
from ..policy import Decision
from ..policy._evaluate import limit_amount, rule_scope_matches
from ..receipts import operator_action_entry
from ..store import (
    ExecutionPut,
    ExecutionSettled,
    HistoryEntry,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping, Sequence

    from ._approvals import Approvals
    from ._context import GateContext
    from ._evaluation import Evaluation
from ._support import (
    MAX_CAS_RETRIES,
    SCOPE_KIND,
    Env,
    Frozen,
    Opts,
    PolicyUnavailable,
    Reserved,
    StoreFailure,
    about_call,
    bad_key,
    caller_key,
    error_type_of,
    is_callid_key,
    stored_key,
)


def _reentrant(e: Execution) -> bool:
    """Re-entrant only when the host passed the key; a call-id key never is, whatever an older record says."""
    return e.reentrant is True and not is_callid_key(e.key)


class Executions:
    """Consumed approvals: executions, leases, reservations, settle, invariant history and sweep.

    Depends on Evaluation and Approvals (waiting for a decision before a consume).
    """

    _approvals: Approvals

    def __init__(self, c: GateContext, evaluation: Evaluation, approvals: Approvals) -> None:
        self._c = c
        self._evaluation = evaluation
        self._approvals = approvals

    async def clear_history_taint(self, scope: str, *, by: str) -> None:
        env = self._c.env()
        self._c.tainted_scopes.discard(scope)
        clear = getattr(env.store, "clear_taint", None)
        if clear is not None:
            await clear(scope)
        tenant = scope[: scope.index("|")] if "|" in scope else ""
        if env.receipts is not None:
            await env.receipts.append(
                operator_action_entry(
                    action="history.clear_taint",
                    target=scope,
                    by=by,
                    tenant=tenant if tenant and tenant != "-" else None,
                )
            )

    async def clear_pending_history(
        self,
        execution_key: str,
        *,
        by: str,
        tenant: str | None = None,
        scopes: Sequence[str] | None = None,
    ) -> int:
        env = self._c.env()
        stored = stored_key(execution_key, tenant)
        ex = await env.store.get_execution(stored)
        if ex is not None and ex.action.tenant != tenant:
            raise HitlError("hitl.unknown_execution", f"No execution {execution_key}")
        found = scopes if scopes is not None else (ex.history.scopes if ex is not None and ex.history else None)
        if found is None:
            raise HitlError("hitl.unknown_execution", f"No execution {execution_key}; pass its scopes")
        # Explicit scopes carry the tenant prefix (``<tenant>|<kind>:<id>``); they must be the caller's tenant.
        owner = ex.action.tenant if ex is not None else tenant
        prefix = f"{owner if owner is not None else '-'}|"
        foreign = [sc for sc in found if not sc.startswith(prefix) or not SCOPE_KIND.match(sc[len(prefix) :])]
        if foreign:
            raise HitlError("hitl.tenant_mismatch", f"Scopes outside tenant {prefix[:-1]}: {', '.join(foreign)}")
        update = getattr(env.store, "update_history", None)
        if update is None:
            raise HitlError("hitl.store_unsupported", f'store "{env.store.name}" cannot update history')
        changed = 0
        for scope in found:
            entry_id = f"wal:{stored}:{scope}"
            entry = next((e for e in await env.store.read_history(scope) if e.id == entry_id), None)
            if entry is None or entry.event.get("pending") is not True:
                continue
            event = {k: v for k, v in entry.event.items() if k != "pending"}
            if await update(entry_id, {**event, "ok": False, "abandoned": True}):
                changed += 1
        # The receipt goes to the execution's tenant chain.
        who = ex.action.tenant if ex is not None else tenant
        if env.receipts is not None:
            await env.receipts.append(
                operator_action_entry(action="history.clear_pending", target=execution_key, by=by, tenant=who or None)
            )
        return changed

    async def consume(
        self, env: Env, approval: Approval, action: Action, frozen: Frozen, opts: Opts, depth: int
    ) -> Authorization:
        """Consume, the last check before the side effect: (1) the args about to run digest to the
        approved action, (2) the current policy re-evaluated with fresh facts still grants it, (3) limits are
        reserved, (4) ``consumed_at`` is set with compare-and-set. A stale approval past ``use_by`` is asked again."""
        # A respond in this process still writing its receipts goes first: the chain reads decided, then consumed.
        await self._approvals.after_recording(approval.id)
        now = env.clock.now()
        recorded = self._approvals.decision_from_record(approval)
        if approval.consumed_at is not None:
            return self._evaluation.refuse(
                action, recorded, "hitl.already_used", "This approval was already used", approval
            )
        # Defense in depth: granted args still holding a redaction marker never run (the marker is not the secret).
        if approval.granted_args is not None and contains_marker(approval.granted_args):
            return self._evaluation.refuse(
                action, recorded, "hitl.edit_touches_redacted", EDIT_TOUCHES_REDACTED, approval
            )
        # A bound approval is consumed only under its execution key.
        bound = approval.bound_execution_key
        if bound is not None and caller_key(opts.execution_key or "") != bound:
            return self._evaluation.refuse(
                action,
                recorded,
                "hitl.execution_key_mismatch",
                "This approval can only be used under the execution key it was bound to",
                approval,
            )
        if approval.use_by is not None and now > parse_iso(approval.use_by):
            if depth > 2:
                return self._evaluation.refuse(
                    action, recorded, "hitl.approval_stale", "The approval was not used in time", approval, "expired"
                )
            fresh_approval = self._approvals.new_approval(
                env,
                action,
                frozen,
                self._evaluation.evaluate_with(
                    env, action, await self._evaluation.facts(env, action, frozen), opts, frozen.args.secret_paths
                ),
                f"{approval.idempotency_key}~{approval.id}",
                # The fresh approval keeps the stale one's binding (consume by id passes no bind of its own).
                replace(opts, bind_execution_key=opts.bind_execution_key or approval.bound_execution_key),
                await self._c.redaction.key_for(env, action.tenant),
            )
            created = await self._c.io(env.store.create_or_get(fresh_approval))
            sup = await self._c.io(
                env.store.update(
                    approval.model_copy(update={"version": approval.version + 1, "superseded_by": created.approval.id}),
                    approval.version,
                )
            )
            if isinstance(sup, Conflict):
                self._c.logger.debug("superseding raced; continuing with the new approval")
            nxt = created.approval
            if created.created:
                await self._c.receipt(env, self._approvals.approval_entry("approval_requested", nxt), required=True)
                nxt = await self._approvals.solicit(env, nxt, wait=opts.wait)
            return await self.settle_approval(env, nxt, action, frozen, opts, depth + 1)
        # 1. The action presented now must be the approved one.
        try:
            presented = self._evaluation.digest_for(action, approval)
        except ViewportError:
            presented = ""
        if presented not in (approval.action_digest, approval.granted_digest):
            return self._evaluation.refuse(
                action, recorded, "hitl.digest_mismatch", "The action differs from what was approved", approval
            )
        run_args = approval.granted_args if approval.granted_args is not None else frozen.args.args
        run_action = action.model_copy(update={"args": run_args})
        # 2. Re-evaluate the current policy on what will run.
        fresh = self._evaluation.evaluate_with(
            env,
            run_action,
            await self._evaluation.facts(
                env, run_action, self._evaluation.freeze(env, run_action, approval.nonce), "approved", opts.tool_call_id
            ),
            opts,
            frozen.args.secret_paths,
        )
        await self._c.receipt(
            env,
            {**self._evaluation.decision_entry(run_action, None, fresh, "consume"), "approval_id": approval.id},
            required=True,
        )
        if fresh.effect == "deny":
            return self._evaluation.refuse(
                run_action,
                fresh,
                "hitl.policy_changed",
                self._evaluation.refusal_message(None, fresh, "denied"),
                approval,
            )
        if fresh.effect == "ask":
            have = {(rule, r.approver) for r in approval.requirements for rule in requirement_rules(r)}
            added = [
                r for r in fresh.requirements if any((rule, r.approver) not in have for rule in requirement_rules(r))
            ]
            if added:
                if depth > 2:
                    return self._evaluation.refuse(
                        run_action, fresh, "hitl.policy_changed", "The policy keeps changing; not approved", approval
                    )
                reopened = await self._approvals.reopen(env, approval, added)
                solicited = await self._approvals.solicit(env, reopened, wait=opts.wait)
                return await self.settle_approval(env, solicited, action, frozen, opts, depth + 1)
        # 3. Reserve limits. Limits that triggered this ask were approved by a human: record without checking.
        limited = {
            *fresh.limited,
            *approval.decision.rules,
            *(rule for r in approval.requirements if r.satisfied for rule in requirement_rules(r)),
        }
        reserved = await self.reserve(env, run_action, fresh, limited)
        if reserved is None:
            if depth > 2:
                return self._evaluation.refuse(
                    run_action, fresh, "hitl.limit_contention", "Limit usage changed while authorizing", approval
                )
            latest = (await self._approvals.load(env, approval.id)) or approval
            return await self.consume(env, latest, action, frozen, opts, depth + 1)
        # 4. Single use. The execution is recorded first, so a crash before the approval is marked used is recovered
        # by a re-entry under the same key (which then marks it).
        put = await self.put_execution(
            env,
            opts.execution_key,
            run_action,
            frozen.digest,
            self._approvals.decision_from_record(approval),
            approval.id,
            reserved,
            opts.tool_call_id,
            reentrant=opts.explicit_key,
        )
        if not put.created:
            await self.release_all(env, reserved.ids)
            return await self.reenter(env, put.execution, action, frozen)
        marked = await self._mark_used(env, approval, put.execution.key)
        if marked is None:
            await self._c.io(env.store.delete_execution(put.execution.key))
            await self.release_all(env, reserved.ids)
            return self._evaluation.refuse(
                action, recorded, "hitl.already_used", "This approval was already used", approval
            )
        return self.granted(put.execution, run_action, run_args, self._approvals.decision_from_record(marked), marked)

    async def _mark_used(self, env: Env, approval: Approval, stored: str) -> Approval | None:
        """CAS ``consumed_at`` (and the execution key that used it). ``None`` when another execution used it."""
        key = caller_key(stored)
        current = approval
        for _ in range(MAX_CAS_RETRIES):
            if current.consumed_at is not None:
                return current if current.extra("execution_key") == key else None
            if current.status != "approved":
                return None
            nxt = current.model_copy(
                update={
                    "version": current.version + 1,
                    "consumed_at": iso_timestamp(env.clock.now()),
                    "execution_key": key,
                }
            )
            out = await self._c.io(env.store.update(nxt, current.version))
            if not isinstance(out, Conflict):
                return out
            if out.current is None:
                return None
            current = out.current
        raise StoreFailure(HitlError("hitl.contention", "too much contention consuming the approval"))

    async def put_execution(
        self,
        env: Env,
        key: str | None,
        action: Action,
        digest: str,
        decision: Decision,
        approval_id: str | None,
        reservations: Reserved,
        tool_call_id: str | None = None,
        *,
        reentrant: bool = False,
    ) -> ExecutionPut:
        # A key derived from a call id comes from the client: always leased, never re-entrant, on every path.
        reentrant = reentrant and not (key is not None and is_callid_key(key))
        fields = self._evaluation.action_fields(action, None)
        history = history_for(env.policy.invariants, action, tool_call_id)
        execution = Execution(
            key=key if key is not None else self._c.ids.next("exe"),
            approval_id=approval_id,
            action_digest=digest,
            reservations=reservations.ids,
            held=reservations.held,
            status="consumed",
            owner=new_id("own"),
            lease_until=env.clock.now() + self._c.execution_lease_ms,
            reentrant=reentrant,
            consumed_at=iso_timestamp(env.clock.now()),
            decision=DecisionRecord(
                effect=decision.effect,
                rules=decision.rules,
                reason=decision.reason,
                risk=decision.risk,
                policy_digest=decision.policy_digest,
            ),
            action=ExecutionAction.model_validate(
                {**fields["action"], **({"tenant": fields["tenant"]} if "tenant" in fields else {})}
            ),
            history=ExecutionHistory(scopes=tuple(history[0]), event=history[1]) if history is not None else None,
        )
        # Write-ahead history while the store is up: a pending entry per scope, finalized at settle. Written before
        # the execution record, which remembers whether it landed (wal); if not, settle appends instead (and a lost
        # append taints the scope).
        if execution.history is not None and env.policy.invariants:
            h = execution.history
            o = self._c.invariant_options
            landed = True
            for scope in h.scopes:
                try:
                    await env.store.append_history(
                        HistoryEntry(
                            id=f"wal:{execution.key}:{scope}",
                            scope=scope,
                            at=env.clock.now(),
                            event={**h.event, "pending": True, "execution_key": caller_key(execution.key)},
                        ),
                        now=env.clock.now(),
                        retention_ms=parse_duration(o.retention) if o.retention is not None else None,
                        max_entries=o.max_entries,
                    )
                except Exception as e:
                    landed = False
                    self._c.logger.warning(
                        "write-ahead history failed; it is appended at settle (%s)", error_type_of(e)
                    )
                    break
            if landed:
                execution = execution.model_copy(update={"wal": True})
        try:
            put = await env.store.put_execution(execution, lease_ms=self._c.execution_lease_ms)
        except Exception as e:
            await self.release_all(env, reservations.ids)
            raise StoreFailure(e) from e
        # Reservations of a consumed execution do not expire while it is unsettled.
        hold = getattr(env.store, "hold", None)
        if put.created and hold is not None:
            for rid in reservations.ids:
                try:
                    await hold(rid)
                except Exception as e:
                    self._c.logger.warning(
                        "could not hold a reservation; settle and sweep still commit it (%s)", error_type_of(e)
                    )
        return put

    async def reenter(self, env: Env, execution: Execution, action: Action, frozen: Frozen) -> Authorization:
        """A consume under an existing execution key: the same grant, no new reservations, no single-use re-check.
        Only host-passed keys are re-entrant; a derived key is leased to one caller at a time."""
        decision = Decision(
            effect=execution.decision.effect,
            rules=execution.decision.rules,
            reason=execution.decision.reason or "",
            risk=execution.decision.risk,
            requirements=(),
            policy_digest=execution.decision.policy_digest,
        )
        if execution.action_digest != frozen.digest or execution.action.tenant != action.tenant:
            return self._evaluation.refuse(
                action, decision, "hitl.execution_key_mismatch", "This execution key was used for a different action"
            )
        # A settled execution already ran: re-granting it would turn a replay into a second side effect.
        if execution.status == "settled":
            message = (
                "This approval was already used"
                if execution.approval_id
                else "This execution already ran and was settled"
            )
            return self._evaluation.refuse(action, decision, "hitl.already_used", message)
        # A key the gate derived is held by one caller at a time. While its lease is live a second consume is
        # refused (retryable); after the lease, the next consume takes it over by compare-and-set (exactly one wins).
        if not _reentrant(execution):
            # The store decides whether the lease ran out (on its own clock where it has one).
            in_progress = "This call is already executing elsewhere; retry after it settles"
            take = getattr(env.store, "takeover_execution", None)
            taken = (
                cast(
                    "Execution | None",
                    await self._c.io(
                        take(
                            execution.key,
                            execution.owner,
                            new_id("own"),
                            self._c.execution_lease_ms,
                            now=env.clock.now(),
                            expired=True,
                        )
                    ),
                )
                if take is not None
                else None
            )
            if taken is None:
                return self._evaluation.refuse(action, decision, "hitl.execution_in_progress", in_progress)
            execution = taken
        if execution.approval_id is None:
            return self.granted(execution, action, frozen.args.args, decision, None)
        approval = await self._c.io(env.store.get(execution.approval_id))
        marked = await self._mark_used(env, approval, execution.key) if approval is not None else None
        if marked is None:
            await self._c.io(env.store.delete_execution(execution.key))
            await self.release_all(env, execution.reservations)
            return self._evaluation.refuse(
                action, decision, "hitl.already_used", "This approval was already used", approval
            )
        args = marked.granted_args if marked.granted_args is not None else frozen.args.args
        return self.granted(execution, action, args, self._approvals.decision_from_record(marked), marked)

    async def reserve(
        self, env: Env, action: Action, decision: Decision, approved_limits: frozenset[str] | set[str] = frozenset()
    ) -> Reserved | None:
        """Reserve every limit whose rule matches. The reservations, or ``None`` (exceeded) after releasing them."""
        ids: list[str] = []
        held: list[HeldReservation] = []
        now = env.clock.now()
        for rule in env.policy.rules:
            if rule.limit is None or not rule_scope_matches(rule, action):
                continue
            amount = limit_amount(rule, action) or 0
            unchecked = rule.effect == "allow" or rule.id in decision.limited or rule.id in approved_limits
            try:
                r = await env.store.reserve(
                    key=self._evaluation.limit_key(rule, action),
                    amount=amount,
                    max=math.inf if unchecked else rule.limit.max,
                    window_ms=rule.limit.per_ms,
                    ttl_ms=self._c.reservation_ttl_ms,
                    now=now,
                )
            except Exception as e:
                await self.release_all(env, ids)
                raise StoreFailure(e) from e
            if not r.ok or r.id is None:
                await self.release_all(env, ids)
                return None
            ids.append(r.id)
            held.append(HeldReservation(id=r.id, key=self._evaluation.limit_key(rule, action), amount=amount, at=now))
        if env.policy.invariants:
            try:
                inv_ids, exceeded = await reserve_invariants(
                    env.store, env.policy.invariants, action, now, self._c.reservation_ttl_ms, approved_limits, held
                )
            except Exception as e:
                await self.release_all(env, ids)
                raise StoreFailure(e) from e
            ids.extend(inv_ids)
            if exceeded:
                await self.release_all(env, ids)
                return None
        return Reserved(tuple(ids), tuple(held))

    async def remember(
        self,
        env: Env,
        enabled: bool,
        write: Callable[[HistoryOptions], Awaitable[None]],
        about: Mapping[str, Any],
    ) -> None:
        """Append invariant history. The outcome already happened, so a failure never changes it: the first attempt
        is inline, then retries run in the background with backoff on the clock, and a final failure is reported as
        ``hitl.history_lost`` to on_error and to the event sink (later invariant checks may not see this event)."""
        if not enabled:
            return
        o = self._c.invariant_options
        opts = HistoryOptions(
            max_entries=o.max_entries,
            retention_ms=parse_duration(o.retention) if o.retention is not None else None,
        )
        try:
            await write(opts)
            return
        except Exception as e:
            self._c.logger.warning("invariant history could not be written; retrying (%s)", error_type_of(e))

        async def retry() -> None:
            delay = 100.0
            last: Exception | None = None
            for _ in range(3):
                with contextlib.suppress(Exception):
                    await sleep_on(env.clock, delay)
                delay *= 2
                try:
                    await write(opts)
                    return
                except Exception as e:
                    last = e
            # The scopes it was for are tainted, so their invariants deny until an operator clears them.
            scopes = list(about.get("scopes", ()))
            for scope in scopes:
                self._c.tainted_scopes.add(scope)
            taint = getattr(env.store, "taint", None)
            if taint is not None:
                # The taint must reach the store for other processes; the same outage may block it, so retry with
                # backoff on the clock (1 s doubling to 60 s, 12 attempts) until it lands.
                async def record_taint() -> None:
                    wait = 1000.0
                    for _ in range(12):
                        try:
                            for scope in scopes:
                                await taint(scope, "hitl.history_lost")
                            return
                        except Exception as e:
                            self._c.logger.warning(
                                "could not record a history taint in the store; retrying (%s)", error_type_of(e)
                            )
                        with contextlib.suppress(Exception):
                            await sleep_on(env.clock, wait)
                        wait = min(wait * 2, 60_000.0)

                self._c.track(record_taint())
            err = HitlError(
                "hitl.history_lost", "Invariant history for an action was lost after retries", details=dict(about)
            )
            err.__cause__ = last
            self._c.report(err)
            event: dict[str, Any] = {"type": "hitl.history_lost", "tool_name": about["tool"]}
            if "call_id" in about:
                event["call_id"] = about["call_id"]
            with contextlib.suppress(Exception):  # a broken sink never changes an outcome
                emit(cast("Any", event), sink=self._c.sink)

        self._c.track(retry())

    async def _finalize_history(self, env: Env, ex: Execution, ok: bool) -> bool:
        """Finalize the execution's write-ahead entries in place. True when every scope's entry was finalized;
        False when any was missing (it is appended instead). A store error leaves them pending, which stays
        conservative."""
        h = ex.history
        update = getattr(env.store, "update_history", None)
        if h is None or update is None or ex.wal is not True:
            return False
        event = {**h.event, "ok": ok}
        try:
            for scope in h.scopes:
                if not await update(f"wal:{ex.key}:{scope}", event):
                    return False
        except Exception as e:
            self._c.logger.warning(
                "could not finalize write-ahead history; it stays pending (conservative) (%s)", error_type_of(e)
            )
        return True

    async def release_all(self, env: Env, ids: Sequence[str]) -> None:
        for rid in ids:
            try:
                await env.store.release(rid)
            except Exception:
                self._c.logger.warning("could not release a limit reservation; it expires on its own", exc_info=True)

    def granted(
        self,
        execution: Execution,
        action: Action,
        args: Any,  # noqa: ANN401 - args are any JSON
        decision: Decision,
        approval: Approval | None,
    ) -> Authorization:
        key = execution.key
        tenant = execution.action.tenant
        owner = execution.owner if not _reentrant(execution) else None

        async def settle(ok: bool, error: BaseException | None) -> None:
            await self._settle_as(
                key,
                ok=ok,
                error_type=error_type_of(error) if not ok and error is not None else None,
                tenant=tenant,
                owner=owner,
            )

        leased: dict[str, Any] = {}
        if owner is not None:
            env = self._c.env()
            leased = {
                "renew": lambda: self._renew_for(env, key, owner),
                "keep_alive": lambda: self._keep_alive(env, key, owner),
            }
        return Authorization(
            status="approved" if approval is not None else "allowed",
            action=action,
            args=args,
            decision=decision,
            approval=approval,
            consumed=True,
            settle=settle,
            execution_key=caller_key(key),
            **leased,
        )

    async def renew(self, execution_key: str, *, owner: str, tenant: str | None = None) -> bool:
        """Extend a derived key's lease while its owner still holds it: compare-and-set on the owner. False when
        the lease was lost (taken over, settled or unknown)."""
        return await self._renew_for(self._c.env(), stored_key(execution_key, tenant), owner)

    async def _renew_for(self, env: Env, key: str, owner: str) -> bool:
        return await self._try_renew(env, key, owner) == "renewed"

    async def _try_renew(self, env: Env, key: str, owner: str) -> Literal["renewed", "lost", "error"]:
        """``lost`` is definite (another owner, settled, unknown, or no takeover support); ``error`` is retried."""
        take = getattr(env.store, "takeover_execution", None)
        if take is None:
            return "lost"
        try:
            renewed = await take(key, owner, owner, self._c.execution_lease_ms, now=env.clock.now(), expired=False)
        except Exception as e:
            self._c.logger.warning("could not renew an execution lease; retrying (%s)", error_type_of(e))
            return "error"
        return "renewed" if renewed is not None else "lost"

    def _keep_alive(self, env: Env, key: str, owner: str) -> Callable[[], None]:
        """Renew every ``execution_lease / 3`` on the clock until stopped or the lease is lost (a failed renewal is
        retried with backoff until the lease would end; only a definite loss or completion stops it). Returns the
        stop function."""
        every = max(1.0, math.floor(self._c.execution_lease_ms / 3))

        async def loop() -> None:
            lease_end = env.clock.now() + self._c.execution_lease_ms
            wait = every
            backoff = min(1000.0, every)
            while True:
                await sleep_on(env.clock, wait)
                r = await self._try_renew(env, key, owner)
                if r == "lost":
                    return
                if r == "renewed":
                    lease_end = env.clock.now() + self._c.execution_lease_ms
                    wait = every
                    backoff = min(1000.0, every)
                    continue
                left = lease_end - env.clock.now()
                if left <= 0:
                    return
                wait = max(1.0, min(backoff, left))
                backoff = min(backoff * 2, every)

        # A blocking sync tool on this event loop would starve a renewal scheduled here, and the lease would lapse
        # while the effect still runs. On the system clock, renew from the gate's background thread instead; a fake
        # clock (tests, fake_approvals) is driven from this loop, so renewals stay on it.
        if env.fake is None and isinstance(env.clock, type(SYSTEM_CLOCK)):
            cancel = self._c.run_in_thread(loop())
        else:
            cancel = self._c.track(loop())

        def stop() -> None:
            cancel()

        return stop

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
        out = await self._settle_as(
            stored_key(execution_key, tenant), ok=ok, error_type=error_type, tenant=tenant, owner=owner
        )
        plain = out.execution.model_copy(update={"key": caller_key(out.execution.key)})
        return out._replace(execution=plain)

    async def _settle_as(
        self,
        execution_key: str,
        *,
        ok: bool,
        error_type: str | None,
        tenant: str | None,
        owner: str | None,
        system: bool = False,
    ) -> ExecutionSettled:
        env = self._c.env()
        try:
            found = await env.store.get_execution(execution_key)
        except Exception as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e
        plain = caller_key(execution_key)
        if found is not None and found.action.tenant != tenant:
            raise HitlError("hitl.unknown_execution", f"No execution {plain}")
        leased = found is not None and not _reentrant(found) and not system

        def lost(execution: Execution) -> ExecutionSettled:
            err = HitlError(
                "hitl.execution_lost",
                f"This process no longer holds execution {plain}; its settle is refused",
                details={"execution_key": plain},
            )
            self._c.report(err)
            return ExecutionSettled(execution, False, "hitl.execution_lost")

        if leased and found is not None and found.status == "consumed" and (owner is None or owner != found.owner):
            return lost(found)
        # Only pass the newer conditions when they apply, so stores written before them keep working.
        extra: dict[str, Any] = {}
        if leased and owner is not None:
            extra["owner"] = owner
        if system:
            extra["lease_expired_by"] = env.clock.now()
        try:
            out = await env.store.settle_execution(
                execution_key, ok=ok, settled_at=iso_timestamp(env.clock.now()), error_type=error_type, **extra
            )
        except Exception as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e
        if out is None:
            raise HitlError("hitl.unknown_execution", f"No execution {plain}")
        if not out.changed and leased and out.execution.status == "consumed":
            return lost(out.execution)
        if not out.changed:
            return out
        ex = out.execution
        # An effect that ran (ok), or may have run (sweep of an unsettled execution), counts.
        commit = ok or error_type == "hitl.unsettled"
        held = {h.id: h for h in ex.held or ()}
        for rid in ex.reservations:
            try:
                if commit:
                    await env.store.commit(rid, env.clock.now(), held.get(rid))
                else:
                    await env.store.release(rid)
            except Exception:
                self._c.logger.warning("limit reservation could not be settled; it expires on its own", exc_info=True)
        if ex.history is not None and await self._finalize_history(env, ex, ok):
            pass  # finalized in place
        elif ex.history is not None:
            h = ex.history
            await self.remember(
                env,
                True,
                lambda o: append_history_event(
                    env.store, h.scopes, h.event, ok=ok, now=env.clock.now(), ids=self._c.ids, options=o
                ),
                about_call(ex.action.tool, ex.action.call_id, h.scopes),
            )
        await self._executed_receipt(env, ex, ok, error_type)
        return out

    async def _executed_receipt(self, env: Env, ex: Execution, ok: bool, error_type: str | None) -> None:
        """The ``executed`` entry cannot fail the call (the side effect happened): retried, then reported as
        ``hitl.receipt_lost``."""
        if env.receipts is None:
            return
        act = ex.action.to_json()
        tenant = act.pop("tenant", None)
        entry: dict[str, Any] = {"kind": "executed", "action": act}
        if tenant is not None:
            entry["tenant"] = tenant
        if ex.approval_id:
            entry["approval_id"] = ex.approval_id
        entry["execution_key"] = caller_key(ex.key)
        entry["ok"] = ok
        if not ok and error_type is not None:
            entry["error_type"] = error_type
        try:
            await env.receipts.append(entry, attempts=4, backoff_ms=25)
        except Exception as e:
            err = HitlError("hitl.receipt_lost", "The executed receipt could not be written")
            err.__cause__ = e
            self._c.report(err)

    async def sweep(self, limit: int = 500) -> int:
        env = self._c.env()
        due = await env.store.due_for_expiry(iso_timestamp(env.clock.now()), limit)
        n = 0
        for a in due:
            after = await self._approvals.get(a.id)
            if after is not None and after.status != "pending":
                n += 1
        # Pending approvals delivered to channels with status pull get their missed answers.
        if any(isinstance(c, Statuses) for c in self._c.channels.values()) or isinstance(
            self._c.console_from_env(), Statuses
        ):
            page = await env.store.list(status="pending", limit=limit)
            for a in page.items:
                try:
                    after = await self._approvals.pull_status(env, a)
                except Exception:
                    self._c.logger.warning("status pull during sweep failed (approval %s)", a.id, exc_info=True)
                    continue
                if after.status != "pending":
                    n += 1
        # Executions never settled within the reservation TTL are released and recorded as unsettled.
        # Overdue means unsettled past the reservation TTL AND with an expired lease, so an effect whose holder
        # keeps renewing is never recorded unsettled while it runs.
        stale = await env.store.due_executions(
            iso_timestamp(env.clock.now() - self._c.reservation_ttl_ms), limit, now=env.clock.now()
        )
        for e in stale:
            settled = await self._settle_as(
                e.key, ok=False, error_type="hitl.unsettled", tenant=e.action.tenant, owner=None, system=True
            )
            if settled.changed:
                n += 1
        return n

    async def settle_approval(
        self, env: Env, approval0: Approval, action: Action, frozen: Frozen, opts: Opts, depth: int
    ) -> Authorization:
        approval = approval0
        if approval.status == "pending" and opts.wait:
            approval = await self._approvals.wait_for_decision(env, approval.id)
        if approval.status == "pending":
            return Authorization(
                status="pending",
                action=action,
                args=frozen.args.args,
                decision=self._approvals.decision_from_record(approval),
                approval=approval,
                message=f"Waiting for approval {approval.id}",
            )
        if approval.status != "approved":
            status = cast("AuthorizationStatus", approval.status)
            d = self._approvals.decision_from_record(approval)
            code = approval.extra("denied_code")
            return self._evaluation.refuse(
                action,
                d,
                code if isinstance(code, str) else None,
                self._evaluation.refusal_message(approval, d, status),
                approval,
                status,
            )
        if not opts.consume:
            args = approval.granted_args if approval.granted_args is not None else frozen.args.args
            return Authorization(
                status="approved",
                action=action,
                args=args,
                decision=self._approvals.decision_from_record(approval),
                approval=approval,
            )
        return await self.consume(env, approval, action, frozen, opts, depth)

    async def execution(self, key: str, *, tenant: str | None = None) -> Execution | None:
        """Read an execution record by key, tenant-checked: another tenant's record reads as None. The
        idempotent-verify path after settle (a retry or a reconcile asking how a key ended)."""
        who = tenant if tenant is not None else self._c.tenant
        if bad_key(key):
            return None
        try:
            env = await self._c.env_for(who)
            found = await env.store.get_execution(stored_key(key, who))
        except PolicyUnavailable as e:
            raise self._c.policy_unavailable(e) from e
        except Exception as e:
            raise HitlError("hitl.store_unavailable", "The execution store is unavailable") from e
        if found is None or found.action.tenant != who:
            return None
        return found.model_copy(update={"key": caller_key(found.key)})
