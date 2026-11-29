"""Approvals: approval records, solicitation and deliveries, waiting, status pull, respond, cancel, get, pending,
reviewer identity, the host reviewer, remembered grants, and finalization after a terminal transition. Depends on
Evaluation."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import re
from collections.abc import AsyncIterator, Awaitable, Coroutine, Mapping, Sequence
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Literal, cast
from urllib.parse import unquote

from viewportai.core import (
    ViewportError,
    iso_timestamp,
)

from .._clock import ClockTimeout, sleep_on, within
from .._conflict import Conflict
from .._digest import action_digest, freeze_args
from .._errors import HitlError
from .._otel import span
from .._time import parse_iso
from .._types import (
    Action,
    Approval,
    DecidedVia,
    DecisionRecord,
    Delivery,
    Requirement,
    Review,
    ReviewInput,
    is_terminal,
    requirement_rules,
)
from ..approval import (
    ApprovalRequest,
    EditCheck,
    ReviewContext,
    apply_review,
    approval_request,
    assign_reviews,
    expire_if_due,
    grant_from,
)
from ..approval import cancel as cancel_transition
from ..approval._request import EDIT_TOUCHES_REDACTED, contains_marker
from ..approvers import Approver, ApproverContext, Deferred, human
from ..channel import (
    Channel,
    InboundRequest,
    InboundResponse,
    InboundReview,
    Links,
    Receives,
    Rejected,
    Replies,
    RespondResult,
    Statuses,
    StatusQuery,
    StatusReplies,
    Updates,
    VerifiesStatus,
    status_doc,
)
from ..policy import ApproverSpec, Decision
from ..store import (
    ANY_TENANT,
    WatchableStore,
)

if TYPE_CHECKING:
    from ..store._types import TenantSelector
    from ._context import GateContext
    from ._evaluation import Evaluation
from ._support import (
    MAX_CAS_RETRIES,
    ApproverRef,
    Env,
    FakeApprover,
    Frozen,
    IdentityUnavailable,
    Opts,
    PolicyUnavailable,
    StoreFailure,
    error_type_of,
    json_response,
    maybe_await,
)


class _WaitFailed(Exception):
    """Carries an error from waiting for the decision past the approver's error handling."""

    def __init__(self, error: BaseException) -> None:
        super().__init__(str(error))
        self.error = error


class Approvals:
    """Approval records and everything that gets them answered.

    Depends on Evaluation (refusals, records of decisions).
    """

    def __init__(self, c: GateContext, evaluation: Evaluation) -> None:
        self._c = c
        self._evaluation = evaluation

    def new_approval(
        self,
        env: Env,
        action: Action,
        frozen: Frozen,
        decision: Decision,
        key: str,
        opts: Opts,
        redact_key: bytes | str,
    ) -> Approval:
        now = env.clock.now()
        tp = opts.span.traceparent()
        shown, redacted = self._c.redaction.args(
            action,
            frozen.args.digest,
            redact_key,
            [x for x in (opts.input_schema, opts.secrets_schema) if x is not None],
            [*env.policy.secret_paths(action.tool), *frozen.args.secret_paths],
        )
        return Approval(
            id=self._c.ids.next("apr"),
            idempotency_key=key,
            status="pending",
            version=1,
            tenant=action.tenant,
            action=action.model_copy(update={"args": shown}),
            args_digest=frozen.args.digest,
            action_digest=frozen.digest,
            decision=DecisionRecord(
                effect=decision.effect,
                rules=decision.rules,
                reason=decision.reason,
                risk=decision.risk,
                policy_digest=decision.policy_digest,
            ),
            requirements=tuple(r.model_copy(update={"satisfied": False}) for r in decision.requirements),
            requested_at=iso_timestamp(now),
            expires_at=iso_timestamp(
                now + (decision.timeout_ms if decision.timeout_ms is not None else self._c.default_timeout_ms)
            ),
            on_timeout=decision.on_timeout,
            # Edits replace the whole args: over redacted args they would overwrite values the approver never saw.
            edits=decision.edits and (not redacted or decision.edits_redacted),
            redacted=redacted,
            resume=opts.resume,
            trace=opts.trace if opts.trace is not None else ({"traceparent": tp} if tp else None),
            bound_paths=frozen.bound_paths,
            nonce=frozen.nonce,
            bound_execution_key=opts.bind_execution_key,
        )

    @staticmethod
    def _use_by_ms(a: Approval) -> float:
        """The approval's lifetime, the default ``use_by`` window."""
        return max(1.0, parse_iso(a.expires_at) - parse_iso(a.requested_at))

    async def load(self, env: Env, approval_id: str) -> Approval | None:
        """Read an approval and apply lazy expiry."""
        for _ in range(MAX_CAS_RETRIES):
            a = await self._c.io(env.store.get(approval_id))
            if a is None:
                return None
            nxt = expire_if_due(a, env.clock.now(), self._use_by_ms(a))
            if nxt is None:
                return a
            out = await self._c.io(env.store.update(nxt, a.version))
            if isinstance(out, Conflict):
                continue
            await self.finalize(env, out)
            return out
        raise StoreFailure(HitlError("hitl.contention", "too much contention on approval"))

    def _resolve_approver(self, env: Env, name: str) -> tuple[Approver, ApproverSpec | None] | None:
        spec = env.policy.approvers.get(name)
        if env.fake is not None:
            return FakeApprover(name, env.fake), spec
        coded = self._c.approvers.get(name)
        if coded is not None:
            return coded, spec
        if spec is not None:
            ch = (
                self._c.channels.get(spec.channel)
                or (self._c.terminal_channel() if spec.channel == "terminal" else None)
                or (self._c.console_from_env() if spec.channel == "console" else None)
            )
            return (human(ch, name=name), spec) if ch is not None else None
        if name == "default":
            ch = self._c.default_channel_obj()
            return (human(ch, name=name), spec) if ch is not None else None
        return None

    async def solicit(self, env: Env, approval: Approval, *, wait: bool) -> Approval:
        """Ask every unsatisfied requirement's approver. Code approvers answer now; humans are delivered to (once,
        recorded) or prompted in place in wait mode. A requirement nobody can answer denies (``hitl.no_approver``)."""
        current = approval
        names = list(dict.fromkeys(r.approver for r in current.requirements if not r.satisfied))
        for name in names:
            if current.status != "pending":
                break
            resolved = self._resolve_approver(env, name)
            if resolved is None:
                return await self._deny_system(
                    env, current, "hitl.no_approver", f'No approver or channel is available for "{name}"'
                )
            approver, spec = resolved
            request = approval_request(current, name, spec)
            # Signed links grant whoever holds them: only an approver whose own channel issues them gets them,
            # never a Slack or webhook delivery.
            link_name = (
                spec.channel if spec is not None else (self._c.default_channel_name() if name == "default" else "")
            )
            link_channel = self._c.channels.get(link_name or "")
            if env.fake is None and approver.kind == "human" and isinstance(link_channel, Links):
                request = await self._with_links(request, link_channel)
            try:
                # An approver (a terminal prompt, a slow code check) never outlives the approval: past expiry the
                # request is deferred and lazy expiry decides.
                until_expiry = parse_iso(current.expires_at) - env.clock.now()
                review_call = within(
                    env.clock, until_expiry, approver.review(request, ApproverContext(current, wait, self._c.channels))
                )
                if wait:
                    outcome = await self._review_or_decision(env, current.id, review_call)
                    if isinstance(outcome, Approval):
                        return outcome  # decided elsewhere (or expired) while the approver was still asked
                    result = outcome
                else:
                    result = await review_call
            except ClockTimeout:
                result = Deferred()
            except (asyncio.CancelledError, KeyboardInterrupt):
                raise
            except _WaitFailed as w:
                raise w.error from None  # waiting for the decision failed: not the approver's failure
            except Exception as e:
                if isinstance(e, HitlError) and e.code == "hitl.channel_closed":
                    # The terminal closed: that ends this prompt, not the approval. It stays pending and the wait goes
                    # on (a decision from elsewhere, or expiry).
                    self._c.logger.warning("the %s prompt ended without an answer: %s", name, e)
                    continue
                err = HitlError("hitl.channel_failed", f'Approver "{name}" failed: {e}')
                err.__cause__ = e
                self._c.report(err)
                return await self._deny_system(
                    env, current, "hitl.no_approver", f'The approval request could not be delivered to "{name}"'
                )
            if isinstance(result, Deferred):
                if result.deliveries:
                    current = await self._record_deliveries(env, current, name, result)
                continue
            review = (
                result.model_copy(update={"by": f"auto:{name}"})
                if approver.kind == "code" and env.fake is None
                else result
                if result.by is not None
                else result.model_copy(update={"by": f"auto:{name}"})
            )
            out = await self._respond_in(
                env,
                current.id,
                review,
                trusted=env.fake is not None,
                via="code" if approver.kind == "code" else "channel",
            )
            if out.status == "not_found" or out.approval is None:
                break
            current = out.approval
            if out.status == "rejected":
                self._c.logger.warning("review from %s was rejected (%s)", review.by, out.code)
        return (await self.load(env, current.id)) or current

    async def _review_or_decision(
        self, env: Env, approval_id: str, review_call: Coroutine[Any, Any, ReviewInput | Deferred]
    ) -> ReviewInput | Deferred | Approval:
        """Wait mode: the approver's answer, or the approval's outcome if it is decided first (another process, the
        CLI, a channel callback) or expires. Only the asking is cancelled, never the recording of an answer: the
        review is recorded after this returns. Errors from either side propagate."""
        asking = asyncio.ensure_future(review_call)
        decided = asyncio.ensure_future(self.wait_for_decision(env, approval_id))
        try:
            await asyncio.wait({asking, decided}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in (asking, decided):
                task.cancel()
            # Retrieve both outcomes (no "never retrieved" warnings), then report the one that ended the wait.
            await asyncio.gather(asking, decided, return_exceptions=True)
        if asking.done() and not asking.cancelled():
            return asking.result()
        error = decided.exception() if decided.done() and not decided.cancelled() else None
        if error is not None:
            raise _WaitFailed(error)  # the wait's own error: rethrown unchanged by solicit
        return decided.result()

    async def _with_links(self, request: ApprovalRequest, ch: Links) -> ApprovalRequest:
        try:
            links = dict(await ch.links(request))
        except Exception as e:
            err = HitlError("hitl.channel_failed", f"Could not sign {cast('Channel', ch).name} links")
            err.__cause__ = e
            self._c.report(err)
            return request
        return request.model_copy(update={"links": links}) if links else request

    async def _record_deliveries(self, env: Env, approval: Approval, approver: str, deferred: Deferred) -> Approval:
        a = approval
        for _ in range(MAX_CAS_RETRIES):
            at = iso_timestamp(env.clock.now())
            added = tuple(Delivery(channel=d.channel, approver=approver, at=at, ref=d.ref) for d in deferred.deliveries)
            out = await self._c.io(
                env.store.update(
                    a.model_copy(update={"version": a.version + 1, "deliveries": (*a.deliveries, *added)}), a.version
                )
            )
            if not isinstance(out, Conflict):
                return out
            if out.current is None:
                return a
            a = out.current
        return a

    async def _deny_system(self, env: Env, approval: Approval, code: str, message: str) -> Approval:
        a: Approval | None = approval
        for _ in range(MAX_CAS_RETRIES):
            if a is None:
                break
            if a.status != "pending":
                return a
            nxt = a.model_copy(
                update={
                    "status": "denied",
                    "version": a.version + 1,
                    "decided_at": iso_timestamp(env.clock.now()),
                    "decided_by": "system",
                    "message": message,
                    "denied_code": code,
                }
            )
            out = await self._c.io(env.store.update(nxt, a.version))
            if not isinstance(out, Conflict):
                await self.finalize(env, out)
                return out
            a = out.current
        return a or approval

    async def wait_for_decision(self, env: Env, approval_id: str) -> Approval:
        lo, hi = (1.0, 5.0) if env.fake is not None else self._c.poll_ms
        delay = lo
        watcher: AsyncIterator[Approval] | None = (
            env.store.watch(approval_id) if isinstance(env.store, WatchableStore) else None
        )
        pending_next: asyncio.Future[Approval] | None = None
        last_pull = env.clock.now()
        with span("viewport.hitl.approval.wait", {"viewport.hitl.approval_id": approval_id}):
            try:
                while True:
                    # Subscribe before reading: a decision landing between the read and the wait still wakes us.
                    if watcher is not None and pending_next is None:
                        pending_next = asyncio.ensure_future(anext(watcher))
                        await asyncio.sleep(0)  # let the watcher register its listener
                    a = await self.load(env, approval_id)
                    if a is None:
                        raise StoreFailure(HitlError("hitl.not_found", f"approval {approval_id} disappeared"))
                    if not is_terminal(a.status) and env.clock.now() - last_pull >= self._c.status_every_ms:
                        last_pull = env.clock.now()
                        a = await self.pull_status(env, a)
                    if is_terminal(a.status):
                        return a
                    until_expiry = parse_iso(a.expires_at) - env.clock.now()
                    ms = max(1.0, min(delay, until_expiry + 1 if until_expiry > 0 else 1))
                    nap = asyncio.ensure_future(sleep_on(env.clock, ms))
                    waits: set[asyncio.Future[Any]] = {nap}
                    if pending_next is not None:
                        waits.add(pending_next)
                    try:
                        await asyncio.wait(waits, return_when=asyncio.FIRST_COMPLETED)
                    finally:
                        nap.cancel()  # also when this wait is cancelled: no timer outlives it
                    if pending_next is not None and pending_next.done():
                        if not pending_next.cancelled() and isinstance(pending_next.exception(), StopAsyncIteration):
                            watcher = None  # the watch ended: poll from here on
                        pending_next = None
                    delay = min(delay * 2, hi)
            finally:
                if pending_next is not None:
                    pending_next.cancel()
                    with contextlib.suppress(BaseException):
                        await pending_next
                if watcher is not None and hasattr(watcher, "aclose"):
                    with contextlib.suppress(BaseException):
                        await cast("Any", watcher).aclose()

    def decision_from_record(self, a: Approval) -> Decision:
        return Decision(
            effect=a.decision.effect,
            rules=a.decision.rules,
            reason=a.decision.reason or "",
            risk=a.decision.risk,
            requirements=a.requirements,
            policy_digest=a.decision.policy_digest,
            edits=a.edits,
            timeout_ms=max(0, round(parse_iso(a.expires_at) - parse_iso(a.requested_at))),
            on_timeout=a.on_timeout,
        )

    async def pull_status(self, env: Env, approval: Approval) -> Approval:
        """Status pull: ask each delivery's channel (when it has ``status``) for answers it holds, and
        apply them through ``respond`` (idempotent by review id). Failures are logged; nothing is assumed."""
        if env.fake is not None:
            return approval
        changed = False
        for d in approval.deliveries:
            ch = self._c.channel_named(d.channel)
            if not isinstance(ch, Statuses):
                continue
            query = StatusQuery(approval.id, approval.granted_digest or approval.action_digest, d)
            try:
                reviews = await ch.status(query)
            except Exception:
                self._c.logger.warning(
                    "status pull from %s failed (approval %s)", d.channel, approval.id, exc_info=True
                )
                continue
            for review in reviews:
                rid: object = getattr(review, "id", None)
                if not isinstance(rid, str) or not rid:
                    self._c.logger.warning("%s returned a review without an id; ignored", d.channel)
                    continue
                try:
                    out = await self._respond_in(env, approval.id, review, trusted=False, via="channel")
                except StoreFailure:
                    raise
                except Exception:
                    self._c.logger.warning("a review pulled from %s was invalid", d.channel, exc_info=True)
                    continue
                if out.status == "accepted":
                    changed = True
        if not changed:
            return approval
        latest = await self.load(env, approval.id)
        return latest if latest is not None else approval

    async def reopen(self, env: Env, approval: Approval, added: Sequence[Requirement]) -> Approval:
        """New requirements appeared at consume: back to pending until they are met."""
        a = approval
        for _ in range(MAX_CAS_RETRIES):
            nxt = a.model_copy(
                update={
                    "status": "pending",
                    "version": a.version + 1,
                    "requirements": (*a.requirements, *(r.model_copy(update={"satisfied": False}) for r in added)),
                    "decided_at": None,
                    "decided_by": None,
                    "use_by": None,
                    "expires_at": iso_timestamp(env.clock.now() + self._use_by_ms(a)),
                }
            )
            out = await self._c.io(env.store.update(nxt, a.version))
            if not isinstance(out, Conflict):
                return out
            if out.current is None:
                raise StoreFailure(HitlError("hitl.not_found", "approval disappeared"))
            a = out.current
        raise StoreFailure(HitlError("hitl.contention", "too much contention reopening the approval"))

    @staticmethod
    def approval_entry(kind: Literal["approval_requested", "approval_decided"], a: Approval) -> dict[str, Any]:
        act: dict[str, Any] = {"tool": a.action.tool, "args_digest": a.args_digest, "action_digest": a.action_digest}
        if a.action.call_id is not None:
            act["call_id"] = a.action.call_id
        if a.action.actor is not None:
            act["actor_id"] = a.action.actor.id
        entry: dict[str, Any] = {"kind": kind, "approval_id": a.id, "action": act}
        if a.tenant is not None:
            entry["tenant"] = a.tenant
        entry.update(
            policy_digest=a.decision.policy_digest,
            rules=list(a.decision.rules),
            effect=a.decision.effect,
            risk=a.decision.risk,
            status=a.status,
        )
        if a.decided_by:
            entry["decided_by"] = a.decided_by
        if a.granted_digest:
            entry["granted_digest"] = a.granted_digest
        return entry

    async def after_recording(self, approval_id: str) -> None:
        """Wait (briefly, in real time) for a respond in this process to finish writing its receipts."""
        loop = asyncio.get_running_loop()
        for fut in list(self._c.recording.get(approval_id, ())):
            if fut.get_loop() is loop and not fut.done():
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(asyncio.shield(fut), 5)

    async def remember_grants(self, env: Env, a: Approval) -> None:
        rules = {r.id: r for r in env.policy.rules}
        ungrantable = next(
            (
                q
                for q in a.requirements
                if any((rule := rules.get(rid)) is not None and not rule.grants for rid in requirement_rules(q))
            ),
            None,
        )
        for r in a.reviews:
            if r.answer != "approve" or r.remember is None:
                continue
            if ungrantable is not None:
                self._c.logger.warning(
                    "rule %s says grants: false; the approval is not remembered (approval %s)", ungrantable.rule, a.id
                )
                continue
            try:
                # A grant covers only what this reviewer's own review satisfied (never what others approved).
                assigned, _ = assign_reviews(
                    a,
                    ReviewContext(
                        now=env.clock.now(),
                        use_by_ms=0,
                        approvers=env.policy.approvers,
                        default_channel=self._c.default_channel_name(),
                        code_approvers=frozenset(self._c.approvers),
                        host_reviewed=self._host_reviewed(env),
                    ),
                )
                slot = assigned.get(r.id)
                own = () if slot is None else a.requirements if slot == -1 else (a.requirements[slot],)
                grant = grant_from(a, r.remember, self._c.ids.next("grt"), env.clock.now(), own)
                if grant is not None:
                    await env.store.put_grant(grant)
                else:
                    self._c.logger.warning(
                        "nothing to remember: no key for scope %s, or no quorum-1 requirement this review met "
                        "(approval %s)",
                        r.remember.scope,
                        a.id,
                    )
            except Exception:
                self._c.logger.warning("could not store a grant", exc_info=True)

    async def respond(
        self,
        approval_id: str,
        review: ReviewInput | Review | Mapping[str, Any],
        *,
        trusted: bool = False,
        via: DecidedVia | None = None,
        for_approver: str | None = None,
    ) -> RespondResult:
        return await self._respond_in(
            self._c.env(), approval_id, review, trusted=trusted, via=via, for_approver=for_approver
        )

    async def _respond_in(
        self,
        env: Env,
        approval_id: str,
        raw: ReviewInput | Review | Mapping[str, Any],
        *,
        trusted: bool,
        via: DecidedVia | None,
        for_approver: str | None = None,
    ) -> RespondResult:
        try:
            given = ReviewInput.model_validate(raw.model_dump() if isinstance(raw, Review | ReviewInput) else raw)
        except Exception as e:
            raise HitlError("hitl.review_invalid", "a review needs answer: approve, deny or escalate") from e
        if not given.by:
            raise HitlError(
                "hitl.review_invalid", 'a review needs `by`, the identity of who answered (e.g. "slack:U01ABC")'
            )
        review_id = given.id or self._c.ids.next("rev")
        for _ in range(MAX_CAS_RETRIES):
            a = await self.load(env, approval_id)
            if a is None:
                return RespondResult("not_found")
            # Membership, edits and re-evaluation use the policy of the approval's own tenant.
            if self._c.policy is None and not (env.resolved and env.tenant == a.tenant):
                try:
                    env = await self._c.env_for(a.tenant)
                except PolicyUnavailable as e:
                    err = self._c.policy_unavailable(e)
                    return RespondResult("rejected", a, code=err.code, message=err.message)
            fields = given.model_dump()
            fields.update(id=review_id, by=given.by, digest=given.digest or a.target_digest)
            if via is not None:
                fields["decided_via"] = via
            elif trusted:
                fields["decided_via"] = "resume_payload"
            if for_approver is not None:
                fields["for_approver"] = for_approver
            review = Review.model_validate(fields)
            edit: EditCheck | None = None
            if review.answer == "approve" and review.edited_args is not None and a.redacted is True and not a.edits:
                await self._c.receipt(env, self._response_entry(a, review, "hitl.edits_redacted"), required=False)
                return RespondResult(
                    "rejected",
                    a,
                    code="hitl.edits_redacted",
                    message="Edits are refused: the approver saw redacted args (a rule allows it with edits: redacted)",
                )
            # An edit still holding a redaction marker would run the marker as the secret's value: refused, the
            # approval stays pending (approve without editing, or deny).
            # Order as in TS: edits_redacted first, then this (only when edits are allowed; otherwise the lifecycle
            # answers edits_not_allowed).
            if (
                review.answer == "approve"
                and review.edited_args is not None
                and a.edits
                and contains_marker(review.edited_args)
            ):
                await self._c.receipt(
                    env, self._response_entry(a, review, "hitl.edit_touches_redacted"), required=False
                )
                return RespondResult("rejected", a, code="hitl.edit_touches_redacted", message=EDIT_TOUCHES_REDACTED)
            if review.answer == "approve" and review.edited_args is not None and a.edits:
                try:
                    f = freeze_args(review.edited_args)
                    edited = a.action.model_copy(update={"args": f.args})
                    digest = action_digest(edited, f.digest, a.bound_paths, a.nonce)
                    d = self._evaluation.evaluate_with(
                        env,
                        edited,
                        await self._evaluation.facts(env, edited, Frozen(edited, f, digest, a.nonce, a.bound_paths)),
                    )
                    edit = EditCheck(
                        args=f.args, digest=digest, effect=d.effect, requirements=d.requirements, reason=d.reason
                    )
                except ViewportError as e:
                    return RespondResult(
                        "rejected", a, code="hitl.invalid_args", message=f"Edited args are not valid JSON: {e.message}"
                    )
            actor_id = a.action.actor.id if a.action.actor is not None else None
            try:
                reviewer_identity = await self._identity(env, review.by)
                actor_identity = await self._identity(env, actor_id) if actor_id is not None else None
            except IdentityUnavailable as e:
                # Who answered cannot be established, so self-approval and membership cannot be checked: reject.
                await self._c.receipt(env, self._response_entry(a, review, "hitl.identity_unavailable"), required=False)
                return RespondResult("rejected", a, code="hitl.identity_unavailable", message=str(e))
            host_reviewed = self._host_reviewed(env)
            ctx = ReviewContext(
                now=env.clock.now(),
                use_by_ms=self._use_by_ms(a),
                approvers=env.policy.approvers,
                default_channel=(ch.name if (ch := self._c.default_channel_obj()) is not None else None),
                code_approvers=frozenset(self._c.approvers),
                reviewer_identity=reviewer_identity,
                actor_identity=actor_identity,
                trusted=trusted,
                edit=edit,
                host_reviewed=host_reviewed,
            )
            outcome = apply_review(a, review, ctx)
            # The host reviewer is asked only after HITL's own checks (digest, expiry, self-approval, declared
            # membership) passed with every host-governed approver provisionally eligible.
            if host_reviewed and not trusted:
                names = [n for n in dict.fromkeys(r.approver for r in a.requirements) if n in host_reviewed]
                pre = apply_review(a, review, replace(ctx, eligibility=dict.fromkeys(names, True)))
                if pre.kind == "accepted":
                    answers = {n: await self._ask_reviewer(env, n, review.by, a) for n in names}
                    outcome = apply_review(a, review, replace(ctx, eligibility=answers))
                else:
                    outcome = pre
            if outcome.kind == "duplicate":
                return RespondResult("duplicate", outcome.approval)
            if outcome.kind == "conflict":
                return RespondResult("conflict", outcome.approval, code=outcome.code, message=outcome.message)
            if outcome.kind == "rejected":
                await self._c.receipt(env, self._response_entry(a, review, outcome.code), required=False)
                return RespondResult("rejected", outcome.approval, code=outcome.code, message=outcome.message)
            # A consume in this process that sees the new status lets these receipts land first, so the chain reads
            # approval_response, approval_decided, then the consume.
            recording: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            self._c.recording.setdefault(approval_id, []).append(recording)
            try:
                out = await self._c.io(env.store.update(outcome.approval, a.version))
                if isinstance(out, Conflict):
                    continue
                await self._c.receipt(env, self._response_entry(out, review), required=False)
                if outcome.decided:
                    await self.finalize(env, out)
            finally:
                recording.set_result(None)
                pending = self._c.recording.get(approval_id, [])
                if recording in pending:
                    pending.remove(recording)
                if not pending:
                    self._c.recording.pop(approval_id, None)
            return RespondResult("accepted", out, decided=outcome.decided)
        latest = await self.load(env, approval_id)
        if latest is None:
            return RespondResult("not_found")
        return RespondResult(
            "conflict", latest, code="hitl.contention", message="Too many concurrent answers; try again"
        )

    @staticmethod
    def _response_entry(a: Approval, r: Review, code: str | None = None) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "kind": "approval_response",
            "approval_id": a.id,
            **({"tenant": a.tenant} if a.tenant is not None else {}),
            "review_id": r.id,
            "answer": r.answer,
            "by": r.by,
        }
        if r.decided_via:
            entry["decided_via"] = r.decided_via
        entry["digest"] = r.digest
        if r.edited_args is not None:
            entry["edited"] = True
        if code:
            entry["code"] = code
        else:
            entry["status"] = a.status
        return entry

    def _host_reviewed(self, env: Env) -> frozenset[str]:
        if self._c.reviewer is None:
            return frozenset()
        return frozenset(a.name for a in env.policy.approvers.values() if a.permission is not None or bool(a.members))

    async def _ask_reviewer(self, env: Env, name: str, identity: str, approval: Approval) -> bool:
        """The host reviewer's yes; an error, timeout or anything but ``True`` is a no."""
        reviewer = self._c.reviewer
        if reviewer is None:
            return False
        spec = env.policy.approvers.get(name)
        ref = ApproverRef(
            name=name,
            permission=spec.permission if spec is not None else None,
            members=spec.members if spec is not None else None,
        )
        try:
            v = await within(env.clock, self._c.reviewer_timeout_ms, maybe_await(reviewer(ref, identity, approval)))
        except ClockTimeout:
            self._c.logger.warning("the reviewer timed out; the review is rejected (approver %s)", name)
            return False
        except Exception as e:
            # One line at the default level; the traceback only at debug.
            self._c.logger.warning(
                "the reviewer raised; the review is rejected (approver %s, error %s)", name, error_type_of(e)
            )
            self._c.logger.debug("reviewer traceback (approver %s)", name, exc_info=True)
            return False
        return v is True

    async def _identity(self, env: Env, principal: str) -> str:
        """The canonical person behind a principal. Without a resolver, raw ids are compared (best effort). A resolver
        function that raises, returns anything but a non-empty string, or exceeds ``identities_timeout_ms`` fails the
        review: it never falls back to raw ids. A mapping without an entry for the principal means the raw id."""
        r = self._c.identities
        if r is None:
            return principal
        if isinstance(r, Mapping):
            table = cast("Mapping[str, str]", r)  # type: ignore[redundant-cast]
            v: object = table.get(principal)
            return v if isinstance(v, str) and v else principal
        try:
            work: Awaitable[object] = (
                cast("Awaitable[object]", r(principal))
                if inspect.iscoroutinefunction(r)
                else asyncio.to_thread(r, principal)
            )
            v = await maybe_await(await within(env.clock, self._c.identities_timeout_ms, work))
        except ClockTimeout as e:
            raise IdentityUnavailable("The identities resolver timed out") from e
        except Exception as e:
            self._c.logger.warning("the identities resolver raised; the review is rejected (%s)", error_type_of(e))
            raise IdentityUnavailable("The identities resolver failed") from e
        if not isinstance(v, str) or not v:
            raise IdentityUnavailable("The identities resolver returned no identity")
        return v

    async def cancel(self, approval_id: str, reason: str, *, by: str = "system") -> Approval:
        env = self._c.env()
        for _ in range(MAX_CAS_RETRIES):
            a = await self._load_or_raise(env, approval_id)
            nxt = cancel_transition(a, reason, env.clock.now(), by)
            if nxt is None:
                return a
            out = await self._c.public_io(env.store.update(nxt, a.version))
            if isinstance(out, Conflict):
                continue
            await self.finalize(env, out)
            return out
        raise HitlError("hitl.contention", "Could not cancel under contention; try again")

    async def _load_or_raise(self, env: Env, approval_id: str) -> Approval:
        try:
            a = await self.load(env, approval_id)
        except StoreFailure as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e.__cause__
        if a is None:
            raise HitlError("hitl.not_found", f"No approval {approval_id}")
        return a

    async def get(self, approval_id: str) -> Approval | None:
        try:
            return await self.load(self._c.env(), approval_id)
        except StoreFailure as e:
            raise HitlError("hitl.store_unavailable", "The approval store is unavailable") from e.__cause__

    async def pending(
        self, *, tenant: TenantSelector = ANY_TENANT, tool: str | None = None, limit: int = 50
    ) -> AsyncIterator[Approval]:
        env = self._c.env()
        cursor: str | None = None
        while True:
            page = await env.store.list(status="pending", tenant=tenant, tool=tool, limit=limit, cursor=cursor)
            for a in page.items:
                fresh = await self.get(a.id)
                if fresh is not None and fresh.status == "pending":
                    yield fresh
            cursor = page.next
            if cursor is None:
                return

    async def dispatch(self, channel: Channel, request: InboundRequest) -> InboundResponse:
        if not isinstance(channel, Receives):
            return json_response(404, {"error": "not_found"})
        receiver = channel.receiver()
        try:
            env = self._c.env()
            status_path = re.fullmatch(r"/approvals/([^/]+)", request.path)
            if request.method == "GET" and status_path is not None:
                return await self._status_read(channel, receiver, request, unquote(status_path.group(1)), env)
            verified = await receiver.verify(request, env.clock.now())
            if isinstance(verified, Rejected):
                self._c.logger.warning("rejected a %s callback: %s (%s)", channel.name, verified.code, verified.reason)
                return json_response(verified.status, {"error": verified.code})
            parsed = await receiver.parse(verified)
            if isinstance(parsed, InboundResponse):
                return parsed
            assert isinstance(parsed, InboundReview)  # noqa: S101 - receiver contract
            result = await self._respond_in(
                env, parsed.approval_id, parsed.review, trusted=False, via="channel", for_approver=parsed.approver
            )
            if isinstance(receiver, Replies):
                return await receiver.reply(result, verified)
            body: dict[str, Any] = {"status": result.status}
            if result.approval is not None:
                body["approval_status"] = result.approval.status
            if result.code is not None:
                body["code"] = result.code
            if result.code == "hitl.edit_touches_redacted":
                body["message"] = result.message
                return json_response(422, body)  # the sender must change the answer, not retry it
            return json_response(404 if result.status == "not_found" else 200, body)
        except HitlError as e:
            if e.code == "hitl.review_invalid":
                return json_response(400, {"error": e.code})
            self._c.report(e)
            return json_response(500, {"error": "internal"})
        except Exception as e:
            err = HitlError("hitl.webhook_failed", "A channel callback failed")
            err.__cause__ = e
            self._c.report(err)
            return json_response(500, {"error": "internal"})

    async def _status_read(
        self, channel: Channel, receiver: object, request: InboundRequest, approval_id: str, env: Env
    ) -> InboundResponse:
        """``GET <channel>/approvals/<id>``: authenticated, and only approvals this channel was asked
        about; the document carries lifecycle fields, never args."""
        if not isinstance(receiver, VerifiesStatus):
            return json_response(404, {"error": "not_found"})
        verified = await receiver.verify_status(request, approval_id, env.clock.now())
        if isinstance(verified, Rejected):
            self._c.logger.warning("rejected a %s status read: %s (%s)", channel.name, verified.code, verified.reason)
            return json_response(verified.status, {"error": verified.code})
        a = await self.get(approval_id)
        if a is None or not any(d.channel == channel.name for d in a.deliveries):
            return json_response(404, {"error": "not_found"})
        doc = status_doc(a)
        if isinstance(receiver, StatusReplies):
            return await receiver.status_reply(doc, verified)
        return json_response(200, {"type": "approval.status", "data": doc})

    async def finalize(self, env: Env, a: Approval) -> None:
        """After every terminal transition: receipt, grants, hooks, channel updates. Hooks never change outcomes."""
        if not is_terminal(a.status):
            return
        await self._c.receipt(env, self.approval_entry("approval_decided", a), required=False)
        if a.status == "approved":
            await self.remember_grants(env, a)
        for hook in list(self._c.decided_hooks):
            try:
                await maybe_await(hook(a))
            except Exception as e:
                self._c.logger.warning("an on_decided hook raised; retrying (approval %s)", a.id, exc_info=True)
                self._c.track(self._c.retry_hook(env, hook, a, e))
        if env.fake is not None:
            return
        by_channel: dict[str, list[Delivery]] = {}
        for d in a.deliveries:
            by_channel.setdefault(d.channel, []).append(d)
        for name, deliveries in by_channel.items():
            ch = self._c.channel_named(name)
            if not isinstance(ch, Updates):
                continue
            try:
                await ch.update(a, deliveries)
            except Exception as e:
                err = HitlError("hitl.channel_failed", f"Could not update the {name} message")
                err.__cause__ = e
                self._c.report(err)
