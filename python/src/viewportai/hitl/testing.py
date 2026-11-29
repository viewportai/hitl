"""``viewportai.hitl.testing``: fakes that keep the real policy engine and lifecycle and replace only the humans, the
store and the clock. A test that passes means the policy really decides that way::

    def test_large_refund_needs_finance(approvals):      # the pytest fixture
        approvals.answer("approve")
        issue_refund("A-1002", 900)                       # the real, production-decorated function
        assert approvals.asked("issue_refund", args={"amount": {"gt": 50}})

Outside pytest: ``with hitl.testing.fake_approvals(answer="deny") as approvals:`` (or ``async with``).
"""

from __future__ import annotations

import asyncio
import inspect
import json
import math
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from itertools import count
from typing import TYPE_CHECKING, Any, Literal, Self, TypeAlias, cast
from urllib.parse import quote, urlencode

from viewportai.core import MatchResult, iso_timestamp, match, new_id, parse_duration
from viewportai.core.testing import FakeClock, SequentialIds

from ._conflict import Conflict
from ._errors import HitlError
from ._gate import Gate
from ._scope import CURRENT_FAKE, FakeRecord
from ._types import Action, Approval, Execution, Grant, HeldReservation, ReviewInput
from .approvers import ApproverContext, Deferred
from .channel import InboundRequest
from .crypto import sign_slack, standard_webhook_headers, status_request_payload
from .policy import Decision, Facts, Policy, PolicyInput
from .receipts import seal
from .store import GrantQuery, HistoryEntry, HitlStore, MemoryStore

if TYPE_CHECKING:
    from contextvars import Token
    from datetime import datetime

    from .approval import ApprovalRequest

Word: TypeAlias = Literal["approve", "deny", "timeout"]
ScriptedAnswer: TypeAlias = (
    "Word | ReviewInput | Callable[[ApprovalRequest], Word | ReviewInput | Awaitable[Word | ReviewInput]]"
)
"""One scripted answer: a word, a review, or a function of the request."""
AnswerScript: TypeAlias = (
    "ScriptedAnswer | Sequence[ScriptedAnswer] | Mapping[str, ScriptedAnswer | Sequence[ScriptedAnswer]]"
)
"""A single answer, a sequence consumed in order, or answers by tool name."""

_GLOB = frozenset("*?[")


class FakeApprovals:
    """Records gated actions inside a fake scope and answers asks from a script. A sync and async context manager."""

    def __init__(
        self, *, answer: AnswerScript = "approve", strict: bool = False, now: float | str | datetime | None = None
    ) -> None:
        self.clock = FakeClock(now) if now is not None else FakeClock()
        self.store: HitlStore = MemoryStore()
        self.requests: list[ApprovalRequest] = []
        """Every request an approver was asked to answer."""
        self.decisions: list[FakeRecord] = []
        """Every gated action's outcome, in order."""
        self.unexpected: list[str] = []
        """Asks the script did not expect (strict mode)."""
        self._strict = strict
        self._script: AnswerScript = answer
        self._queues: dict[str, list[ScriptedAnswer]] = {}
        self._token: Token[Any] | None = None

    # ---------------------------------------------------------------- scripting

    def answer(self, script: AnswerScript) -> Self:
        """Replace the script: ``approvals.answer("deny")``, a list, a mapping by tool, or a function."""
        self._script = script
        self._queues.clear()
        return self

    def _next(self, tool: str) -> ScriptedAnswer | None:
        s = self._script
        if isinstance(s, str | ReviewInput) or callable(s):
            return cast("ScriptedAnswer", s)  # type: ignore[redundant-cast]
        if isinstance(s, Mapping):
            entry = cast("Mapping[str, Any]", s).get(tool)
            key = tool
        else:
            entry = s
            key = "*"
        if entry is None:
            return None
        if isinstance(entry, str | ReviewInput) or callable(entry):
            return cast("ScriptedAnswer", entry)
        queue = self._queues.setdefault(key, list(cast("Sequence[ScriptedAnswer]", entry)))
        return queue.pop(0) if queue else None

    async def answer_request(self, request: ApprovalRequest, ctx: ApproverContext) -> ReviewInput | Deferred:
        """The fake scope's approver: answer one requirement from the script."""
        self.requests.append(request)
        a = self._next(request.tool)
        if a is None:
            if self._strict:
                self.unexpected.append(f"unexpected ask for {request.tool} ({request.approval_id})")
            a = "deny" if self._strict else "approve"
        resolved: object = a
        if callable(a) and not isinstance(a, ReviewInput):
            resolved = a(request)
            if inspect.isawaitable(resolved):
                resolved = await resolved
        if resolved == "timeout":
            from ._time import parse_iso

            self.clock.set(parse_iso(ctx.approval.expires_at) + 1)
            return Deferred()
        review = (
            ReviewInput(answer=cast("Literal['approve', 'deny']", resolved)) if isinstance(resolved, str) else resolved
        )
        if not isinstance(review, ReviewInput):
            raise TypeError(f"a scripted answer must be approve, deny, timeout or a review, got {resolved!r}")
        return review.model_copy(
            update={"by": review.by or "fake:approvals", "digest": review.digest or request.digest}
        )

    def record(self, record: FakeRecord) -> None:
        self.decisions.append(record)

    # ---------------------------------------------------------------- reading

    @property
    def last(self) -> FakeRecord | None:
        """The most recent gated action."""
        return self.decisions[-1] if self.decisions else None

    @property
    def items(self) -> list[FakeRecord]:
        """Records that needed an approval."""
        return [d for d in self.decisions if d.asked]

    def _find(self, rows: Sequence[FakeRecord], tool: str | None, args: object, rules: object) -> MatchResult:
        data = [{"tool": r.tool, "args": r.args, "status": r.status, "rules": list(r.rules)} for r in rows]
        want: dict[str, object] = {}
        if tool is not None:
            want["tool"] = {"glob": tool} if _GLOB & set(tool) else tool
        if args is not None:
            want["args"] = args
        if rules is not None:
            want["rules"] = rules
        return match({"contains": want or {"exists": True}}, data)

    def asked(self, tool: str | None = None, *, args: object = None, rules: object = None) -> MatchResult:
        """Was an approval asked (for this tool, with args matching)? A core MatchResult: truthy when it passes, with
        a readable repr listing what was recorded when it fails."""
        return self._find([d for d in self.decisions if d.asked], tool, args, rules)

    def allowed(self, tool: str | None = None, *, args: object = None, rules: object = None) -> MatchResult:
        """Was it allowed by policy without asking?"""
        return self._find([d for d in self.decisions if d.status == "allowed"], tool, args, rules)

    def denied(self, tool: str | None = None, *, args: object = None, rules: object = None) -> MatchResult:
        """Was it refused (denied, expired or cancelled)?"""
        return self._find(
            [d for d in self.decisions if d.status in ("denied", "expired", "cancelled")], tool, args, rules
        )

    def advance(self, duration: str | float) -> Self:
        """Advance the fake clock: ``approvals.advance("4h")``."""
        self.clock.advance(parse_duration(duration) if isinstance(duration, str) else duration)
        return self

    def check(self) -> None:
        """Raise ``AssertionError`` when strict mode saw asks the script did not expect."""
        if self.unexpected:
            raise AssertionError(f"fake_approvals (strict): {'; '.join(self.unexpected)}")

    # ---------------------------------------------------------------- scope

    def __enter__(self) -> Self:
        self._token = CURRENT_FAKE.set(self)
        return self

    def __exit__(self, *exc: object) -> None:
        if self._token is not None:
            CURRENT_FAKE.reset(self._token)
            self._token = None
        if exc[0] is None:
            self.check()

    async def __aenter__(self) -> Self:
        return self.__enter__()

    async def __aexit__(self, *exc: object) -> None:
        self.__exit__(*exc)

    def __repr__(self) -> str:
        return f"FakeApprovals(decisions={len(self.decisions)}, asked={len(self.items)}, now={self.clock!r})"


def fake_approvals(
    *, answer: AnswerScript = "approve", strict: bool = False, now: float | str | datetime | None = None
) -> FakeApprovals:
    """A context-local fake scope: every Gate keeps its own policy but answers through the script, a memory store and
    a FakeClock. ``with fake_approvals(answer="deny") as approvals: ...`` (or ``async with``)."""
    return FakeApprovals(answer=answer, strict=strict, now=now)


class FakeGate(Gate):
    """A gate pinned to its own fake scope, for code that builds gates per test. ``gate.approvals`` records."""

    approvals: FakeApprovals


def fake_gate(
    policy: PolicyInput | None = None,
    /,
    *,
    answer: AnswerScript = "approve",
    strict: bool = False,
    now: float | str | datetime | None = None,
    **options: Any,  # noqa: ANN401 - Gate options
) -> FakeGate:
    """``fake_gate({"issue_refund": "ask"}, answer="deny")``."""
    approvals = FakeApprovals(answer=answer, strict=strict, now=now)
    gate = FakeGate(policy, store=approvals.store, clock=approvals.clock, _fake=approvals, **options)
    gate.approvals = approvals
    return gate


def decide(
    policy: PolicyInput, action: Action | Mapping[str, Any], facts: Facts | Mapping[str, Any] | None = None
) -> Decision:
    """Policy only: the pure decision for an action, with optional facts."""
    return Policy.resolve(policy).evaluate(action, facts)


# ---------------------------------------------------------------- request builders


def slack_request(
    *,
    signing_secret: str,
    approval_id: str,
    digest: str,
    answer: Literal["approve", "deny"] = "approve",
    user_id: str = "U0TEST",
    now: float | None = None,
    path: str = "/hitl/slack",
    action_ts: str | None = None,
    response_url: str | None = None,
    approver: str | None = "default",
) -> InboundRequest:
    """A correctly signed Slack ``block_actions`` request for testing a mounted ``gate.webhooks()``::

    await gate.webhooks().dispatch(slack_request(signing_secret=..., approval_id=a.id, digest=a.action_digest))

    ``approver`` is the approver the card was sent for, bound into the button (default ``default``); ``None`` leaves it
    out, as on a card from before approver binding.
    """
    at = now if now is not None else time.time() * 1000
    payload: dict[str, Any] = {
        "type": "block_actions",
        "user": {"id": user_id},
        "actions": [
            {
                "action_id": "viewport_hitl_approve" if answer == "approve" else "viewport_hitl_deny",
                "value": json.dumps(
                    {"a": approval_id, "d": digest, "x": answer, **({"p": approver} if approver is not None else {})},
                    separators=(",", ":"),
                ),
                "action_ts": action_ts or str(at / 1000),
            }
        ],
    }
    if response_url:
        payload["response_url"] = response_url
    body = urlencode({"payload": json.dumps(payload, separators=(",", ":"))})
    ts = math.floor(at / 1000)
    return InboundRequest(
        method="POST",
        path=path,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "x-slack-request-timestamp": str(ts),
            "x-slack-signature": sign_slack(signing_secret, ts, body),
        },
        body=body,
    )


_msg = count(1)


def webhook_request(
    *,
    secret: str,
    body: object,
    id: str | None = None,
    now: float | None = None,
    path: str = "/hitl/webhook",
) -> InboundRequest:
    """A Standard Webhooks signed request (review replies to ``gate.webhooks()``)."""
    text = body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))
    at = now if now is not None else time.time() * 1000
    headers = standard_webhook_headers(secret, id or f"msg_test_{next(_msg)}", math.floor(at / 1000), text)
    return InboundRequest(method="POST", path=path, headers={"content-type": "application/json", **headers}, body=text)


def status_request(
    *,
    secret: str,
    approval_id: str,
    id: str | None = None,
    now: float | None = None,
    path: str = "/hitl/webhook",
) -> InboundRequest:
    """A signed status read, ``GET <path>/approvals/<id>``, for ``gate.webhooks()`` with a ``webhook``
    channel. ``secret`` is the channel's inbound secret."""
    at = now if now is not None else time.time() * 1000
    headers = standard_webhook_headers(
        secret, id or f"msg_test_{next(_msg)}", math.floor(at / 1000), status_request_payload(approval_id)
    )
    return InboundRequest(
        method="GET", path=f"{path}/approvals/{quote(approval_id, safe='')}", headers=headers, body=""
    )


# ---------------------------------------------------------------- store contract

T0 = 1795600800000.0  # 2026-11-25T10:00:00.000Z, written out so the suite is deterministic
_seq = count(1)


def sample_approval(**over: Any) -> Approval:  # noqa: ANN401 - any record field
    """A minimal valid approval record for store tests."""
    n = next(_seq)
    aid = over.pop("id", f"apr_contract_{time.time_ns():x}_{n}")
    data: dict[str, Any] = {
        "id": aid,
        "idempotency_key": f"key:{aid}",
        "status": "pending",
        "version": 1,
        "tenant": None,
        "action": {"tool": "issue_refund", "args": {"amount": 900}},
        "args_digest": "sha256:" + "a" * 64,
        "action_digest": "sha256:" + "b" * 64,
        "decision": {
            "effect": "ask",
            "rules": ["large"],
            "reason": "big",
            "risk": 0,
            "policy_digest": "sha256:" + "c" * 64,
        },
        "requirements": [{"rule": "large", "approver": "default", "quorum": 1, "satisfied": False}],
        "requested_at": iso_timestamp(T0 + n),
        "expires_at": iso_timestamp(T0 + 3_600_000),
        **over,
    }
    return Approval.model_validate(data)


async def store_contract(
    make_store: Callable[[], HitlStore | Awaitable[HitlStore]],
    *,
    writers: int = 25,
    cleanup: Callable[[HitlStore], object] | None = None,
) -> None:
    """The public conformance suite for stores: idempotent creation, CAS races with many concurrent
    writers, listing and expiry queries, limit reservations under contention, grants, receipt head conflicts and
    (when supported) ``watch``. Raises ``AssertionError`` naming the failed check::

        async def test_my_store():
            await hitl.testing.store_contract(lambda: MyStore(...))
    """

    async def make() -> HitlStore:
        s = make_store()
        return await s if inspect.isawaitable(s) else s

    for name, check in _CHECKS:
        store = await make()
        try:
            await check(store, writers)
        except AssertionError as e:
            raise AssertionError(f"store contract: {name}: {e}") from e
        finally:
            if cleanup is not None:
                out = cleanup(store)
                if inspect.isawaitable(out):
                    await out
            await store.close()


async def _creates_idempotently(store: HitlStore, writers: int) -> None:
    a = sample_approval(extra_field={"kept": True})
    first = await store.create_or_get(a)
    assert first.created, "first create_or_get must create"
    second = await store.create_or_get(sample_approval(idempotency_key=a.idempotency_key))
    assert not second.created and second.approval.id == a.id, "same key must return the first approval"
    got = await store.get(a.id)
    assert got is not None and got.extra("extra_field") == {"kept": True}, "unknown fields must survive"
    found = await store.find_by_key(a.idempotency_key)
    assert found is not None and found.id == a.id
    assert await store.get("apr_missing") is None
    assert await store.find_by_key("missing") is None


async def _finds_by_key_prefix(store: HitlStore, writers: int) -> None:
    find = getattr(store, "find_by_key_prefix", None)
    if find is None:
        return  # optional: a store without it refuses edited args at redeem
    base = f"x:s_%:c\u00e9{time.time_ns()}:"
    mine = [
        (
            await store.create_or_get(
                sample_approval(idempotency_key=f"{base}sha256:{i}", requested_at=f"2026-01-0{i + 1}T00:00:00.000Z")
            )
        ).approval
        for i in range(3)
    ]
    await store.create_or_get(sample_approval(idempotency_key=base[:-1] + "0:sha256:other"))
    await store.create_or_get(sample_approval(idempotency_key=base.replace("_%", "ab") + "sha256:like"))
    found = cast("list[Approval]", await find(base, 16))
    assert [a.id for a in found] == [a.id for a in reversed(mine)], "prefix lookup: only this prefix, newest first"
    assert len(cast("list[Approval]", await find(base, 2))) == 2, "prefix lookup honors the limit"


async def _takeover(store: HitlStore, writers: int) -> None:
    take = getattr(store, "takeover_execution", None)
    if take is None:
        return  # optional: without it a derived key is never taken over (fail closed)
    key = f"take:{time.time_ns()}"
    await store.put_execution(
        Execution.model_validate(
            {
                "key": key,
                "approval_id": None,
                "action_digest": "sha256:x",
                "reservations": [],
                "status": "consumed",
                "consumed_at": iso_timestamp(T0),
                "owner": "own_a",
                "lease_until": 10,
                "reentrant": False,
                "decision": {"effect": "allow", "rules": [], "risk": 0, "policy_digest": "sha256:p"},
                "action": {"tool": "t", "args_digest": "sha256:a"},
            }
        )
    )
    wins = await asyncio.gather(
        *(take(key, "own_a", f"own_{i}", 60_000, now=0, expired=False) for i in range(min(writers, 10)))
    )
    assert len([w for w in wins if w is not None]) == 1, "exactly one takeover wins the compare-and-set"
    assert await take(key, "own_a", "own_z", 1, now=0, expired=False) is None
    holder = (await store.get_execution(key) or cast("Any", None)).owner
    # A live lease is never taken over (memory and SQLite judge by the given now; Postgres by its own clock).
    assert await take(key, holder, "own_late", 1, now=0, expired=True) is None, "a live lease is never taken over"
    now = await store.get_execution(key)
    assert now is not None and isinstance(now.lease_until, float | int)
    await store.settle_execution(key, ok=True, settled_at=iso_timestamp(T0))
    assert await take(key, now.owner, "own_y", 1, now=0, expired=False) is None, "a settled execution is never taken"


async def _one_create_under_race(store: HitlStore, writers: int) -> None:
    key = f"race:{time.time_ns()}"
    results = await asyncio.gather(*(store.create_or_get(sample_approval(idempotency_key=key)) for _ in range(writers)))
    assert sum(r.created for r in results) == 1, "exactly one concurrent create_or_get creates"
    assert len({r.approval.id for r in results}) == 1


async def _cas(store: HitlStore, writers: int) -> None:
    a = (await store.create_or_get(sample_approval())).approval
    ok = await store.update(a.model_copy(update={"version": 2, "status": "approved"}), 1)
    assert not isinstance(ok, Conflict), "a fresh CAS must win"
    stale = await store.update(a.model_copy(update={"version": 2, "status": "denied"}), 1)
    assert isinstance(stale, Conflict) and stale.current is not None and stale.current.status == "approved"
    assert isinstance(await store.update(a.model_copy(update={"version": 2}), 2), Conflict), "version must grow"
    missing = await store.update(a.model_copy(update={"id": "apr_none", "version": 2}), 1)
    assert isinstance(missing, Conflict) and missing.current is None


async def _one_cas_winner(store: HitlStore, writers: int) -> None:
    a = (await store.create_or_get(sample_approval())).approval
    results = await asyncio.gather(
        *(
            store.update(
                a.model_copy(update={"version": 2, "status": "approved" if i % 2 else "denied", "decided_by": f"w{i}"}),
                1,
            )
            for i in range(writers)
        )
    )
    winners = [r for r in results if not isinstance(r, Conflict)]
    assert len(winners) == 1, f"exactly one of {writers} concurrent writers wins, got {len(winners)}"
    got = await store.get(a.id)
    assert got is not None and got.decided_by == winners[0].decided_by


async def _lists_and_expiry(store: HitlStore, writers: int) -> None:
    tool = f"tool_{time.time_ns()}"
    made = [(await store.create_or_get(sample_approval(action={"tool": tool, "args": {}}))).approval for _ in range(5)]
    p1 = await store.list(tool=tool, limit=2)
    assert [x.id for x in p1.items] == [made[4].id, made[3].id] and p1.next is not None, "newest first"
    p2 = await store.list(tool=tool, limit=2, cursor=p1.next)
    assert [x.id for x in p2.items] == [made[2].id, made[1].id]
    p3 = await store.list(tool=tool, limit=2, cursor=p2.next)
    assert [x.id for x in p3.items] == [made[0].id] and p3.next is None
    await store.update(made[0].model_copy(update={"version": 2, "status": "approved"}), 1)
    assert len((await store.list(tool=tool, status="pending")).items) == 4
    assert len((await store.list(tool=tool, tenant="acme")).items) == 0
    due = await store.due_for_expiry(iso_timestamp(T0 + 3_600_000), 1000)
    assert any(d.id == made[1].id for d in due) and all(d.id != made[0].id for d in due)
    assert await store.due_for_expiry(iso_timestamp(T0), 1000) == []


async def _held(store: HitlStore, writers: int) -> None:
    key = f"held:{time.time_ns()}"
    day = 86_400_000
    a = await store.reserve(key=key, amount=1, max=5, window_ms=day, ttl_ms=1000, now=T0)
    b = await store.reserve(key=key, amount=1, max=5, window_ms=day, ttl_ms=1000, now=T0)
    assert a.ok and b.ok and a.id is not None and b.id is not None
    hold = getattr(store, "hold", None)
    if hold is not None:
        await hold(a.id)
    later = T0 + 60_000
    # b expired (and a reserve cleans expired rows); a is held.
    await store.reserve(key=key, amount=0, max=5, window_ms=day, ttl_ms=1000, now=later)
    assert await store.usage(key, day, later) == (1 if hold else 0), "a held reservation outlives its TTL"
    held = HeldReservation(id=b.id, key=key, amount=1, at=T0)
    await store.commit(b.id, later, held)
    await store.commit(b.id, later, held)
    assert await store.usage(key, day, later) == (2 if hold else 1), "commit with held upserts a cleaned row, once"


async def _limits(store: HitlStore, writers: int) -> None:
    key = f"limit:{time.time_ns()}"
    hour = 3_600_000
    results = await asyncio.gather(
        *(store.reserve(key=key, amount=1, max=10, window_ms=hour, ttl_ms=60_000, now=T0) for _ in range(writers))
    )
    ok = [r for r in results if r.ok]
    assert len(ok) == min(10, writers), f"reservations must not overspend: {len(ok)}"
    assert await store.usage(key, hour, T0) == min(10, writers)
    first, second = ok[0], ok[1]
    await store.release(cast("str", second.id))
    assert await store.usage(key, hour, T0) == min(10, writers) - 1
    await store.commit(cast("str", first.id), T0)
    assert await store.usage(key, hour, T0 + 120_000) == 1, "reservations lapse; commits stay"
    assert await store.usage(key, hour, T0 + hour + 1) == 0, "usage leaves the window"
    big = await store.reserve(key=key, amount=5, max=5, window_ms=hour, ttl_ms=60_000, now=T0 + 120_000)
    assert not big.ok
    unchecked = await store.reserve(key=key, amount=50, max=math.inf, window_ms=hour, ttl_ms=60_000, now=T0)
    assert unchecked.ok


async def _grants(store: HitlStore, writers: int) -> None:
    tool = f"g_{time.time_ns()}"
    g = Grant(
        id=f"grt_{tool}",
        tenant="acme",
        scope="session",
        scope_key="s1",
        tool=tool,
        match="tool",
        approval_id="apr_1",
        created_at=iso_timestamp(T0),
        expires_at=iso_timestamp(T0 + 1000),
    )
    await store.put_grant(g)
    q = GrantQuery(tenant="acme", scope_keys=["session:s1"], tool=tool, now_iso=iso_timestamp(T0))
    assert [x.id for x in await store.find_grants(q)] == [g.id]
    assert await store.find_grants(GrantQuery(None, q.scope_keys, tool, q.now_iso)) == []
    assert await store.find_grants(GrantQuery("acme", ["session:s2"], tool, q.now_iso)) == []
    assert await store.find_grants(GrantQuery("acme", q.scope_keys, tool, iso_timestamp(T0 + 1000))) == []
    assert await store.revoke_grant(g.id, iso_timestamp(T0))
    assert not await store.revoke_grant(g.id, iso_timestamp(T0))
    assert await store.find_grants(q) == []


async def _receipts(store: HitlStore, writers: int) -> None:
    receipts = store.receipts
    if receipts is None:
        return
    head0 = await receipts.head()
    r1 = seal({"kind": "decision", "effect": "allow"}, head0, f"rcp_{time.time_ns()}", iso_timestamp(T0))
    results = await asyncio.gather(
        *(receipts.append(r1, head0.digest if head0 else None) for _ in range(min(writers, 10)))
    )
    assert sum(not isinstance(r, Conflict) for r in results) == 1, "exactly one append wins the head"
    stale = await receipts.append(
        seal({"kind": "decision"}, head0, "rcp_x", iso_timestamp(T0)), head0.digest if head0 else None
    )
    assert isinstance(stale, Conflict)
    head1 = await receipts.head()
    assert head1 is not None and (head1.seq, head1.digest) == (r1["seq"], r1["entry_digest"])
    assert [r async for r in receipts.read(r1["seq"])] == [r1]


async def _tenant_chains(store: HitlStore, writers: int) -> None:
    receipts = store.receipts
    if receipts is None:
        return
    tag = f"{time.time_ns():x}"
    a, b = f"acme-{tag}", f"beta.{tag}/x"

    async def write(tenant: str, n: int) -> None:
        for i in range(n):
            head = await receipts.head(tenant)
            r = seal({"kind": "checkpoint", "tenant": tenant}, head, f"rcp_{tenant}_{i}", iso_timestamp(T0))
            assert not isinstance(await receipts.append(r, head.digest if head else None), Conflict)

    default_head = await receipts.head()
    await asyncio.gather(write(a, 3), write(b, 2))
    ha, hb = await receipts.head(a), await receipts.head(b)
    assert ha is not None and ha.seq == 3, "each tenant has its own sequence"
    assert hb is not None and hb.seq == 2
    assert await receipts.head() == default_head, "tenant appends never move the default chain"
    wrong = seal({"kind": "checkpoint", "tenant": a}, hb, "rcp_wrong", iso_timestamp(T0))
    assert isinstance(await receipts.append(wrong, hb.digest), Conflict), "a head from another chain conflicts"

    async def collect(**o: Any) -> list[str]:  # noqa: ANN401
        return [f"{r.get('tenant')}:{r['seq']}" async for r in receipts.read(**o)]

    assert await collect(chain=a) == [f"{a}:1", f"{a}:2", f"{a}:3"]
    assert await collect(from_seq=2, chain=a, limit=1) == [f"{a}:2"], "paged reads"
    assert await collect(chain=b, limit=10) == [f"{b}:1", f"{b}:2"]
    assert await collect(chain=f"nobody-{tag}") == []
    assert all(r.startswith("None:") for r in await collect()), "the default chain holds no tenant entries"
    chains = getattr(receipts, "chains", None)
    if chains is not None:
        listed = cast("list[str]", await chains())
        assert a in listed and b in listed


async def _history(store: HitlStore, writers: int) -> None:
    scope = f"-|thread:{time.time_ns()}"
    other = f"{scope}-other"

    def ev(i: int) -> dict[str, Any]:
        return {"type": "tool_call", "tool_name": "send", "call_id": f"c{i}"}

    for i in range(5):
        await store.append_history(
            HistoryEntry(f"h_{scope}_{i}", scope, T0 + i, ev(i)), now=T0 + i, retention_ms=None, max_entries=3
        )
    await store.append_history(HistoryEntry(f"h_{scope}_o", other, T0, ev(9)), now=T0, retention_ms=None, max_entries=3)
    assert [e.event["call_id"] for e in await store.read_history(scope)] == ["c2", "c3", "c4"], "bounded by count"
    assert [e.event["call_id"] for e in await store.read_history(other)] == ["c9"], "scopes are separate"
    await store.append_history(
        HistoryEntry(f"h_{scope}_late", scope, T0 + 10_000, ev(7)), now=T0 + 10_000, retention_ms=5_000, max_entries=3
    )
    assert [e.event["call_id"] for e in await store.read_history(scope)] == ["c7"], "bounded by retention"
    assert await store.read_history("-|thread:none") == []


async def _executions(store: HitlStore, writers: int) -> None:
    key = f"exe:{time.time_ns()}"

    def exe(n: int, k: str = key) -> Execution:
        return Execution.model_validate(
            {
                "key": k,
                "approval_id": None,
                "action_digest": "sha256:" + (str(n) * 64)[:64],
                "reservations": [f"rsv_{n}"],
                "status": "consumed",
                "consumed_at": iso_timestamp(T0),
                "decision": {
                    "effect": "allow",
                    "rules": ["r"],
                    "reason": "",
                    "risk": 0,
                    "policy_digest": "sha256:" + "c" * 64,
                },
                "action": {"tool": "t", "args_digest": "sha256:" + "a" * 64},
                "history": None,
            }
        )

    puts = await asyncio.gather(*(store.put_execution(exe(i % 9)) for i in range(writers)))
    assert sum(p.created for p in puts) == 1, "exactly one put creates"
    assert len({p.execution.action_digest for p in puts}) == 1, "every put sees the winner"
    assert any(e.key == key for e in await store.due_executions(iso_timestamp(T0), 1000))
    assert await store.settle_execution("exe:missing", ok=True, settled_at=iso_timestamp(T0)) is None
    settles = await asyncio.gather(
        *(
            store.settle_execution(
                key, ok=i % 2 == 0, settled_at=iso_timestamp(T0 + 1), error_type="E" if i % 2 else None
            )
            for i in range(writers)
        )
    )
    assert sum(1 for s in settles if s is not None and s.changed) == 1, "settle happens once"
    final = await store.get_execution(key)
    assert final is not None and final.status == "settled"
    assert all(s is not None and s.execution.ok == final.ok for s in settles)
    assert all(e.key != key for e in await store.due_executions(iso_timestamp(T0 + 10), 1000))
    await store.delete_execution(key)
    assert await store.get_execution(key) is not None, "settled executions are kept"
    other = exe(1, f"{key}:2")
    await store.put_execution(other)
    await store.delete_execution(other.key)
    assert await store.get_execution(other.key) is None
    assert await store.get_execution("exe:missing") is None


async def _secrets(store: HitlStore, writers: int) -> None:
    get = getattr(store, "get_secret", None)
    put_if_absent = getattr(store, "put_secret_if_absent", None)
    if get is None or put_if_absent is None:
        return
    name = f"redact:{new_id('t')}"
    assert await get(name) is None
    wins = await asyncio.gather(*(put_if_absent(name, f"v{i}") for i in range(min(writers, 5))))
    assert len(set(wins)) == 1, "put-if-absent keeps one value"
    assert await get(name) == wins[0]
    put = getattr(store, "put_secret", None)
    if put is not None:
        await put(name, "rotated")
        assert await get(name) == "rotated"


async def _taints(store: HitlStore, writers: int) -> None:
    del writers
    taint = getattr(store, "taint", None)
    tainted = getattr(store, "tainted_scopes", None)
    clear = getattr(store, "clear_taint", None)
    if taint is None or tainted is None or clear is None:
        return
    a = f"-|thread:{new_id('t')}"
    b = f"{a}-other"
    await taint(a, "hitl.history_lost")
    await taint(a, "hitl.history_lost")
    assert list(await tainted([a, b])) == [a], "tainted scopes are listed"
    assert list(await tainted([])) == []
    await clear(a)
    assert list(await tainted([a])) == [], "a cleared taint is gone"


async def _watch(store: HitlStore, writers: int) -> None:
    watch = getattr(store, "watch", None)
    if watch is None:
        return
    a = (await store.create_or_get(sample_approval())).approval
    it: Any = watch(a.id)
    nxt = asyncio.ensure_future(anext(it))
    await asyncio.sleep(0.05)
    await store.update(a.model_copy(update={"version": 2, "status": "approved"}), 1)
    got = await asyncio.wait_for(nxt, 3)
    assert got.status == "approved", "watchers see new versions"
    await it.aclose()


_CHECKS: Sequence[tuple[str, Callable[[HitlStore, int], Awaitable[None]]]] = (
    ("creates idempotently by key and reads back unknown fields", _creates_idempotently),
    ("creates exactly one approval under concurrent create_or_get", _one_create_under_race),
    ("takes over an unsettled execution by compare-and-set on its owner", _takeover),
    ("finds one call's approvals by key prefix, newest first, when it supports it", _finds_by_key_prefix),
    ("compare-and-set: stale versions conflict with the current record", _cas),
    ("exactly one of many concurrent writers wins a CAS race", _one_cas_winner),
    ("lists newest first with filters and pages, and finds overdue approvals", _lists_and_expiry),
    ("held reservations outlive their TTL; commit with held upserts a cleaned row", _held),
    ("reserves limits atomically under contention", _limits),
    ("stores, finds and revokes grants by scope, tool and tenant", _grants),
    ("appends receipts with compare-and-set on the chain head", _receipts),
    ("keeps one receipt chain per tenant: own heads, own sequence, paged reads", _tenant_chains),
    ("keeps per-scope history ordered and bounded by retention and count", _history),
    ("puts executions if absent, settles once under races, lists due and deletes only unsettled", _executions),
    ("pushes new versions to watchers when it supports watch", _watch),
    ("keeps named secrets: put-if-absent keeps the first writer's value", _secrets),
    ("records, lists and clears history taints", _taints),
)
STORE_CONTRACT_CHECKS: tuple[str, ...] = tuple(n for n, _ in _CHECKS)


# ---------------------------------------------------------------- durable contract

DURABLE_POLICY: dict[str, Any] = {
    "approvers": {"ops": {"channel": "durable"}},
    "rules": {
        "sends": {"allow": "send"},
        "send-budget": {"ask": "send", "limit": {"max": 100, "per": "24h"}},
        "deploys": {"ask": "deploy", "approver": "ops"},
    },
}
"""The policy the durable contract runs: a counted limit (so reservations are observable) and one approval rule."""

_HOUR = 3_600_000


class _DurableChannel:
    name = "durable"

    async def deliver(self, request: ApprovalRequest) -> str | None:
        return None


class _World:
    def __init__(self, store: HitlStore, make_gate: Callable[..., Gate]) -> None:
        self.store = store
        self.clock = FakeClock("2026-11-25T10:00:00.000Z")
        self._make = make_gate

    def gate(self) -> Gate:
        """A fresh gate on the same store: a new process."""
        return self._make(
            DURABLE_POLICY, store=self.store, clock=self.clock, receipts=True, channels=[_DurableChannel()]
        )

    async def usage(self) -> float:
        return await self.store.usage("-|send-budget|*", 24 * _HOUR, self.clock.now())

    async def executed(self) -> list[dict[str, Any]]:
        receipts = self.store.receipts
        if receipts is None:
            return []
        return [r async for r in receipts.read() if r.get("kind") == "executed"]


def _send(call: str) -> dict[str, Any]:
    return {"tool": "send", "args": {"to": "a@example.com"}, "call_id": call}


def _k(call: str) -> str:
    return f"durable:{call}"


async def _crash_after_consume(w: _World) -> None:
    a = await w.gate().authorize(_send("c1"), execution_key=_k("c1"), wait=False)
    assert a.status == "allowed"
    b = await w.gate().authorize(_send("c1"), execution_key=_k("c1"), wait=False)
    assert (b.status, b.consumed, b.execution_key) == ("allowed", True, _k("c1")), "recovery is granted"
    await b.succeeded()
    assert await w.usage() == 1, "reservations commit once"
    assert len(await w.executed()) == 1, "one executed receipt"


async def _crash_after_effect(w: _World) -> None:
    await w.gate().authorize(_send("c2"), execution_key=_k("c2"), wait=False)
    assert (await w.gate().settle(_k("c2"), ok=True)).changed
    assert not (await w.gate().settle(_k("c2"), ok=True)).changed, "settle is idempotent"
    assert (await w.gate().settle(_k("c2"), ok=False, error_type="late")).execution.ok is True
    assert await w.usage() == 1
    assert len(await w.executed()) == 1


async def _crash_after_settle(w: _World) -> None:
    a = await w.gate().authorize(_send("c3"), execution_key=_k("c3"), wait=False)
    await a.succeeded()
    retry = await w.gate().authorize(_send("c3"), execution_key=_k("c3"), wait=False)
    assert (retry.status, retry.code) == ("denied", "hitl.already_used"), "a settled key is not granted again"
    assert await w.usage() == 1
    assert len(await w.executed()) == 1


async def _approval_once(w: _World) -> None:
    deploy = {"tool": "deploy", "args": {"svc": "api"}, "call_id": "d1"}
    p = await w.gate().authorize(deploy, wait=False)
    assert p.status == "pending" and p.approval is not None
    await w.gate().respond(p.approval.id, {"answer": "approve", "by": "durable:ops"})
    await w.gate().authorize(deploy, execution_key=_k("d1"), wait=False)
    again = await w.gate().authorize(deploy, execution_key=_k("d1"), wait=False)
    assert (again.status, again.consumed) == ("approved", True)
    other = await w.gate().authorize(deploy, execution_key=_k("d1-other"), wait=False)
    assert (other.status, other.code) == ("denied", "hitl.already_used"), "one approval, one execution key"
    await w.gate().settle(_k("d1"), ok=True)
    assert len(await w.executed()) == 1


async def _key_mismatch(w: _World) -> None:
    await w.gate().authorize(_send("c4"), execution_key=_k("c4"), wait=False)
    other = await w.gate().authorize(
        {**_send("c4"), "args": {"to": "b@example.com"}}, execution_key=_k("c4"), wait=False
    )
    assert (other.status, other.code) == ("denied", "hitl.execution_key_mismatch")
    code: str | None = None
    try:
        await w.gate().settle("durable:unknown", ok=True)
    except HitlError as e:
        code = e.code
    assert code == "hitl.unknown_execution", "settling an unknown key must raise hitl.unknown_execution"


async def _sweep_releases(w: _World) -> None:
    await w.gate().authorize(_send("c5"), execution_key=_k("c5"), wait=False)
    assert await w.usage() == 1
    w.clock.advance(16 * 60_000)
    # Past the reservation TTL the effect may still be running: its usage is not forgotten.
    assert await w.usage() == 1, "an unsettled execution keeps counting"
    assert await w.gate().sweep() >= 1
    assert await w.usage() == 1, "sweep commits an unsettled execution (fail closed)"
    [receipt] = await w.executed()
    assert (receipt["ok"], receipt.get("error_type"), receipt.get("execution_key")) == (
        False,
        "hitl.unsettled",
        _k("c5"),
    )
    assert await w.gate().sweep() == 0


async def _concurrent_one_key(w: _World) -> None:
    results = await asyncio.gather(
        *(w.gate().authorize(_send("c6"), execution_key=_k("c6"), wait=False) for _ in range(8))
    )
    assert all(r.status == "allowed" for r in results)
    await asyncio.gather(*(r.succeeded() for r in results))
    assert await w.usage() == 1, "concurrent consumes under one key reserve once"
    assert len(await w.executed()) == 1


_DURABLE_CHECKS: Sequence[tuple[str, Callable[[_World], Awaitable[None]]]] = (
    ("crash after consume, before the effect: recovery is granted and settles once", _crash_after_consume),
    (
        "crash after the effect, before settle: another process settles by key; settle is idempotent",
        _crash_after_effect,
    ),
    ("crash after settle: a retried step is refused, nothing is counted twice", _crash_after_settle),
    ("an approved action recovers across processes and its approval is used once", _approval_once),
    ("the same key with a different action is refused", _key_mismatch),
    (
        "unsettled executions keep counting, and sweep commits them and records them unsettled (fail closed)",
        _sweep_releases,
    ),
    ("concurrent consumes under one key reserve once", _concurrent_one_key),
)
DURABLE_CONTRACT_CHECKS: tuple[str, ...] = tuple(n for n, _ in _DURABLE_CHECKS)


async def durable_contract(
    make_gate: Callable[..., Gate] = Gate,
    *,
    make_store: Callable[[], HitlStore | Awaitable[HitlStore]] = MemoryStore,
    cleanup: Callable[[HitlStore], object] | None = None,
) -> None:
    """The durable-execution contract: crashes injected before, between and after consume, effect and
    settle. A crash is modeled by building a fresh gate on the same store (a new process). Asserts the effect is
    granted on recovery, reservations commit exactly once, exactly one ``executed`` receipt is written and nothing
    leaks after ``sweep()``. ``make_gate(policy, **options)`` must pass everything through to ``Gate``::

        async def test_durable():
            await hitl.testing.durable_contract(make_store=lambda: hitl.sqlite(path))
    """
    for name, check in _DURABLE_CHECKS:
        made = make_store()
        store = await made if inspect.isawaitable(made) else made
        try:
            await check(_World(store, make_gate))
        except AssertionError as e:
            raise AssertionError(f"durable contract: {name}: {e}") from e
        finally:
            if cleanup is not None:
                out = cleanup(store)
                if inspect.isawaitable(out):
                    await out
            await store.close()


__all__ = [
    "DURABLE_CONTRACT_CHECKS",
    "DURABLE_POLICY",
    "STORE_CONTRACT_CHECKS",
    "AnswerScript",
    "FakeApprovals",
    "FakeClock",
    "FakeGate",
    "FakeRecord",
    "ScriptedAnswer",
    "SequentialIds",
    "decide",
    "durable_contract",
    "fake_approvals",
    "fake_gate",
    "sample_approval",
    "slack_request",
    "status_request",
    "store_contract",
    "webhook_request",
]
