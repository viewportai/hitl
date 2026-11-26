# Untyped data in tests (hooks are passed through **options):
# unknown-type reports are off, every other strict check stays on.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false
# pyright: reportUnknownVariableType=false, reportUnknownLambdaType=false
"""The security properties (DESIGN 10): binding, replay, races, spoofing, fail-closed."""

from __future__ import annotations

import asyncio
import json
import threading
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

import pytest

from viewportai import hitl
from viewportai.hitl._sync import run_sync
from viewportai.hitl.crypto import sign_slack, standard_webhook_headers
from viewportai.hitl.testing import slack_request, webhook_request

from .helpers import REFUNDS, Inbox, gate_with

if TYPE_CHECKING:
    from pathlib import Path

ACTION = {"tool": "issue_refund", "args": {"order_id": "A-1", "amount": 900}, "call_id": "toolu_1"}
SLACK_SECRET = "slack-signing-secret"
HOOK_SECRET = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"


def _now(gate: hitl.Gate) -> float:
    return gate._clock.now()  # pyright: ignore[reportPrivateUsage]


# ---------------------------------------------------------------- binding (TOCTOU)


async def test_approval_never_runs_different_args() -> None:
    gate, _ = gate_with(REFUNDS, channels=[Inbox()], mode="suspend")
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    await gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
    changed = await gate.authorize({**ACTION, "args": {"order_id": "A-1", "amount": 9000}})
    assert changed.status == "pending" and changed.approval is not None
    assert changed.approval.id != a.approval.id, "different args bind a different approval"
    assert (await gate.authorize(ACTION)).granted


async def test_review_for_another_digest_is_rejected() -> None:
    gate, _ = gate_with(REFUNDS, channels=[Inbox()], mode="suspend")
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    r = await gate.respond(a.approval.id, hitl.approve(by="inbox:dana", digest="sha256:" + "0" * 64))
    assert r.status == "rejected" and r.code == "hitl.digest_mismatch"


async def test_context_binding_staging_approval_cannot_run_in_production() -> None:
    policy = {
        "approvers": {"ops": {"channel": "inbox"}},
        "rules": {
            "deploy": {"ask": "deploy", "approver": "ops"},
            "prod": {"ask": "deploy", "when": {"context": {"env": "production"}}, "approver": "ops"},
        },
    }
    gate, _ = gate_with(policy, channels=[Inbox()], mode="suspend")
    staging = await gate.authorize({"tool": "deploy", "call_id": "c", "context": {"env": "staging", "trace": "1"}})
    assert staging.approval is not None
    await gate.respond(staging.approval.id, hitl.approve(by="inbox:dana"))
    prod = await gate.authorize({"tool": "deploy", "call_id": "c", "context": {"env": "production", "trace": "1"}})
    assert prod.status == "pending", "a staging approval never matches a production action"
    # Volatile context no rule reads does not break the binding.
    again = await gate.authorize({"tool": "deploy", "call_id": "c", "context": {"env": "staging", "trace": "2"}})
    assert again.granted


async def test_mutating_args_after_authorize_changes_nothing() -> None:
    gate, _ = gate_with({"x": "allow"})
    args: dict[str, Any] = {"to": ["a"]}
    auth = await gate.authorize({"tool": "x", "args": args})
    args["to"].append("evil")
    copy = auth.args
    copy["to"].append("evil")
    assert auth.args == {"to": ["a"]}


async def test_consume_rechecks_current_policy(tmp_path: Path) -> None:
    f = tmp_path / "p.yaml"
    f.write_text(json.dumps(REFUNDS))
    gate = hitl.Gate(f, channels=[Inbox()], mode="suspend")
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    await gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
    f.write_text(
        json.dumps({**REFUNDS, "rules": {**REFUNDS["rules"], "freeze": {"deny": "issue_refund", "reason": "Frozen"}}})
    )
    gate.reload()
    after = await gate.authorize(ACTION)
    assert after.status == "denied" and after.message == "Frozen"


async def test_consume_reopens_on_new_requirements(tmp_path: Path) -> None:
    f = tmp_path / "p.yaml"
    f.write_text(json.dumps(REFUNDS))
    gate = hitl.Gate(f, channels=[Inbox()], mode="suspend")
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    await gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
    stricter = {
        **REFUNDS,
        "approvers": {**REFUNDS["approvers"], "cfo": {"channel": "inbox", "members": ["inbox:cfo"]}},
        "rules": {**REFUNDS["rules"], "cfo-too": {"ask": "issue_refund", "approver": "cfo"}},
    }
    f.write_text(json.dumps(stricter))
    gate.reload()
    reopened = await gate.authorize(ACTION)
    assert reopened.status == "pending" and reopened.approval is not None
    assert any(r.approver == "cfo" and not r.satisfied for r in reopened.approval.requirements)
    await gate.respond(reopened.approval.id, hitl.approve(by="inbox:cfo"))
    assert (await gate.authorize(ACTION)).granted


async def test_stale_approval_past_use_by_is_asked_again() -> None:
    gate, clock = gate_with(REFUNDS, channels=[Inbox()], mode="suspend")
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    await gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
    clock.advance(2 * 3_600_000)
    fresh = await gate.authorize(ACTION)
    assert fresh.status == "pending" and fresh.approval is not None and fresh.approval.id != a.approval.id
    old = await gate.get(a.approval.id)
    assert old is not None and old.superseded_by == fresh.approval.id
    await gate.respond(fresh.approval.id, hitl.approve(by="inbox:dana"))
    assert (await gate.authorize(ACTION)).granted


# ---------------------------------------------------------------- races


async def test_concurrent_respond_exactly_one_decides() -> None:
    gate, _ = gate_with(REFUNDS, channels=[Inbox()], mode="suspend")
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    aid = a.approval.id
    reviews = [
        hitl.approve(by="inbox:dana", id=f"r{i}") if i % 2 else hitl.deny(by="inbox:bob", id=f"r{i}") for i in range(25)
    ]
    results = await asyncio.gather(*(gate.respond(aid, r) for r in reviews))
    decided = [r for r in results if r.status == "accepted" and r.decided]
    assert len(decided) == 1
    assert all(r.status in ("accepted", "conflict") for r in results)
    final = await gate.get(aid)
    assert final is not None and decided[0].approval is not None and final.status == decided[0].approval.status


async def test_concurrent_consume_runs_once() -> None:
    gate, _ = gate_with(REFUNDS, channels=[Inbox()], mode="suspend")
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    await gate.respond(a.approval.id, hitl.approve(by="inbox:dana"))
    results = await asyncio.gather(*(gate.authorize(ACTION) for _ in range(12)))
    assert sum(r.granted for r in results) == 1
    assert all(r.code == "hitl.already_used" for r in results if not r.granted)


def test_respond_races_across_threads_on_sqlite(tmp_path: Path) -> None:
    path = tmp_path / "hitl.sqlite"
    first = hitl.Gate(REFUNDS, store=hitl.sqlite(path), channels=[Inbox()], mode="suspend")
    a = first.sync.authorize(ACTION)
    assert a.approval is not None
    aid = a.approval.id
    results: list[hitl.RespondResult] = []
    lock = threading.Lock()
    barrier = threading.Barrier(10)

    def worker(i: int) -> None:
        g = hitl.Gate(REFUNDS, store=hitl.sqlite(path), channels=[Inbox()], mode="suspend")
        barrier.wait()
        review = hitl.approve(by="inbox:dana", id=f"t{i}") if i % 2 else hitl.deny(by="inbox:bob", id=f"t{i}")
        r = g.sync.respond(aid, review)
        with lock:
            results.append(r)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(r.status == "accepted" and r.decided for r in results) == 1
    granted = [first.sync.authorize(ACTION) for _ in range(3)]
    assert sum(g.granted for g in granted) <= 1


# ---------------------------------------------------------------- webhooks: spoofed, stale, replayed


def _slack_gate() -> tuple[hitl.Gate, hitl.Approval]:
    policy = {"approvers": {"finance": {"channel": "slack", "members": ["slack:UDANA"]}}, "rules": REFUNDS["rules"]}
    sent: list[Any] = []

    async def transport(method: str, url: str, headers: Any, body: str) -> Any:
        from viewportai.hitl._http import HttpResponse

        sent.append(json.loads(body))
        return HttpResponse(200, json.dumps({"ok": True, "channel": "C1", "ts": "1.2"}))

    gate, _ = gate_with(
        policy,
        channels=[hitl.slack(token="xoxb", signing_secret=SLACK_SECRET, channel="#fin", transport=transport)],
        mode="suspend",
    )
    a = gate.sync.authorize(ACTION)
    assert a.approval is not None
    return gate, a.approval


async def test_slack_answer_verified_and_replay_is_duplicate() -> None:
    gate, ap = _slack_gate()
    app = gate.webhooks(base_path="/hitl")
    req = slack_request(
        signing_secret=SLACK_SECRET,
        approval_id=ap.id,
        digest=ap.action_digest,
        user_id="UDANA",
        now=_now(gate),
        action_ts="1",
    )
    r = await app.dispatch(req)
    assert r.status == 200
    got = await gate.get(ap.id)
    assert got is not None and got.status == "approved" and got.decided_by == "slack:UDANA"
    replay = await app.dispatch(req)
    assert replay.status == 200
    assert (await gate.get(ap.id)) == got


async def test_slack_spoofed_stale_and_non_member_requests_fail() -> None:
    gate, ap = _slack_gate()
    app = gate.webhooks(base_path="/hitl")
    now = _now(gate)
    forged = slack_request(signing_secret="wrong", approval_id=ap.id, digest=ap.action_digest, user_id="UDANA", now=now)
    assert (await app.dispatch(forged)).status == 401
    stale = slack_request(
        signing_secret=SLACK_SECRET, approval_id=ap.id, digest=ap.action_digest, user_id="UDANA", now=now - 301_000
    )
    r = await app.dispatch(stale)
    assert r.status == 401 and "signature_stale" in r.body
    mallory = slack_request(
        signing_secret=SLACK_SECRET, approval_id=ap.id, digest=ap.action_digest, user_id="UMALLORY", now=now
    )
    assert (await app.dispatch(mallory)).status == 200
    unsigned = hitl.InboundRequest("POST", "/hitl/slack", {}, "payload=%7B%7D")
    assert (await app.dispatch(unsigned)).status == 401
    tampered = slack_request(
        signing_secret=SLACK_SECRET, approval_id=ap.id, digest=ap.action_digest, user_id="UDANA", now=now
    )
    body = tampered.body.replace("UDANA", "UMALL")
    assert (await app.dispatch(hitl.InboundRequest("POST", tampered.path, tampered.headers, body))).status == 401
    got = await gate.get(ap.id)
    assert got is not None and got.status == "pending", "nothing above may decide"


async def test_webhook_receiver_verifies_and_dedupes() -> None:
    policy = {"approvers": {"finance": {"channel": "webhook"}}, "rules": REFUNDS["rules"]}
    gate, _ = gate_with(policy, channels=[hitl.webhook(secret=HOOK_SECRET)], mode="suspend")
    a = await gate.authorize(ACTION)
    assert a.approval is not None and a.status == "pending"
    app = gate.webhooks()
    now = _now(gate)
    body = {"approval_id": a.approval.id, "answer": "approve", "by": "webhook:ci", "digest": a.approval.action_digest}
    req = webhook_request(secret=HOOK_SECRET, body=body, id="msg_1", now=now, path="/webhook")
    assert (await app.dispatch(req)).status == 200
    replay = await app.dispatch(req)
    assert json.loads(replay.body)["status"] == "duplicate"
    forged = webhook_request(secret="whsec_" + "QUFBQQ==", body=body, id="msg_2", now=now, path="/webhook")
    assert (await app.dispatch(forged)).status == 401
    stale = webhook_request(secret=HOOK_SECRET, body=body, id="msg_3", now=now - 400_000, path="/webhook")
    assert (await app.dispatch(stale)).status == 401


async def test_link_tokens_answer_once() -> None:
    web = hitl.web(base_url="https://approve.example/page?x=1", secret="link-secret")
    inbox = Inbox()
    policy = {"approvers": {"finance": {"channel": "inbox", "members": ["web:finance"]}}, "rules": REFUNDS["rules"]}
    gate, clock = gate_with(policy, channels=[inbox, web], mode="suspend")
    web._now = clock.now  # pyright: ignore[reportPrivateUsage]
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    # Signed links grant whoever holds them: another channel's delivery never carries them (review H2/Low).
    assert inbox.requests[0].links is None
    links = await web.links(gate.request(a.approval, "finance"))
    assert set(links) == {"approve", "deny"}
    token = links["deny"].split("token=")[1]
    app = gate.webhooks()
    form = urlencode({"token": token, "message": "no way"})
    r = await app.handle("POST", "/web", {"content-type": "application/x-www-form-urlencoded"}, form)
    assert r.status == 200
    got = await gate.get(a.approval.id)
    assert got is not None and got.status == "denied" and got.message == "no way"
    assert json.loads((await app.handle("POST", "/web", {}, form)).body)["status"] == "duplicate"
    assert (await app.handle("POST", "/web", {}, urlencode({"token": token[:-2] + "xx"}))).status == 401
    assert (await app.handle("GET", "/web", {}, "")).status == 405


# ---------------------------------------------------------------- fail closed


class BrokenStore(hitl.MemoryStore):
    def __init__(self, broken: str) -> None:
        super().__init__()
        self.broken = broken

    async def usage(self, key: str, window_ms: float, now: float) -> float:
        if self.broken == "usage":
            raise ConnectionError("db down")
        return await super().usage(key, window_ms, now)

    async def find_grants(self, query: Any) -> list[hitl.Grant]:
        if self.broken == "grants":
            raise ConnectionError("db down")
        return await super().find_grants(query)

    async def create_or_get(self, approval: hitl.Approval) -> Any:
        if self.broken == "create":
            raise ConnectionError("db down")
        return await super().create_or_get(approval)

    async def get(self, approval_id: str) -> hitl.Approval | None:
        if self.broken == "get":
            raise ConnectionError("db down")
        return await super().get(approval_id)

    async def reserve(self, **kwargs: Any) -> Any:
        if self.broken == "reserve":
            raise ConnectionError("db down")
        return await super().reserve(**kwargs)


@pytest.mark.parametrize("broken", ["grants", "create", "reserve"])
async def test_store_failures_deny(broken: str) -> None:
    policy = {
        "rules": {
            "x": {"allow": "x"},
            "lim": {"ask": "x", "limit": {"max": 10, "per": "1h"}},
            "y": {"ask": "y", "approver": "bot"},
        }
    }
    gate, _ = gate_with(policy, store=BrokenStore(broken), approvers=[hitl.auto("bot", lambda r: hitl.approve())])
    tool = "y" if broken == "create" else "x"
    act: dict[str, Any] = {"tool": tool, "context": {"session_id": "s"}}
    auth = await gate.authorize(act)
    assert auth.status == "denied" and auth.code == "hitl.store_unavailable"
    if broken == "grants":
        assert (await gate.evaluate(act)).denied


async def test_store_read_failures_raise_hitl_error() -> None:
    gate, _ = gate_with({"x": "allow"}, store=BrokenStore("get"))
    with pytest.raises(hitl.HitlError) as e:
        await gate.get("apr_1")
    assert e.value.code == "hitl.store_unavailable"
    with pytest.raises(hitl.HitlError):
        await gate.cancel("apr_1", "x")


class BrokenReceipts:
    def __init__(self) -> None:
        self.calls = 0

    async def append(self, receipt: Any, expected_head: Any) -> Any:
        self.calls += 1
        raise OSError("disk full")

    async def head(self) -> None:
        return None

    async def read(self, from_seq: int = 1) -> Any:
        if False:
            yield {}


async def test_receipt_failures_fail_closed_before_execution() -> None:
    errors: list[str] = []
    gate, _ = gate_with({"x": "allow"}, receipts=BrokenReceipts(), on_error=lambda e: errors.append(e.code))
    auth = await gate.authorize({"tool": "x"})
    assert auth.status == "denied" and auth.code == "hitl.receipt_failed"
    lax, _ = gate_with({"x": "allow"}, receipts=BrokenReceipts(), receipts_required=False)
    assert (await lax.authorize({"tool": "x"})).granted


async def test_executed_receipt_loss_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    errors: list[str] = []
    store = hitl.MemoryStore()
    gate, clock = gate_with({"x": "allow"}, receipts=store.receipts, on_error=lambda e: errors.append(e.code))
    auth = await gate.authorize({"tool": "x"})
    assert auth.granted

    async def fail(*a: Any) -> Any:
        raise OSError("disk full")

    monkeypatch.setattr(store.receipts, "append", fail)
    task = asyncio.ensure_future(auth.succeeded())
    while not task.done():  # the retry backoff waits on the fake clock: drive it
        if clock.pending:
            clock.advance(10_000)
        await asyncio.sleep(0)
    await task
    assert "hitl.receipt_lost" in errors


async def test_trusted_resume_is_recorded() -> None:
    gate, _ = gate_with(REFUNDS, channels=[Inbox()], mode="suspend")
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    untrusted = await gate.respond(a.approval.id, hitl.approve(by="langgraph:resume"))
    assert untrusted.status == "rejected"
    trusted = await gate.respond(a.approval.id, hitl.approve(by="langgraph:resume"), trusted=True)
    assert trusted.status == "accepted" and trusted.approval is not None
    assert trusted.approval.reviews[-1].decided_via == "resume_payload"


def test_signature_helpers_reject_garbage() -> None:
    from viewportai.hitl.crypto import verify_link_token, verify_slack, verify_standard_webhook

    assert (
        verify_slack("s", {"x-slack-request-timestamp": "abc", "x-slack-signature": "v0=1"}, "", 0).code
        == "hitl.signature_invalid"
    )
    assert (
        verify_standard_webhook(
            "s", {"webhook-id": "1", "webhook-timestamp": "x", "webhook-signature": "v1,a"}, "", 0
        ).code
        == "hitl.signature_invalid"
    )
    assert verify_standard_webhook("s", {}, "", 0).code == "hitl.signature_missing"
    assert verify_link_token("s", "nodot", 0).code == "hitl.signature_invalid"
    assert verify_link_token("s", "a.b.c", 0).code == "hitl.signature_invalid"
    from viewportai.hitl.crypto import b64url, hmac_sha256

    def signed(payload: str) -> str:
        return f"{payload}.{b64url(hmac_sha256('s', 'viewport-hitl-link.' + payload))}"

    assert verify_link_token("s", signed("!!!"), 0).code == "hitl.signature_invalid"
    assert verify_link_token("s", signed(b64url(b"[1]")), 0).code == "hitl.signature_invalid"
    assert verify_link_token("s", signed(b64url(b'{"apr":1}')), 0).code == "hitl.signature_invalid"
    headers = standard_webhook_headers("plain", "m", 1, "{}")
    assert verify_standard_webhook("plain", {k.upper(): v for k, v in headers.items()}, "{}", 1000).ok
    assert sign_slack("s", 1, "b").startswith("v0=")


def test_run_sync_carries_context() -> None:
    from viewportai.hitl.testing import fake_approvals

    gate = hitl.Gate({"x": "ask"})
    with fake_approvals(answer="deny") as approvals:
        assert run_sync(gate.authorize({"tool": "x"})).status == "denied"
    assert approvals.denied("x")


async def test_args_json_cannot_represent_are_refused() -> None:
    gate, _ = gate_with({"x": "allow"})
    for bad in (float("nan"), float("inf"), object()):
        auth = await gate.authorize({"tool": "x", "args": {"v": bad}})
        assert auth.status == "denied" and auth.code == "hitl.invalid_args"


async def test_webhook_reviews_are_namespaced_under_the_channel() -> None:
    policy = {"approvers": {"finance": {"channel": "slack", "members": ["slack:UDANA"]}}, "rules": REFUNDS["rules"]}
    gate, _ = gate_with(
        policy, channels=[hitl.webhook(secret="out", inbound_secret="in"), Inbox("slack")], mode="suspend"
    )
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    app = gate.webhooks()
    now = _now(gate)
    body = {"approval_id": a.approval.id, "answer": "approve", "by": "slack:UDANA", "digest": a.approval.action_digest}
    signed_out = webhook_request(secret="out", body=body, id="m1", now=now, path="/webhook")
    assert (await app.dispatch(signed_out)).status == 401, "the outbound secret cannot sign answers"
    forged = webhook_request(secret="in", body=body, id="m2", now=now, path="/webhook")
    r = await app.dispatch(forged)
    assert json.loads(r.body)["code"] == "hitl.not_a_member", "a webhook cannot answer as a slack member"


# ---------------------------------------------------------------- a call's own approval beats grants


DISCOUNTS: dict[str, Any] = {"rules": {"discounts": {"ask": "apply_discount", "edits": True}}}


def _discount(call: str, percent: int = 40) -> dict[str, Any]:
    return {"tool": "apply_discount", "args": {"percent": percent}, "call_id": call, "context": {"thread_id": "t"}}


async def test_edit_and_remember_run_once_with_the_edited_args_and_consume() -> None:
    gate, _ = gate_with(DISCOUNTS, channels=[Inbox()])
    p = await gate.authorize(_discount("c1"), wait=False)
    assert p.approval is not None
    await gate.respond(
        p.approval.id,
        hitl.approve(by="inbox:ana", edited_args={"percent": 25}, remember={"scope": "thread", "match": "tool"}),
    )
    run = await gate.authorize(_discount("c1"), wait=False)
    assert run.status == "approved"
    assert run.args == {"percent": 25}
    assert run.approval is not None and run.approval.consumed_at is not None
    await run.succeeded()
    assert (await gate.authorize(_discount("c1"), wait=False)).code == "hitl.already_used"
    assert (await gate.redeem({**_discount("c1"), "args": {"percent": 25}})).code == "hitl.already_used"


async def test_remember_without_an_edit_consumes_the_approval() -> None:
    gate, _ = gate_with(DISCOUNTS, channels=[Inbox()])
    p = await gate.authorize(_discount("c1"), wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:ana", remember={"scope": "thread", "match": "tool"}))
    run = await gate.authorize(_discount("c1"), wait=False)
    assert run.status == "approved"
    assert run.approval is not None and run.approval.consumed_at is not None


async def test_a_different_later_call_in_scope_is_covered_by_the_grant() -> None:
    inbox = Inbox()
    gate, _ = gate_with(DISCOUNTS, channels=[inbox])
    p = await gate.authorize(_discount("c1"), wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:ana", remember={"scope": "thread", "match": "tool"}))
    later = await gate.authorize(_discount("c2", 10), wait=False)
    assert later.status == "allowed"
    assert later.decision.rules[0].startswith("grant:")
    assert len(inbox.requests) == 1


# ---------------------------------------------------------------- review input carries no server-owned fields (H3)


H3_POLICY: dict[str, Any] = {
    "approvers": {
        "support": {"channel": "inbox", "members": ["inbox:sam"]},
        "board": {"channel": "inbox", "members": ["inbox:b1", "inbox:b2"]},
    },
    "rules": {"r": {"ask": "wire", "approver": ["support", "board"]}},
}


@pytest.mark.parametrize(
    "smuggled",
    [
        {"decided_via": "resume_payload"},
        {"eligible_for": ["support", "board"]},
        {"edit_digest": "sha256:" + "0" * 64},
        {"at": "2020-01-01T00:00:00.000Z", "whatever": 1},
    ],
)
async def test_server_owned_review_fields_from_the_caller_are_ignored(smuggled: dict[str, Any]) -> None:
    """Review repro a9: a caller-supplied ``decided_via: resume_payload`` satisfied every requirement."""
    gate, _ = gate_with(H3_POLICY, channels=[Inbox()])
    p = await gate.authorize({"tool": "wire", "args": {"usd": 1}, "call_id": "c1"}, wait=False)
    assert p.approval is not None
    r = await gate.respond(p.approval.id, {"answer": "approve", "by": "inbox:sam", **smuggled})
    assert r.status == "accepted" and r.approval is not None
    assert r.approval.status == "pending"
    assert [(q.approver, q.satisfied) for q in r.approval.requirements] == [("support", True), ("board", False)]
    review = r.approval.reviews[0]
    assert review.decided_via is None
    assert (review.model_extra or {}).get("whatever") is None
    # Only the gate's own options set it.
    trusted, _ = gate_with(H3_POLICY, channels=[Inbox()])
    q = await trusted.authorize({"tool": "wire", "args": {"usd": 1}, "call_id": "c1"}, wait=False)
    assert q.approval is not None
    t = await trusted.respond(q.approval.id, {"answer": "approve", "by": "inbox:sam"}, trusted=True)
    assert t.approval is not None and t.approval.reviews[0].decided_via == "resume_payload"
    v = await gate.respond(p.approval.id, {"answer": "approve", "by": "inbox:b1", "id": "r2"}, via="channel")
    assert v.approval is not None and v.approval.reviews[-1].decided_via == "channel"


def test_review_input_reads_only_the_caller_fields() -> None:
    r = hitl.ReviewInput.model_validate(
        {"answer": "approve", "by": "x:y", "decided_via": "resume_payload", "eligible_for": ["a"], "at": "t", "z": 1}
    )
    assert set(r.model_dump(exclude_none=True)) == {"answer", "by"}


# ---------------------------------------------------------------- integers beyond 2**53 (review Low, repro a8)


async def test_integers_beyond_2_53_are_invalid_args() -> None:
    """Review repro a8: ``2**53 + 1`` froze to the same text as ``2**53``, so approving one ran the other."""
    inbox = Inbox()
    gate, _ = gate_with(REFUNDS, channels=[inbox])
    for big in (2**53, 2**53 + 1, -(2**53), {"nested": [1, 2**60]}):
        a = await gate.authorize({"tool": "issue_refund", "args": {"amount": big}, "call_id": "c1"}, wait=False)
        assert (a.status, a.code) == ("denied", "hitl.invalid_args")
    assert inbox.requests == []
    ok = await gate.authorize({"tool": "issue_refund", "args": {"amount": 2**53 - 1}, "call_id": "c2"}, wait=False)
    assert ok.code is None
    assert hitl.freeze_args({"x": True}).text == '{"x":true}'
    with pytest.raises(hitl.HitlError) as e:
        hitl.freeze_args([-(2**53)])
    assert e.value.code == "hitl.invalid_args"
    # Edited args are frozen the same way.
    rules = {**REFUNDS["rules"], "large-refunds": {**REFUNDS["rules"]["large-refunds"], "edits": True}}
    editable, _ = gate_with({**REFUNDS, "rules": rules}, channels=[Inbox()])
    p = await editable.authorize({"tool": "issue_refund", "args": {"amount": 900}, "call_id": "c3"}, wait=False)
    assert p.approval is not None
    r = await editable.respond(p.approval.id, hitl.approve(by="inbox:dana", edited_args={"amount": 2**53 + 1}))
    assert (r.status, r.code) == ("rejected", "hitl.invalid_args")


# ---------------------------------------------------------------- errors survive pickling (durable workflow steps)


async def test_raised_outcomes_round_trip_through_pickle() -> None:
    import pickle

    gate, _ = gate_with(REFUNDS, channels=[Inbox()], mode="suspend")
    denied = await gate.authorize({"tool": "nope", "call_id": "d1"})
    with pytest.raises(hitl.ActionDenied) as d:
        denied.raise_for_status()
    back = pickle.loads(pickle.dumps(d.value))
    assert isinstance(back, hitl.ActionDenied)
    assert (back.code, back.status) == ("hitl.denied", "denied")
    assert back.details == {"status": "denied", "code": None, "approval_id": None, "rules": []}
    assert back.authorization.decision.effect == "deny"

    pending = await gate.authorize(ACTION)
    with pytest.raises(hitl.ApprovalPending) as p:
        pending.raise_for_status()
    back_p = pickle.loads(pickle.dumps(p.value))
    assert back_p.code == "hitl.approval_pending"
    assert back_p.details is not None and back_p.details["approval_id"] == back_p.approval.id
    assert back_p.details["rules"] == ["large-refunds"]

    # A granted Authorization pickles as a record: its settle callback (bound to the gate) is dropped.
    granted = await gate.authorize({**ACTION, "args": {"order_id": "A-2", "amount": 5}, "call_id": "g1"})
    copy = pickle.loads(pickle.dumps(granted))
    assert copy.granted and copy.execution_key == granted.execution_key
    await copy.succeeded()  # a no-op without the callback

    err = hitl.HitlError("hitl.store_unavailable", "down", details={"n": 1})
    back_e = pickle.loads(pickle.dumps(err))
    assert (back_e.code, back_e.message, back_e.details) == ("hitl.store_unavailable", "down", {"n": 1})
