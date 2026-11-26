"""The Console channel (Console H4, H5, H7): configuration, Ed25519-verified reviews, status pull both ways."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from viewportai.core.testing import FakeClock, SequentialIds

from viewportai import hitl
from viewportai.hitl import console as console_mod
from viewportai.hitl._http import HttpResponse
from viewportai.hitl.channel import InboundRequest
from viewportai.hitl.console import console, console_by, parse_console_url
from viewportai.hitl.crypto import (
    ed25519_public_key,
    ed25519_public_key_text,
    ed25519_webhook_headers,
    standard_webhook_headers,
    status_request_payload,
    verify_ed25519_webhook,
    verify_standard_webhook,
)

from .helpers import T0 as T0_ISO
from .helpers import Inbox

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping

T0 = 1795600800000.0  # 2026-11-25T10:00:00.000Z
SECRET = "whsec_c2VjcmV0LWRlbGl2ZXJ5LWtleS0xMjM0NTY3OA=="


class Keys:
    def __init__(self) -> None:
        self.private = Ed25519PrivateKey.generate()
        self.text = ed25519_public_key_text(self.private.public_key())


def console_url(k: str) -> str:
    return f"https://hsrc_1:{quote(SECRET, safe='')}@console.test/base?k={quote(k, safe='')}"


class Sent:
    def __init__(self, url: str, method: str, headers: Mapping[str, str], body: str) -> None:
        self.url, self.method, self.headers, self.body = url, method, dict(headers), body


Serve = "Callable[[Sent], Awaitable[HttpResponse]]"


def fake_transport(serve: Callable[[Sent], Awaitable[HttpResponse]] | None = None) -> tuple[list[Sent], Any]:
    sent: list[Sent] = []

    async def transport(method: str, url: str, headers: Mapping[str, str], body: str) -> HttpResponse:
        s = Sent(url, method, headers, body)
        sent.append(s)
        return await serve(s) if serve is not None else HttpResponse(200, "")

    return sent, transport


class World:
    def __init__(self, serve: Callable[[Sent], Awaitable[HttpResponse]] | None = None) -> None:
        self.k = Keys()
        self.clock = FakeClock(T0_ISO)
        self.sent, transport = fake_transport(serve)
        ch = console(url=console_url(self.k.text), transport=transport, now=self.clock.now)
        self.errors: list[hitl.HitlError] = []
        self.gate = hitl.Gate(
            {"rules": {"big": {"ask": "issue_refund", "edits": True}}},
            clock=self.clock,
            ids=SequentialIds(),
            channels=[ch],
            default_channel="console",
            on_error=self.errors.append,
        )
        self.app = self.gate.webhooks(base_path="/hitl")
        self.approval: hitl.Approval

    async def start(self) -> World:
        p = await self.gate.authorize({"tool": "issue_refund", "args": {"amount": 900}, "call_id": "c1"}, wait=False)
        assert p.approval is not None
        self.approval = p.approval
        return self


def review(private: Any, body: object, at: float, msg_id: str = "msg_x") -> InboundRequest:
    text = json.dumps(body)
    headers = ed25519_webhook_headers(private, msg_id, int(at // 1000), text)
    return InboundRequest("POST", "/hitl/console", headers, text)


def review_body(approval_id: str, digest: str, by: str = "dana") -> dict[str, Any]:
    return {
        "type": "approval.review",
        "data": {"approval_id": approval_id, "answer": "approve", "by": by, "digest": digest},
    }


# ---------------------------------------------------------------- configuration (H4)


def test_parses_the_console_url_and_never_echoes_the_secret() -> None:
    u = parse_console_url("https://hsrc_1:s%2Bx@c.test:7071/a/?k=whpk_a b")
    assert (u.endpoint, u.source_id, u.secret, u.public_key) == ("https://c.test:7071/a", "hsrc_1", "s+x", "whpk_a+b")
    assert "s+x" not in repr(u)
    for bad in ("nope", "ftp://a:b@c", "https://c.test", "https://hsrc_1@c.test", "https://bad%20id:x@c.test"):
        with pytest.raises(hitl.HitlError, match="console channel"):
            parse_console_url(bad)
    with pytest.raises(hitl.HitlError) as e:
        parse_console_url("https://bad id:supersecret@c")
    assert "supersecret" not in e.value.message


def test_explicit_options_win_env_key_and_url_k_must_agree(monkeypatch: pytest.MonkeyPatch) -> None:
    a, b = Keys(), Keys()
    monkeypatch.setenv("VIEWPORT_HITL_CONSOLE_URL", console_url(a.text))
    assert console().name == "console"
    monkeypatch.setenv("VIEWPORT_HITL_CONSOLE_PUBLIC_KEY", b.text)
    with pytest.raises(hitl.HitlError, match="disagree"):
        console()
    assert console(public_key=b.private.public_key(), name="c2").name == "c2"
    assert console(url=console_url(a.text)).name == "console"
    monkeypatch.setenv("VIEWPORT_HITL_CONSOLE_PUBLIC_KEY", a.text.replace("+", "-").replace("/", "_"))
    assert console().name == "console"
    monkeypatch.setenv("VIEWPORT_HITL_CONSOLE_URL", f"https://hsrc_1:{quote(SECRET, safe='')}@console.test")
    monkeypatch.setenv("VIEWPORT_HITL_CONSOLE_PUBLIC_KEY", "")
    with pytest.raises(hitl.HitlError, match="review key is required"):
        console()
    monkeypatch.setenv("VIEWPORT_HITL_CONSOLE_URL", "")
    with pytest.raises(hitl.HitlError, match="VIEWPORT_HITL_CONSOLE_URL"):
        console()
    with pytest.raises(ValueError, match="32 bytes"):
        ed25519_public_key("whpk_AAAA")


async def test_the_default_approver_uses_console_from_the_env_only_without_channels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    k = Keys()
    sent, transport = fake_transport()
    monkeypatch.setattr(console_mod, "default_transport", transport)
    monkeypatch.setenv("VIEWPORT_HITL_CONSOLE_URL", console_url(k.text))
    monkeypatch.delenv("VIEWPORT_HITL_CONSOLE_PUBLIC_KEY", raising=False)
    gate = hitl.Gate({"x": "ask"}, ids=SequentialIds())
    p = await gate.authorize({"tool": "x", "call_id": "c1"}, wait=False)
    assert p.status == "pending" and p.approval is not None
    assert sent[0].url == "https://console.test/base/hooks/hitl/hsrc_1"
    import time

    res = await gate.webhooks().dispatch(
        review(k.private, review_body(p.approval.id, p.approval.action_digest), time.time() * 1000)
    )
    assert res.status == 200
    got = await gate.get(p.approval.id)
    assert got is not None and got.decided_by == "console:dana"
    inbox = Inbox()
    coded = hitl.Gate({"x": "ask"}, channels=[inbox])
    await coded.authorize({"tool": "x", "call_id": "c2"}, wait=False)
    assert len(inbox.requests) == 1
    assert [json.loads(s.body)["type"] for s in sent] == ["approval.requested", "approval.decided"]
    monkeypatch.setenv("VIEWPORT_HITL_CONSOLE_URL", "https://c.test")
    errors: list[hitl.HitlError] = []
    broken = hitl.Gate({"x": "ask"}, on_error=errors.append)
    d = await broken.authorize({"tool": "x", "call_id": "c3"}, wait=False)
    assert d.code == "hitl.no_approver"
    assert "hitl.channel_config" in [e.code for e in errors]


def test_console_by_forces_the_console_namespace() -> None:
    assert console_by("dana") == "console:dana"
    assert console_by("console:dana") == "console:dana"
    assert console_by("slack:U1") == "console:slack:U1"
    for bad in ("", "console:", "a\u0000b", 3, "x" * 300):
        assert console_by(bad) is None


# ---------------------------------------------------------------- deliveries and reviews (H5)


async def test_delivers_hmac_signed_typed_requests_without_links_and_decisions_follow() -> None:
    w = await World().start()
    req = w.sent[0]
    assert req.url == "https://console.test/base/hooks/hitl/hsrc_1"
    assert verify_standard_webhook(SECRET, req.headers, req.body, T0).ok
    body = json.loads(req.body)
    assert body["type"] == "approval.requested"
    assert (body["data"]["approval_id"], body["data"]["redacted"]) == (w.approval.id, False)
    assert "links" not in body["data"]
    await w.gate.cancel(w.approval.id, "stop")
    decided = json.loads(w.sent[1].body)
    assert (decided["type"], decided["data"]["status"]) == ("approval.decided", "cancelled")


async def test_accepts_a_review_signed_by_console_and_a_replay_is_a_duplicate() -> None:
    w = await World().start()
    req = review(w.k.private, review_body(w.approval.id, w.approval.action_digest), w.clock.now(), "msg_1")
    res = await w.app.dispatch(req)
    assert res.status == 200
    a = await w.gate.get(w.approval.id)
    assert a is not None and (a.status, a.decided_by) == ("approved", "console:dana")
    assert (a.reviews[0].id, a.reviews[0].decided_via) == ("console:msg_1", "channel")
    assert json.loads((await w.app.dispatch(req)).body)["status"] == "duplicate"


async def test_refuses_forged_reviews() -> None:
    w = await World().start()
    body = review_body(w.approval.id, w.approval.action_digest)
    now = w.clock.now()
    assert (await w.app.dispatch(review(Keys().private, body, now))).status == 401
    text = json.dumps(body)
    hmac = standard_webhook_headers(SECRET, "msg_h", int(now // 1000), text)
    assert (await w.app.dispatch(InboundRequest("POST", "/hitl/console", hmac, text))).status == 401
    assert (await w.app.dispatch(InboundRequest("POST", "/hitl/console", {}, text))).status == 401
    assert (await w.app.dispatch(review(w.k.private, body, now - 600_000))).status == 401
    assert (await w.app.dispatch(InboundRequest("GET", "/hitl/console", {}, ""))).status == 405
    assert (await w.app.dispatch(review(w.k.private, {**body, "type": "approval.status"}, now))).status == 400
    assert (await w.app.dispatch(review(w.k.private, {"data": body["data"]}, now))).status == 400
    bad_by = review_body(w.approval.id, w.approval.action_digest, "a\u0007")
    assert (await w.app.dispatch(review(w.k.private, bad_by, now))).status == 400
    no_digest = {"type": "approval.review", "data": {"approval_id": w.approval.id, "answer": "approve", "by": "d"}}
    assert (await w.app.dispatch(review(w.k.private, no_digest, now))).status == 400
    h = ed25519_webhook_headers(w.k.private, "m", int(now // 1000), "{")
    assert (await w.app.dispatch(InboundRequest("POST", "/hitl/console", h, "{"))).status == 400
    got = await w.gate.get(w.approval.id)
    assert got is not None and got.status == "pending"
    await w.app.dispatch(review(w.k.private, review_body(w.approval.id, w.approval.action_digest, "slack:U1"), now))
    got = await w.gate.get(w.approval.id)
    assert got is not None and got.decided_by == "console:slack:U1"


# ---------------------------------------------------------------- status pull (H7)


async def test_console_reads_status_with_an_ed25519_signed_get_and_the_reply_is_hmac_signed() -> None:
    w = await World().start()
    aid = w.approval.id
    now = w.clock.now()

    def signed(private: Any) -> dict[str, str]:
        return ed25519_webhook_headers(private, "msg_s", int(now // 1000), status_request_payload(aid))

    path = f"/hitl/console/approvals/{aid}"
    ok = await w.app.dispatch(InboundRequest("GET", path, signed(w.k.private), ""))
    assert ok.status == 200
    assert verify_standard_webhook(SECRET, ok.headers, ok.body, now).ok
    doc = json.loads(ok.body)
    assert (doc["type"], doc["data"]["approval_id"], doc["data"]["status"]) == ("approval.status", aid, "pending")
    assert (await w.app.dispatch(InboundRequest("GET", path, {}, ""))).status == 401
    assert (await w.app.dispatch(InboundRequest("GET", path, signed(Keys().private), ""))).status == 401
    hmac = standard_webhook_headers(SECRET, "m", int(now // 1000), status_request_payload(aid))
    r = await w.app.dispatch(InboundRequest("GET", path, hmac, ""))
    assert r.status == 401 and "pending" not in r.body


async def test_the_gate_pulls_missed_answers_signed_by_console_about_this_approval() -> None:
    state: dict[str, Any] = {"signer": None, "for": None, "status": 200, "reviews": []}

    async def serve(s: Sent) -> HttpResponse:
        if s.method != "GET":
            return HttpResponse(200, "")
        if state["status"] != 200:
            return HttpResponse(state["status"], "")
        rid = s.url.rsplit("/", 1)[-1]
        body = json.dumps(
            {"type": "approval.status", "data": {"approval_id": state["for"] or rid, "reviews": state["reviews"]}}
        )
        return HttpResponse(200, body, ed25519_webhook_headers(state["signer"], "msg_r", int(T0 // 1000), body))

    w = World(serve)
    await w.start()
    state["signer"] = w.k.private
    assert await w.gate.sweep() == 0
    get = next(s for s in w.sent if s.method == "GET")
    assert get.url == f"https://console.test/base/hooks/hitl/hsrc_1/approvals/{w.approval.id}"
    assert verify_standard_webhook(SECRET, get.headers, status_request_payload(w.approval.id), T0).ok
    state["reviews"] = [
        {"id": "msg_7", "answer": "approve", "by": "dana", "digest": w.approval.action_digest},
        {"answer": "deny", "by": "x"},
    ]
    state["signer"] = Keys().private
    assert await w.gate.sweep() == 0
    state["signer"] = w.k.private
    state["for"] = "apr_other"
    assert await w.gate.sweep() == 0
    state["status"], state["for"] = 500, None
    assert await w.gate.sweep() == 0
    state["status"] = 404
    assert await w.gate.sweep() == 0
    state["status"] = 200
    got = await w.gate.get(w.approval.id)
    assert got is not None and got.status == "pending"
    assert await w.gate.sweep() == 1
    got = await w.gate.get(w.approval.id)
    assert got is not None and (got.status, got.decided_by) == ("approved", "console:dana")
    assert [r.id for r in got.reviews] == ["console:msg_7"]
    assert w.errors == []


# ---------------------------------------------------------------- Ed25519 helpers


def test_ed25519_helpers_ignore_v1_entries_and_malformed_v1a_entries() -> None:
    k = Keys()
    h = ed25519_webhook_headers(k.private, "id", 1000, "p")
    sig = h["webhook-signature"]
    pub = ed25519_public_key(k.text)

    def mk(s: str) -> dict[str, str]:
        return {**h, "webhook-signature": s}

    assert verify_ed25519_webhook(pub, mk(f"v1,abc {sig}"), "p", 1_000_000).ok
    assert not verify_ed25519_webhook(pub, mk("v1a,!!! v1a,AAAA"), "p", 1_000_000).ok
    assert not verify_ed25519_webhook(pub, mk(sig), "q", 1_000_000).ok
    assert not verify_ed25519_webhook(pub, {**h, "webhook-timestamp": "x"}, "p", 1_000_000).ok
    assert verify_ed25519_webhook(pub, {}, "p", 1_000_000).code == "hitl.signature_missing"
    with pytest.raises(ValueError, match="public"):
        ed25519_public_key(k.private)
    assert ed25519_public_key(pub) is pub
    assert ed25519_public_key(bytes(32)) is not None
    with pytest.raises(ValueError, match="base64"):
        ed25519_public_key("whpk_!!!")
