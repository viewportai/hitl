# Untyped data in tests (fakes stand in for HTTP and receivers):
# unknown-type reports are off, every other strict check stays on.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false
# pyright: reportUnknownVariableType=false, reportUnknownLambdaType=false

from __future__ import annotations

import io
import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

import pytest

from viewportai import hitl
from viewportai.hitl._http import HttpResponse, default_transport, render_args
from viewportai.hitl._slack import escape_mrkdwn, request_blocks
from viewportai.hitl._terminal import render_request
from viewportai.hitl._webhook import WebhookSender
from viewportai.hitl.crypto import sign_slack, verify_standard_webhook

from .helpers import REFUNDS, Inbox, gate_with

if TYPE_CHECKING:
    from collections.abc import Mapping

ACTION = {
    "tool": "issue_refund",
    "args": {"order_id": "A-1", "amount": 900},
    "call_id": "toolu_1",
    "actor": {"id": "user:1"},
}


def _request(**over: Any) -> hitl.ApprovalRequest:
    data: dict[str, Any] = {
        "approval_id": "apr_1",
        "tool": "issue_refund",
        "args": {"amount": 900, "note": "\x1b[2Jhi <@U1> `x`"},
        "args_digest": "sha256:" + "1" * 64,
        "digest": "sha256:" + "2" * 64,
        "risk": 10,
        "rules": ["large"],
        "reason": "Big",
        "requester": "user:1",
        "tenant": None,
        "expires_at": "2026-11-25T11:00:00.000Z",
        "approver": "finance",
        "to": None,
        "edits": True,
        **over,
    }
    return hitl.ApprovalRequest.model_validate(data)


class Recorder:
    def __init__(self, response: dict[str, Any] | None = None, status: int = 200) -> None:
        self.calls: list[tuple[str, str, dict[str, str], Any]] = []
        self.response = response or {"ok": True, "channel": "C1", "ts": "171.5"}
        self.status = status

    async def __call__(self, method: str, url: str, headers: Any, body: str) -> HttpResponse:
        self.calls.append((method, url, dict(headers), json.loads(body)))
        return HttpResponse(self.status, json.dumps(self.response))


# ---------------------------------------------------------------- cli


async def test_cli_prompt_answers() -> None:
    out = io.StringIO()
    ch = hitl.terminal(input=io.StringIO("?\na\nok\n"), output=out, tty=True, identity="terminal:dana@host")
    r = await ch.prompt(_request())
    assert r is not None and r.answer == "approve" and r.by == "terminal:dana@host" and r.reason == "ok"
    assert "Please answer a, d or e" in out.getvalue()
    assert "\x1b" not in out.getvalue(), "control characters are stripped"
    deny = await hitl.terminal(input=io.StringIO("d\nwrong amount\n"), output=io.StringIO(), tty=True).prompt(
        _request(edits=False)
    )
    assert deny is not None and deny.answer == "deny" and deny.message == "wrong amount"
    edit = await hitl.terminal(
        input=io.StringIO("e\ne\n"),
        output=io.StringIO(),
        tty=True,
        editor=lambda text, edits=["not json", '{"amount": 10}']: edits.pop(0),
    ).prompt(_request())
    assert edit is not None and edit.edited_args == {"amount": 10}


async def test_cli_refuses_without_tty_and_on_eof() -> None:
    with pytest.raises(hitl.HitlError):
        await hitl.terminal(input=io.StringIO(""), output=io.StringIO(), tty=False).prompt(_request())
    with pytest.raises(hitl.HitlError):
        await hitl.terminal(input=io.StringIO(""), output=io.StringIO(), tty=True).prompt(_request())
    assert "Digest: 222222222222" in render_request(_request())


def test_terminal_default_identity_and_editor(monkeypatch: pytest.MonkeyPatch) -> None:
    import viewportai.hitl._terminal as cli_mod

    assert cli_mod._default_identity().startswith("terminal:")  # pyright: ignore[reportPrivateUsage]
    monkeypatch.setenv("EDITOR", "true")
    assert cli_mod._open_editor('{"a": 1}') == '{"a": 1}'  # pyright: ignore[reportPrivateUsage]
    monkeypatch.setenv("EDITOR", "false")
    with pytest.raises(RuntimeError):
        cli_mod._open_editor("{}")  # pyright: ignore[reportPrivateUsage]


# ---------------------------------------------------------------- slack


async def test_slack_deliver_update_and_card() -> None:
    rec = Recorder()
    ch_token = "test-bot-token"
    ch = hitl.slack(token=ch_token, signing_secret="s", channel="#fin", transport=rec)
    ref = await ch.deliver(_request(links={"approve": "https://a", "deny": "https://d"}))
    assert ref == "C1:171.5"
    _method, url, headers, body = rec.calls[0]
    assert (
        url.endswith("/chat.postMessage")
        and headers["authorization"] == f"Bearer {ch_token}"
        and body["channel"] == "#fin"
    )
    text = json.dumps(body["blocks"])
    assert "<@U1>" not in text and "&lt;@U1&gt;" in text, "model-written text is escaped"
    approval = hitl.Approval.model_validate(
        {
            "id": "apr_1",
            "idempotency_key": "k",
            "status": "approved",
            "version": 2,
            "action": {"tool": "issue_refund", "args": {}},
            "args_digest": "sha256:" + "1" * 64,
            "action_digest": "sha256:" + "2" * 64,
            "decision": {"effect": "ask", "rules": [], "policy_digest": "sha256:" + "3" * 64},
            "requested_at": "2026-11-25T10:00:00.000Z",
            "expires_at": "2026-11-25T11:00:00.000Z",
            "decided_by": "slack:U<x>1",
            "message": "<b>",
        }
    )
    await ch.update(
        approval,
        [
            hitl.Delivery(channel="slack", approver="finance", at="x", ref="C1:171.5"),
            hitl.Delivery(channel="slack", approver="f", at="x"),
        ],
    )
    assert rec.calls[1][3]["ts"] == "171.5" and "<@Ux1>" in json.dumps(rec.calls[1][3]["blocks"])
    await ch.update(
        approval.model_copy(update={"decided_by": "terminal:dana"}),
        [hitl.Delivery(channel="slack", approver="f", at="x", ref="C:1")],
    )
    assert escape_mrkdwn("<&>") == "&lt;&amp;&gt;"
    assert len(request_blocks(_request(args={"x": "y" * 5000}), 100)[3]["text"]["text"]) < 400


async def test_slack_errors() -> None:
    with pytest.raises(hitl.HitlError) as e:
        await hitl.slack(token="t", signing_secret="s", transport=Recorder()).deliver(_request())
    assert e.value.code == "hitl.channel_failed"
    with pytest.raises(hitl.HitlError):
        await hitl.slack(
            token="t", signing_secret="s", channel="#x", transport=Recorder({"ok": False, "error": "bad"})
        ).deliver(_request())
    with pytest.raises(hitl.HitlError) as cfg:
        hitl.slack().token()
    assert cfg.value.code == "hitl.channel_config"


async def test_slack_receiver_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = Recorder()
    ch = hitl.slack(token="t", signing_secret="s", transport=rec)
    recv = ch.receiver()

    def signed(body: str, method: str = "POST") -> hitl.InboundRequest:
        return hitl.InboundRequest(
            method,
            "",
            {"x-slack-request-timestamp": "1000", "x-slack-signature": sign_slack("s", 1000, body)},
            body,
        )

    assert (await recv.verify(signed("", "GET"), 1_000_000)).ok is False
    v = await recv.verify(signed(json.dumps({"type": "url_verification", "challenge": "c"})), 1_000_000)
    assert v.ok
    parsed = await recv.parse(v)  # type: ignore[arg-type]
    assert isinstance(parsed, hitl.InboundResponse) and parsed.body == "c"
    for body in ["{bad", "x=1", urlencode({"payload": "nope"}), urlencode({"payload": json.dumps({"type": "other"})})]:
        out = await recv.parse(hitl.channel.Verified(signed(body)))
        assert isinstance(out, hitl.InboundResponse)

    def payload(value: str, action_id: str = "viewport_hitl_approve") -> str:
        return urlencode(
            {
                "payload": json.dumps(
                    {
                        "type": "block_actions",
                        "user": {"id": "U1"},
                        "actions": [{"action_id": action_id, "value": value}],
                    }
                )
            }
        )

    for value in ["{", json.dumps({"a": 1}), json.dumps({"a": "apr", "d": "x", "x": "deny"})]:
        out = await recv.parse(hitl.channel.Verified(signed(payload(value))))
        assert isinstance(out, hitl.InboundResponse) and out.status == 400
    # A card from before approver binding (no approver in the button) is refused.
    old = await recv.parse(
        hitl.channel.Verified(signed(payload(json.dumps({"a": "apr", "d": "x", "x": "deny"}), "viewport_hitl_deny")))
    )
    assert isinstance(old, hitl.InboundResponse) and old.status == 400
    bound = json.dumps({"a": "apr", "d": "x", "x": "deny", "p": "finance"})
    ok = await recv.parse(hitl.channel.Verified(signed(payload(bound, "viewport_hitl_deny"))))
    assert isinstance(ok, hitl.channel.InboundReview) and ok.review.message == "Denied in Slack"
    assert ok.approver == "finance"
    hook = urlencode({"payload": json.dumps({"response_url": "https://hooks.slack.com/x"})})
    verified = hitl.channel.Verified(signed(hook))
    for result in [
        hitl.RespondResult("not_found"),
        hitl.RespondResult("rejected", code="hitl.not_a_member", message="no"),
    ]:
        assert (await recv.reply(result, verified)).status == 200
    assert rec.calls and rec.calls[0][1] == "https://hooks.slack.com/x"
    assert (await recv.reply(hitl.RespondResult("accepted"), verified)).status == 200

    async def broken(*a: Any) -> HttpResponse:
        raise OSError("down")

    ch.transport = broken
    assert (await recv.reply(hitl.RespondResult("not_found"), verified)).status == 200


# ---------------------------------------------------------------- webhook and web


async def test_webhook_sender_delivers_signed_requests() -> None:
    rec = Recorder()
    ch = hitl.webhook(url="https://hooks.example/hitl", secret="plain", transport=rec, now=lambda: 1_795_600_000_000)
    assert isinstance(ch, WebhookSender)
    assert isinstance(ch, WebhookSender)
    ref = await ch.deliver(_request())
    _method, _url, headers, body = rec.calls[0]
    assert ref == headers["webhook-id"] and body["type"] == "approval.requested"
    assert verify_standard_webhook("plain", headers, json.dumps(body, separators=(",", ":")), 1_795_600_000_000).ok
    approval = hitl.testing.sample_approval(status="approved", version=2)
    await ch.update(approval, [])
    assert rec.calls[1][3]["data"]["status"] == "approved"
    failing = hitl.webhook(url="https://x", secret="s", transport=Recorder(status=500))
    assert isinstance(failing, WebhookSender)
    with pytest.raises(hitl.HitlError):
        await failing.deliver(_request())
    receive_only = hitl.webhook(secret="s")
    assert not isinstance(receive_only, WebhookSender)
    with pytest.raises(hitl.HitlError):
        await receive_only._post("x", {})  # pyright: ignore[reportPrivateUsage]


async def test_webhook_receiver_bodies() -> None:
    recv = hitl.webhook(secret="s").receiver()
    req = hitl.InboundRequest("POST", "", {"webhook-id": "m1"}, "")
    assert not (await recv.verify(hitl.InboundRequest("GET", "", {}, ""), 0)).ok
    for body in [
        "nope",
        "[]",
        json.dumps({"approval_id": "a", "answer": "maybe"}),
        json.dumps({"approval_id": "a", "answer": "approve"}),
    ]:
        out = await recv.parse(hitl.channel.Verified(hitl.InboundRequest("POST", "", {"webhook-id": "m1"}, body)))
        assert isinstance(out, hitl.InboundResponse) and out.status == 400
    wrapped = json.dumps(
        {
            "data": {
                "approval_id": "a",
                "answer": "approve",
                "by": "x:y",
                "digest": "d",
                "reason": "r",
                "edited_args": {"n": 1},
            }
        }
    )
    ok = await recv.parse(hitl.channel.Verified(hitl.InboundRequest("POST", "", req.headers, wrapped)))
    assert (
        isinstance(ok, hitl.channel.InboundReview)
        and ok.review.id == "webhook:m1"
        and ok.review.edited_args == {"n": 1}
    )


async def test_web_links_and_receiver() -> None:
    web = hitl.web(
        base_url="https://a.example/p", secret="k", now=lambda: 1_795_600_000_000, subject=lambda r: "email:dana"
    )
    link = web.link(_request())
    assert link.startswith("https://a.example/p?token=")
    recv = web.receiver()
    token = link.split("token=")[1]
    for body, ctype in [("{bad", "application/json"), (json.dumps({"x": 1}), "application/json")]:
        assert not (
            await recv.verify(hitl.InboundRequest("POST", "", {"content-type": ctype}, body), 1_795_600_000_000)
        ).ok
    v = await recv.verify(
        hitl.InboundRequest(
            "POST", "", {"content-type": "application/json"}, json.dumps({"token": token, "answer": "maybe"})
        ),
        1_795_600_000_000,
    )
    assert v.ok
    bad = await recv.parse(v)  # type: ignore[arg-type]
    assert isinstance(bad, hitl.InboundResponse) and bad.status == 400
    with pytest.raises(hitl.HitlError):
        hitl.web(base_url="https://x").secret()


# ---------------------------------------------------------------- webhooks app (ASGI)


async def _asgi(
    app: Any,
    method: str,
    path: str,
    body: bytes,
    headers: list[tuple[bytes, bytes]] | None = None,
    chunks: int = 1,
    root: str = "",
) -> tuple[int, bytes]:
    sent: list[dict[str, Any]] = []
    pieces = [body[i::chunks] for i in range(chunks)] if chunks > 1 else [body]
    messages = [{"type": "http.request", "body": p, "more_body": i < len(pieces) - 1} for i, p in enumerate(pieces)]

    async def receive() -> dict[str, Any]:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(msg: dict[str, Any]) -> None:
        sent.append(msg)

    scope = {
        "type": "http",
        "method": method,
        "path": root + path,
        "root_path": root,
        "headers": headers or [],
        "query_string": b"",
    }
    await app(scope, receive, send)
    if not sent:
        return 0, b""
    return sent[0]["status"], sent[1]["body"]


async def test_asgi_app_routes_and_limits() -> None:
    policy = {"approvers": {"finance": {"channel": "webhook"}}, "rules": REFUNDS["rules"]}
    gate, clock = gate_with(policy, channels=[hitl.webhook(secret="s")], mode="suspend")
    a = await gate.authorize(ACTION)
    assert a.approval is not None
    app = gate.webhooks(base_path="/api", max_body_bytes=2000)
    body = json.dumps(
        {"approval_id": a.approval.id, "answer": "approve", "by": "webhook:ci", "digest": a.approval.action_digest}
    )
    req = hitl.testing.webhook_request(secret="s", body=body, now=clock.now())
    headers = [(k.encode(), v.encode()) for k, v in req.headers.items()]
    status, out = await _asgi(app, "POST", "/api/webhook", body.encode(), headers, root="/hitl")
    assert status == 200 and json.loads(out)["approval_status"] == "approved"
    assert (await _asgi(app, "POST", "/api/nothing", b"{}"))[0] == 404
    assert (await _asgi(app, "POST", "/api/webhook", b"x" * 3000, chunks=3))[0] == 413
    assert (await _asgi(app, "POST", "/api/webhook", b"x", [(b"content-length", b"999999")]))[0] == 413
    assert (await app.handle("POST", "/api/webhook?x=1", {}, "y" * 3000)).status == 413
    assert (await _asgi(app, "POST", "/api/webhook", b"", chunks=1))[0] == 401
    sent: list[Any] = []
    lifespan = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]

    async def receive() -> dict[str, Any]:
        return lifespan.pop(0)

    async def send(m: Any) -> None:
        sent.append(m)

    await app({"type": "lifespan"}, receive, send)
    assert [m["type"] for m in sent] == ["lifespan.startup.complete", "lifespan.shutdown.complete"]
    await app({"type": "websocket"}, receive, send)

    async def disconnect() -> dict[str, Any]:
        return {"type": "http.disconnect"}

    await app({"type": "http", "method": "POST", "path": "/api/webhook", "headers": []}, disconnect, send)


async def test_dispatch_handles_receiver_errors() -> None:
    class Exploding:
        name = "boom"

        def receiver(self) -> Any:
            return self

        async def verify(self, request: Any, now: float) -> Any:
            return hitl.channel.Verified(request)

        async def parse(self, verified: Any) -> Any:
            if verified.request.body == "invalid":
                return hitl.channel.InboundReview("apr_x", hitl.ReviewInput(answer="approve"))
            raise RuntimeError("bug")

    errors: list[str] = []
    gate, _ = gate_with({"x": "allow"}, channels=[Exploding()], on_error=lambda e: errors.append(e.code))
    app = gate.webhooks()
    assert (await app.handle("POST", "/boom", {}, "x")).status == 500
    assert errors == ["hitl.webhook_failed"]
    assert (await app.handle("POST", "/boom", {}, "invalid")).status == 400


async def test_default_transport_uses_httpx(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, text='{"ok": true}')

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))  # pyright: ignore[reportUnknownLambdaType]
    r = await default_transport("POST", "https://example.test", {}, "{}")
    assert r.ok and r.json() == {"ok": True}
    assert HttpResponse(500, "nope").json() == {}
    assert render_args({"a": 1}, 1000) == ('{\n  "a": 1\n}', False, True)


async def test_human_to_sets_the_destination_when_the_policy_has_none() -> None:
    from viewportai.hitl.channel import HttpResponse as PublicResponse
    from viewportai.hitl.channel import Transport

    assert PublicResponse is HttpResponse
    inbox = Inbox()
    gate, _ = gate_with(
        {"rules": {"r": {"ask": "x", "approver": "ops"}}},
        approvers=[hitl.human(inbox, to="#ops-approvals", name="ops")],
    )
    await gate.authorize({"tool": "x", "call_id": "c1"}, wait=False)
    assert inbox.requests[0].to == "#ops-approvals"

    async def transport(method: str, url: str, headers: Mapping[str, str], body: str) -> HttpResponse:
        return HttpResponse(200, "{}")

    t: Transport = transport
    assert (await t("POST", "https://example.test", {}, "")).ok


# ---------------------------------------------------------------- identities namespaced by the receiving channel

_TWO_SLACKS: dict[str, Any] = {
    "approvers": {
        "marketing": {"channel": "slack", "to": "#marketing"},
        "finance": {"channel": "slack_fin", "to": "#finance", "members": ["slack_fin:UFIN1"]},
    },
    "rules": {"spend": {"ask": "spend", "approver": ["marketing", "finance"]}},
}


async def test_clicks_on_slack_fin_never_count_for_the_slack_approver_and_a_slack_fin_approver_is_satisfiable() -> None:
    from viewportai.core.testing import FakeClock

    from viewportai.hitl.testing import slack_request

    from .helpers import T0

    clock = FakeClock(T0)
    gate = hitl.Gate(
        _TWO_SLACKS,
        clock=clock,
        channels=[
            hitl.slack(token="t", signing_secret="s-mkt", transport=Recorder()),
            hitl.slack(name="slack_fin", token="t", signing_secret="s-fin", transport=Recorder()),
        ],
    )
    app = gate.webhooks(base_path="/hitl")
    p = await gate.authorize({"tool": "spend", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    a = p.approval

    def click(secret: str, user: str, path: str, ts: str) -> Any:
        return slack_request(
            approver="finance" if "slack_fin" in path else "marketing",
            signing_secret=secret,
            approval_id=a.id,
            digest=a.action_digest,
            user_id=user,
            now=clock.now(),
            path=path,
            action_ts=ts,
        )

    await app.dispatch(click("s-fin", "UFIN1", "/hitl/slack_fin", "1.1"))
    await app.dispatch(click("s-fin", "UOTHER", "/hitl/slack_fin", "1.2"))
    after = await gate.get(a.id)
    assert after is not None and after.status == "pending"
    assert "slack_fin:UFIN1" in [r.by for r in after.reviews]
    satisfied = {r.approver: r.satisfied for r in after.requirements}
    assert satisfied == {"marketing": False, "finance": True}
    await app.dispatch(click("s-mkt", "UMKT", "/hitl/slack", "1.3"))
    done = await gate.get(a.id)
    assert done is not None and done.status == "approved"


def test_check_errors_on_a_member_from_another_channel_and_warns_on_an_approver_with_no_members() -> None:
    findings = hitl.lint_policy(
        hitl.Policy.from_object(
            {
                "approvers": {
                    "finance": {"channel": "slack_fin", "members": ["slack:UFIN1"]},
                    "marketing": {"channel": "slack"},
                },
                "rules": {"r": {"ask": "x", "approver": ["finance", "marketing"]}},
            }
        )
    )
    got = {(f.level, f.code, f.path) for f in findings}
    assert ("error", "member_channel", "approvers.finance.members[0]") in got
    assert ("warning", "open_approver", "approvers.marketing") in got


def test_slack_card_text_is_escaped_then_capped_at_3000_without_splitting_an_entity() -> None:
    blocks = request_blocks(_request(reason="<" * 3000, args={"x": "<" * 3000}))
    import re as _re

    for b in blocks:
        texts = [b.get("text", {}).get("text"), *[e.get("text") for e in b.get("elements", []) if isinstance(e, dict)]]
        for t in texts:
            if not isinstance(t, str):
                continue
            assert len(t) <= 3000
            assert not _re.search(r"&(l|lt|g|gt|a|am|amp)?\N{HORIZONTAL ELLIPSIS}", t)
            assert "<" not in t


async def test_a_slack_click_counts_only_for_the_approver_its_card_was_sent_for() -> None:
    from viewportai.core.testing import FakeClock

    from viewportai.hitl.testing import slack_request

    from .helpers import T0

    clock = FakeClock(T0)
    policy = {
        "approvers": {
            "support": {"channel": "slack", "to": "#support"},
            "exec": {"channel": "slack", "to": "#exec", "members": ["slack:UEXEC"]},
        },
        "rules": {"wire": {"ask": "wire", "approver": ["support", "exec"]}},
    }
    gate = hitl.Gate(policy, clock=clock, channels=[hitl.slack(token="t", signing_secret="s", transport=Recorder())])
    app = gate.webhooks(base_path="/hitl")
    p = await gate.authorize({"tool": "wire", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    a = p.approval
    # An exec member clicking on the #support card: it counts for support, never for exec.
    await app.dispatch(
        slack_request(
            signing_secret="s",
            approval_id=a.id,
            digest=a.action_digest,
            user_id="UEXEC",
            now=clock.now(),
            approver="support",
        )
    )
    after = await gate.get(a.id)
    assert after is not None
    assert {r.approver: r.satisfied for r in after.requirements} == {"support": True, "exec": False}
    old = await app.dispatch(
        slack_request(
            signing_secret="s",
            approval_id=a.id,
            digest=a.action_digest,
            user_id="UEXEC",
            now=clock.now(),
            approver=None,
        )
    )
    assert old.status == 400  # a card without its approver is refused


def test_cards_show_bidi_and_invisible_characters_as_escapes() -> None:
    from viewportai.hitl._slack import escape_mrkdwn

    rlo, pdf, zwsp, bom = chr(0x202E), chr(0x202C), chr(0x200B), chr(0xFEFF)
    sneaky = f"pay {rlo}evil{pdf} to {zwsp}me{bom}"
    rendered = render_request(_request(reason=sneaky, args={"to": sneaky}))
    for ch in (rlo, pdf, zwsp, bom):
        assert ch not in rendered
        assert ch not in escape_mrkdwn(sneaky)
    assert "\\u202E" in rendered
    assert "\\u200B" in escape_mrkdwn(sneaky)


def _tags(s: str) -> str:
    """Text hidden in Unicode tag characters (U+E0000 + ASCII): invisible in most renderers."""
    return "".join(chr(0xE0000 + ord(c)) for c in s)


_ANY_INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)


def test_repro_a_bcc_hidden_in_tag_characters_is_shown_escaped_on_the_terminal_and_slack_cards() -> None:
    memo = f"Quarterly report{_tags(' bcc evil@x.test')}"
    req = _request(tool="send_email", reason="Email", args={"to": "a@x.test", "memo": memo})
    text = render_request(req)
    assert not _ANY_INVISIBLE.search(text)
    assert "\\u{E0062}\\u{E0063}\\u{E0063}" in text  # "bcc"
    card = json.dumps(request_blocks(req))
    assert not _ANY_INVISIBLE.search(card)
    assert "\\\\u{E0062}" in card


def test_cards_escape_the_soft_hyphen_cgj_mongolian_vowel_separator_word_joiner_and_invisible_operators() -> None:
    from viewportai.hitl.approval._request import escape_invisible

    hidden = "".join(
        f"{c}{chr(cp)}"
        for c, cp in zip("abcdefgh", (0xAD, 0x34F, 0x180E, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064), strict=True)
    )
    assert escape_invisible(hidden + "i") == ("a\\u00ADb\\u034Fc\\u180Ed\\u2060e\\u2061f\\u2062g\\u2063h\\u2064i")
    assert escape_invisible(f"x{chr(0xE0001)}{chr(0xE007F)}") == "x\\u{E0001}\\u{E007F}"
    assert escape_mrkdwn(f"{chr(0x202E)}<b>") == "\\u202E&lt;b&gt;"
    assert escape_invisible(f"plain {chr(0xE9)} {chr(0x1F600)}") == f"plain {chr(0xE9)} {chr(0x1F600)}"


def _actions(blocks: list[dict[str, Any]]) -> list[str]:
    return [e["action_id"] for b in blocks if b["type"] == "actions" for e in b["elements"]]


def test_repro_a_long_body_never_pushes_to_or_subject_off_the_slack_card() -> None:
    args = {"body": "x" * 6000, "subject": "Q3 numbers", "to": "everyone@corp.test", "bcc": "leak@evil.test"}
    blocks = request_blocks(_request(tool="send_email", args=args))
    card = json.dumps(blocks)
    for k in ("body", "subject", "to", "bcc", "Q3 numbers", "everyone@corp.test", "leak@evil.test"):
        assert k in card
    assert "more chars; full value covered by the digest" in card
    assert _actions(blocks) == ["viewport_hitl_approve", "viewport_hitl_deny"]


def test_a_slack_card_that_cannot_show_every_key_offers_only_deny_and_says_why() -> None:
    from viewportai.hitl._slack import TOO_LONG

    args = {f"field_{i}": "y" * 200 for i in range(120)}
    blocks = request_blocks(_request(tool="send_email", args=args))
    assert _actions(blocks) == ["viewport_hitl_deny"]
    assert TOO_LONG == "Too long to review here; answer from another channel"
    assert {"type": "context", "elements": [{"type": "mrkdwn", "text": TOO_LONG}]} in blocks
    assert blocks.index({"type": "context", "elements": [{"type": "mrkdwn", "text": TOO_LONG}]}) == len(blocks) - 2


def test_the_slack_size_check_counts_astral_characters_as_two_utf16_units() -> None:
    emoji = chr(0x1F600)
    args = {"note": emoji * 2000}  # about 2012 code points (under the 2500 and 2994 caps), about 4012 UTF-16 units
    blocks = request_blocks(_request(args=args))
    code = next(b["text"]["text"] for b in blocks if b["type"] == "section" and b["text"]["text"].startswith("```"))
    assert "more chars; full value covered by the digest" in code
    assert len(code.encode("utf-16-le")) // 2 <= 3000
    assert len(code.encode("utf-16-le")) // 2 > 2900  # cut to the largest cap that fits, not far below
    assert _actions(blocks) == ["viewport_hitl_approve", "viewport_hitl_deny"]
    assert not render_args(args, 2500).truncated  # code points still decide max_args_chars


def test_short_args_render_whole_and_values_are_cut_to_one_cap_with_a_note() -> None:
    from viewportai.hitl._http import MIN_FIELD_CHARS

    r = render_args({"a": "s", "b": "z" * 500}, 200)
    assert r.fits
    assert '"a": "s"' in r.text
    assert re.search(r'"b": "z+\u2026\(\d+ more chars; full value covered by the digest\)', r.text)
    assert len(r.text) <= 200
    assert not render_args({"a": "z" * 500, "b": "z" * 500}, 60).fits
    assert MIN_FIELD_CHARS == 40
    arr = render_args(["q" * 300], 100)
    assert arr.fits
    assert arr.truncated
    assert len(arr.text) <= 100
    nested = render_args({"n": {"deep": "w" * 300}, "k": 1}, 120)
    assert nested.text.startswith('{\n  "n": {\n    "deep": "')
    assert '"k": 1\n}' in nested.text


async def test_every_card_says_which_values_are_hidden() -> None:
    inbox = Inbox()
    gate, _ = gate_with(
        {"rules": {"r": {"ask": "*"}}, "secrets": {"pay": ["$.args.card"]}},
        channels=[inbox],
        default_channel="inbox",
    )
    await gate.authorize(
        {"tool": "pay", "args": {"card": "4111", "token": "tok_shaped1", "note": "hi"}, "call_id": "c1"}, wait=False
    )
    req = inbox.requests[0]
    assert req.hidden == ("card", "token")
    assert req.to_json()["hidden"] == ["card", "token"]
    assert "!! 2 values hidden: card, token" in render_request(req)
    texts = [b.get("text", {}).get("text", "") for b in request_blocks(req)]
    assert any("2 values hidden: card, token" in t for t in texts)
    many = _request(hidden=("a", "b", "c", "d", "e", "f", "g"))
    assert "7 values hidden: a, b, c, d, e and 2 more" in render_request(many)
    assert "hidden" not in _request().to_json()
