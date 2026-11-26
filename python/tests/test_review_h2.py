"""Review H2: one review satisfies one requirement; distinct people; links only for web approvers."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from viewportai import hitl
from viewportai.hitl.web import web
from viewportai.hitl.webhook import webhook

from .helpers import Inbox, gate_with


def test_explain_lists_every_rule_merged_into_a_requirement() -> None:
    p = hitl.Policy.from_object(
        {
            "approvers": {"owner": {"channel": "inbox"}},
            "rules": {
                "outbound-texts": {"ask": "send_sms", "approver": "owner"},
                "texts-per-customer": {"ask": "send_sms", "approver": "owner"},
            },
        }
    )
    assert "needs: owner x1 (outbound-texts, texts-per-customer)" in p.evaluate({"tool": "send_sms"}).explain()


def test_rules_routing_to_one_approver_merge_into_one_requirement() -> None:
    p = hitl.Policy.from_object(
        {
            "approvers": {"finance": {"channel": "inbox"}},
            "rules": {
                "a": {"ask": "pay", "approver": "finance"},
                "b": {"ask": "pay", "approver": "finance", "quorum": 2},
            },
        }
    )
    [req] = p.evaluate({"tool": "pay"}, hitl.Facts()).requirements
    assert req.to_json() == {"rule": "a", "approver": "finance", "quorum": 2, "satisfied": False, "rules": ["a", "b"]}


async def test_two_approvers_need_two_people() -> None:
    policy = {
        "approvers": {"support": {"channel": "inbox"}, "finance": {"channel": "inbox"}},
        "rules": {"r": {"ask": "pay", "approver": ["support", "finance"]}},
    }
    gate, _ = gate_with(policy, channels=[Inbox()])
    p = await gate.authorize({"tool": "pay", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    aid = p.approval.id
    for _ in range(2):
        assert (await gate.respond(aid, hitl.approve(by="inbox:dana"))).status == "accepted"
        got = await gate.get(aid)
        assert got is not None and got.status == "pending"
    await gate.respond(aid, hitl.approve(by="inbox:bob"))
    got = await gate.get(aid)
    assert got is not None and got.status == "approved"


async def test_an_identities_resolver_makes_two_accounts_of_one_person_count_once() -> None:
    policy = {
        "approvers": {"board": {"channel": "inbox", "quorum": 2}},
        "rules": {"r": {"ask": "pay", "approver": "board"}},
    }

    async def resolve(p: str) -> str:
        return "inbox:dana" if p == "inbox:dana2" else p

    gate, _ = gate_with(policy, channels=[Inbox()], identities=resolve)
    p = await gate.authorize({"tool": "pay", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    await gate.respond(p.approval.id, hitl.approve(by="inbox:dana"))
    await gate.respond(p.approval.id, hitl.approve(by="inbox:dana2"))
    got = await gate.get(p.approval.id)
    assert got is not None and got.status == "pending"
    assert got.reviews[1].identity == "inbox:dana"


async def test_a_web_link_review_counts_only_for_its_approver() -> None:
    w = web(base_url="https://approve.example/a", secret="s")
    policy = {
        "approvers": {"support": {"channel": "web"}, "finance": {"channel": "web"}},
        "rules": {"r": {"ask": "pay", "approver": ["support", "finance"]}},
    }
    gate, clock = gate_with(policy, channels=[w])
    w._now = clock.now  # pyright: ignore[reportPrivateUsage]
    p = await gate.authorize({"tool": "pay", "call_id": "c1"}, wait=False)
    assert p.approval is not None
    url = w.link(gate.request(p.approval, "finance"), answer="approve", subject="dana")
    token = parse_qs(urlsplit(url).query)["token"][0]
    res = await gate.webhooks().handle(
        "POST", "/web", {"content-type": "application/x-www-form-urlencoded"}, urlencode({"token": token})
    )
    assert json.loads(res.body)["status"] == "accepted"
    after = await gate.get(p.approval.id)
    assert after is not None
    assert [(r.approver, r.satisfied) for r in after.requirements] == [("support", False), ("finance", True)]


async def test_a_quorum_over_one_shared_webhook_secret_is_a_load_error() -> None:
    """N6 (was a warning)."""
    p = hitl.Policy.from_object(
        {"approvers": {"ops": {"channel": "hooks", "quorum": 2}}, "rules": {"r": {"ask": "x", "approver": "ops"}}}
    )
    hooks: Any = webhook(name="hooks", secret="s")
    found = [(f.level, f.code) for f in hitl.lint_policy(p, channel_kinds={"hooks": hooks.kind})]
    assert ("error", "shared_secret_quorum") in found
    with pytest.raises(hitl.PolicyError) as err:
        hitl.Gate(
            {
                "approvers": {"ops": {"channel": "webhook", "quorum": 2}},
                "rules": {"r": {"ask": "x", "approver": "ops"}},
            },
            channels=[webhook(secret="s")],
        )
    assert [i.code for i in err.value.issues] == ["shared_secret_quorum"]


def test_json_text_failing_an_object_condition_is_unknown_so_deny_and_ask_apply() -> None:
    p = hitl.Policy.from_object(
        {
            "rules": {
                "ok": {"allow": "pay"},
                "no-objects": {"deny": "pay", "when": {"args": {"payload": {"json_schema": {"type": "object"}}}}},
                "check-objects": {"ask": "ship", "when": {"args": {"payload": {"json_schema": {"type": "object"}}}}},
                "ships": {"allow": "ship"},
            }
        }
    )
    assert p.evaluate({"tool": "pay", "args": {"payload": '{"a":1}'}}, hitl.Facts()).effect == "deny"
    assert p.evaluate({"tool": "pay", "args": {"payload": "plain"}}, hitl.Facts()).effect == "allow"
    assert p.evaluate({"tool": "ship", "args": {"payload": "[1,2]"}}, hitl.Facts()).effect == "ask"
