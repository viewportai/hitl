# Hook outputs are TypedDict unions; tests read them as plain mappings.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false, reportUnknownVariableType=false
# pyright: reportTypedDictNotRequiredAccess=false

from __future__ import annotations

import asyncio
import contextlib
import re
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any, cast

import pytest
from claude_agent_sdk import (
    ClaudeAgentOptions,
    PermissionResultAllow,
    PermissionResultDeny,
    ResultMessage,
    ToolPermissionContext,
    tool,
)
from claude_agent_sdk.types import (
    PermissionRuleValue,
    PermissionUpdate,
    PostToolUseFailureHookInput,
    PostToolUseHookInput,
    PreToolUseHookInput,
)

from viewportai import hitl
from viewportai.hitl import claude_agent_sdk as cas

from .helpers import Inbox, gate_with, until

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, AsyncIterator

    from claude_agent_sdk import HookContext, HookJSONOutput, SdkMcpTool

POLICY: dict[str, Any] = {
    "approvers": {"finance": {"channel": "inbox", "timeout": "4h"}},
    "rules": {
        "reads": {"allow": "Read"},
        "bash": {"ask": "Bash", "approver": "finance", "reason": "Shell needs a human"},
        "refunds": {"allow": "mcp__payments__issue_refund"},
        "large-refunds": {
            "ask": "mcp__payments__issue_refund",
            "when": {"args": {"amount": {"gt": 50}}},
            "approver": "finance",
            "reason": "Refunds over $50 need finance",
            "edits": True,
        },
        "no-deletes": {"deny": "mcp__payments__delete_*", "reason": "Deleting is never allowed"},
    },
}

CTX: HookContext = {"signal": None}
REFUND = "mcp__payments__issue_refund"


def pre_input(tool_name: str, args: dict[str, Any], tuid: str = "toolu_1", session: str = "s-1") -> Any:
    data: PreToolUseHookInput = {
        "hook_event_name": "PreToolUse",
        "session_id": session,
        "transcript_path": "/tmp/t.jsonl",
        "cwd": "/work",
        "permission_mode": "default",
        "tool_name": tool_name,
        "tool_input": args,
        "tool_use_id": tuid,
    }
    return data


def post_input(tool_name: str, tuid: str = "toolu_1") -> Any:
    data: PostToolUseHookInput = {
        "hook_event_name": "PostToolUse",
        "session_id": "s-1",
        "transcript_path": "/tmp/t.jsonl",
        "cwd": "/work",
        "tool_name": tool_name,
        "tool_input": {},
        "tool_response": "ok",
        "tool_use_id": tuid,
    }
    return data


def failure_input(tool_name: str, tuid: str = "toolu_1") -> Any:
    data: PostToolUseFailureHookInput = {
        "hook_event_name": "PostToolUseFailure",
        "session_id": "s-1",
        "transcript_path": "/tmp/t.jsonl",
        "cwd": "/work",
        "tool_name": tool_name,
        "tool_input": {},
        "tool_use_id": tuid,
        "error": "exit 1",
    }
    return data


def decision(out: HookJSONOutput) -> dict[str, Any]:
    return cast("dict[str, Any]", out).get("hookSpecificOutput", {})


class World:
    def __init__(self) -> None:
        self.inbox = Inbox()
        self.gate, self.clock = gate_with(POLICY, channels=[self.inbox])
        self.ran: list[dict[str, Any]] = []

        @tool("issue_refund", "Refund an order", {"order_id": str, "amount": float})
        async def issue_refund(args: dict[str, Any]) -> dict[str, Any]:
            self.ran.append(args)
            return {"content": [{"type": "text", "text": "refunded"}]}

        self.refund_def = issue_refund

    def refund(self) -> SdkMcpTool[Any]:
        [t] = cas.tools(self.gate, [self.refund_def], server="payments")
        return t

    async def handler(self, t: SdkMcpTool[Any], args: dict[str, Any]) -> dict[str, Any]:
        return await t.handler(args)

    async def until_asked(self, n: int = 1) -> str:
        await until(lambda: len(self.inbox.requests) >= n, "the approval request to be delivered")
        return self.inbox.requests[n - 1].approval_id


@pytest.fixture
def world() -> World:
    return World()


def hook_fns(h: Any) -> tuple[Any, Any, Any]:
    return h["PreToolUse"][0].hooks[0], h["PostToolUse"][0].hooks[0], h["PostToolUseFailure"][0].hooks[0]


# ---------------------------------------------------------------- hooks()


def test_hooks_shape_fails_closed_and_registers_with_no_matcher(world: World) -> None:
    h = cas.hooks(world.gate, only=["mcp__payments__*", "Ba?h", "x[ab]y", "a\\*b", "k[!\\]]z", "q[]]"])
    pre = h["PreToolUse"][0]
    assert pre.on_failure == "block"
    # The finance approver waits up to 4h: the hook outlives it by 30 s.
    assert pre.timeout == 14_430
    assert cas.hooks(world.gate, timeout=60)["PreToolUse"][0].timeout == 60
    assert cas.default_hook_timeout_s(hitl.Gate({"x": "ask"}, default_timeout="10m")) == 630
    assert cas.default_hook_timeout_s(hitl.Gate(policy_resolver=lambda t: {})) == 3630
    # No matcher: every call reaches the hooks, which filter with core's glob (a regex there could miss names).
    assert pre.matcher is None
    assert h["PostToolUse"][0].matcher is None
    assert cas.hooks(world.gate)["PreToolUse"][0].matcher is None
    assert cas.hooks(world.gate, only=[])["PreToolUse"][0].matcher is None
    with pytest.raises(hitl.HitlError):
        cas.hooks(world.gate, only="c[d")
    with pytest.raises(hitl.HitlError):
        cas.hooks(world.gate, mode="later")  # type: ignore[arg-type]


async def test_allow_returns_the_frozen_args_and_settles_after_the_tool(world: World) -> None:
    pre, post, _ = hook_fns(cas.hooks(world.gate))
    out = decision(await pre(pre_input("Read", {"file_path": "a.txt"}), "toolu_1", CTX))
    assert out == {"hookEventName": "PreToolUse", "permissionDecision": "allow", "updatedInput": {"file_path": "a.txt"}}
    assert await post(post_input("Read"), "toolu_1", CTX) == {}
    # Unknown ids and other events are ignored.
    assert await post(post_input("Read", "toolu_x"), "toolu_x", CTX) == {}
    assert await post(pre_input("Read", {}), "toolu_1", CTX) == {}


async def test_deny_returns_the_reason_and_the_tool_never_runs(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate))
    out = decision(await pre(pre_input("mcp__payments__delete_user", {"id": "u1"}), "toolu_1", CTX))
    assert out["permissionDecision"] == "deny"
    assert out["permissionDecisionReason"] == "Deleting is never allowed"


async def test_tools_outside_only_are_left_to_claude(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate, only="mcp__payments__*"))
    assert await pre(pre_input("Bash", {"command": "rm -rf /"}), "toolu_1", CTX) == {}


def _selected(matcher: str | None, name: str) -> bool:
    """How Claude Code selects a hook group for a tool name: no matcher (or "*", "") selects every call; a matcher
    of exact-match characters compares names; anything else is an unanchored JavaScript regex (``RegExp.test``)."""
    if matcher in (None, "", "*"):
        return True
    assert matcher is not None
    if re.fullmatch(r"[A-Za-z0-9_\- ,|]+", matcher):
        return name in {x.strip() for x in re.split(r"[|,]", matcher)}
    return re.search(matcher, name) is not None


@pytest.mark.parametrize(
    ("only", "name"),
    [
        ("fs/*", "x/../fs/write_file"),
        ("fs/*", "./fs/write"),
        ("fs/*", "fs//write"),
        ("fs/*", "fs/write\nx"),
        ("mcp__db__*", "mcp__db__drop\nx"),
    ],
)
async def test_every_name_core_s_glob_matches_reaches_the_hook_and_is_gated(world: World, only: str, name: str) -> None:
    h = cas.hooks(world.gate, only=only)
    assert all(_selected(m.matcher, name) for m in h["PreToolUse"])  # Claude Code calls the hook for this name
    pre, _, _ = hook_fns(h)
    assert await pre(pre_input(name, {}), "toolu_1", CTX) != {}  # gated: the policy decides


async def test_a_name_the_only_glob_cannot_decide_is_gated_not_left_to_claude(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate, only="mcp/*"))
    assert await pre(pre_input("other/tool", {}), "toolu_1", CTX) == {}  # surely outside: Claude's own permissions
    out = await pre(pre_input("mcp/../../secrets", {}), "toolu_2", CTX)  # climbs above the root: undecidable
    assert out != {}  # gated: the policy decides (no rule covers it, so it is denied)


async def test_wait_mode_asks_then_runs_the_wrapped_tool_once_with_approved_args(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate, only="mcp__payments__*"))
    refund = world.refund()
    task = asyncio.create_task(pre(pre_input(REFUND, {"order_id": "A-1", "amount": 900}), "toolu_1", CTX))
    aid = await world.until_asked()
    approval = await world.gate.get(aid)
    assert approval is not None
    assert approval.resume == {
        "adapter": "claude-agent-sdk",
        "session_id": "s-1",
        "tool_use_id": "toolu_1",
        "permission_mode": "default",
        "cwd": "/work",
    }
    assert approval.idempotency_key.startswith("claude-agent-sdk:s-1:toolu_1:")
    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    out = decision(await task)
    assert out["permissionDecision"] == "allow"
    args = out["updatedInput"]
    result = await world.handler(refund, args)
    assert result == {"content": [{"type": "text", "text": "refunded"}]}
    assert world.ran == [{"order_id": "A-1", "amount": 900}]
    done = await world.gate.get(aid)
    assert done is not None
    assert done.consumed_at is not None
    # Replaying the handler call finds no ticket: refused, never run twice.
    again = await world.handler(refund, args)
    assert again["is_error"] is True
    assert world.ran == [{"order_id": "A-1", "amount": 900}]


async def test_wait_mode_deny_returns_the_reviewers_message(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate))
    task = asyncio.create_task(pre(pre_input("Bash", {"command": "ls"}), "toolu_1", CTX))
    aid = await world.until_asked()
    await world.gate.respond(aid, hitl.deny(by="inbox:dana", message="Not on prod"))
    out = decision(await task)
    assert out["permissionDecision"] == "deny"
    assert out["permissionDecisionReason"] == "Not on prod"


async def test_args_tampered_after_approval_are_refused_without_a_new_approval(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate, only="mcp__payments__*"))
    refund = world.refund()
    task = asyncio.create_task(pre(pre_input(REFUND, {"order_id": "A-1", "amount": 900}), "toolu_1", CTX))
    await world.gate.respond(await world.until_asked(), hitl.approve(by="inbox:dana"))
    assert decision(await task)["permissionDecision"] == "allow"
    result = await world.handler(refund, {"order_id": "A-1", "amount": 9000})
    assert result["is_error"] is True
    assert "differs from what was approved" in result["content"][0]["text"]
    assert world.ran == []
    assert len(world.inbox.requests) == 1
    pending = [a async for a in world.gate.pending()]
    assert pending == []


async def test_edited_args_reach_the_tool(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate, only="mcp__payments__*"))
    refund = world.refund()
    task = asyncio.create_task(pre(pre_input(REFUND, {"order_id": "A-1", "amount": 900}), "toolu_1", CTX))
    await world.gate.respond(
        await world.until_asked(), hitl.approve(by="inbox:dana", edited_args={"order_id": "A-1", "amount": 400})
    )
    out = decision(await task)
    assert out["updatedInput"] == {"order_id": "A-1", "amount": 400}
    await world.handler(refund, out["updatedInput"])
    assert world.ran == [{"order_id": "A-1", "amount": 400}]
    # The handler redeemed the edit by its granted digest: a replay has no ticket, and nothing new is asked.
    again = await world.handler(refund, out["updatedInput"])
    assert again["is_error"] and world.ran == [{"order_id": "A-1", "amount": 400}]
    assert len(world.inbox.requests) == 1


async def test_suspend_defers_then_the_resumed_hook_reads_the_store(world: World) -> None:
    pre, post, _ = hook_fns(cas.hooks(world.gate, mode="suspend"))
    first = decision(await pre(pre_input("Bash", {"command": "ls"}), "toolu_1", CTX))
    assert first["permissionDecision"] == "defer"
    aid = world.inbox.requests[0].approval_id
    assert first["permissionDecisionReason"] == f"Waiting for approval {aid}"
    # Resumed too early: defers again, nothing is re-delivered.
    assert decision(await pre(pre_input("Bash", {"command": "ls"}), "toolu_1", CTX))["permissionDecision"] == "defer"
    assert len(world.inbox.requests) == 1
    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    resumed = decision(await pre(pre_input("Bash", {"command": "ls"}), "toolu_1", CTX))
    assert resumed["permissionDecision"] == "allow"
    await post(post_input("Bash"), "toolu_1", CTX)
    # A replay of the consumed approval is refused.
    replay = decision(await pre(pre_input("Bash", {"command": "ls"}), "toolu_1", CTX))
    assert replay["permissionDecision"] == "deny"
    assert replay["permissionDecisionReason"] == "This approval was already used"


async def test_suspend_falls_back_to_wait_with_several_calls_in_flight(world: World) -> None:
    pre, _, failure = hook_fns(cas.hooks(world.gate, mode="suspend"))
    first = asyncio.create_task(pre(pre_input("Bash", {"command": "ls"}, "toolu_1"), "toolu_1", CTX))
    second = asyncio.create_task(pre(pre_input("Bash", {"command": "pwd"}, "toolu_2"), "toolu_2", CTX))
    a1 = await world.until_asked(1)
    a2 = await world.until_asked(2)
    await world.gate.respond(a1, hitl.approve(by="inbox:dana"))
    await world.gate.respond(a2, hitl.approve(by="inbox:dana"))
    outs = [decision(await first), decision(await second)]
    # The second call started while the first was in flight, so neither deferred (Claude would ignore it): both waited.
    assert [o["permissionDecision"] for o in outs] == ["allow", "allow"]
    assert await failure(failure_input("Bash", "toolu_2"), "toolu_2", CTX) == {}


async def test_a_call_without_a_tool_use_id_is_denied(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate))
    data = pre_input("Read", {"file_path": "a"})
    data["tool_use_id"] = ""
    assert decision(await pre(data, None, CTX))["permissionDecision"] == "deny"
    assert await pre(post_input("Read"), "toolu_1", CTX) == {}


async def test_store_errors_deny(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    async def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("db down")

    monkeypatch.setattr(world.gate.store, "find_by_key", broken)
    pre, _, _ = hook_fns(cas.hooks(world.gate))
    out = decision(await pre(pre_input("Bash", {"command": "ls"}), "toolu_1", CTX))
    assert out["permissionDecision"] == "deny"
    assert out["permissionDecisionReason"] == "The approval store is unavailable"


async def test_hook_errors_deny(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("bug")

    monkeypatch.setattr(world.gate, "authorize", boom)
    pre, _, _ = hook_fns(cas.hooks(world.gate))
    out = decision(await pre(pre_input("Read", {"file_path": "a"}), "toolu_1", CTX))
    assert out["permissionDecision"] == "deny"
    assert out["permissionDecisionReason"] == "Not approved: the approval check failed, so the call was denied"


async def test_settling_failures_never_raise(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    pre, _, failure = hook_fns(cas.hooks(world.gate))
    await pre(pre_input("Read", {"file_path": "a"}), "toolu_1", CTX)

    async def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("receipts down")

    auth = cas._state_of(world.gate).unsettled["toolu_1"]  # pyright: ignore[reportPrivateUsage]
    monkeypatch.setattr(auth, "_settle", broken)
    assert await failure(failure_input("Read"), "toolu_1", CTX) == {}


async def test_action_fields_reach_the_action(world: World) -> None:
    seen: list[cas.ClaudeToolCall] = []

    def fields(c: cas.ClaudeToolCall) -> cas.ActionFields:
        seen.append(c)
        return {"actor": hitl.Actor(id="u-1"), "tenant": "acme", "resource": "box:1", "context": {"plan": "pro"}}

    pre, _, _ = hook_fns(cas.hooks(world.gate, action=fields))
    task = asyncio.create_task(pre(pre_input("Bash", {"command": "ls"}), "toolu_1", CTX))
    approval = await world.gate.get(await world.until_asked())
    assert approval is not None
    assert approval.action.tenant == "acme"
    assert approval.action.resource == "box:1"
    assert approval.action.context == {"plan": "pro", "session_id": "s-1"}
    assert seen[0].session_id == "s-1"
    await world.gate.respond(approval.id, hitl.deny(by="inbox:dana"))
    await task


# ---------------------------------------------------------------- tools()


async def test_tools_without_hooks_gate_in_wait_mode(world: World) -> None:
    refund = world.refund()
    ok = await world.handler(refund, {"order_id": "A-1", "amount": 20})
    assert ok["content"][0]["text"] == "refunded"
    task = asyncio.create_task(world.handler(refund, {"order_id": "A-2", "amount": 900}))
    await world.gate.respond(await world.until_asked(), hitl.deny(by="inbox:dana", message="no"))
    denied = await task
    assert denied == {"content": [{"type": "text", "text": "no"}], "is_error": True}
    assert world.ran == [{"order_id": "A-1", "amount": 20}]


async def test_tools_are_wrapped_once_and_need_a_server(world: World) -> None:
    [once] = cas.tools(world.gate, [world.refund_def], server="payments")
    assert cas.tools(world.gate, [once], server="payments")[0] is once
    with pytest.raises(hitl.HitlError):
        cas.tools(world.gate, [world.refund_def], server="")


async def test_tool_failures_release_and_errors_propagate(world: World) -> None:
    @tool("flaky", "Fails", {"n": int})
    async def flaky(args: dict[str, Any]) -> dict[str, Any]:
        if args["n"] == 1:
            raise RuntimeError("boom")
        return {"content": [], "is_error": True}

    gate, _ = gate_with({"rules": {"all": {"allow": "*"}}})
    [t] = cas.tools(gate, [flaky], server="s")
    with pytest.raises(RuntimeError, match="boom"):
        await t.handler({"n": 1})
    assert (await t.handler({"n": 2}))["is_error"] is True


async def test_wrapper_errors_deny(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*args: Any, **kwargs: Any) -> Any:
        raise hitl.HitlError("hitl.contention", "x")

    monkeypatch.setattr(world.gate, "authorize", boom)
    out = await world.handler(world.refund(), {"order_id": "A-1", "amount": 1})
    assert out["content"][0]["text"] == "Not approved: hitl.contention"


async def test_non_object_args_are_refused(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate))
    gate, _ = gate_with({"rules": {"all": {"allow": "*"}}})
    pre, _, _ = hook_fns(cas.hooks(gate))
    data = pre_input("Read", {})
    data["tool_input"] = [1, 2]
    out = decision(await pre(data, "toolu_1", CTX))
    assert out["permissionDecisionReason"] == "Not approved: tool input must be an object"


# ---------------------------------------------------------------- can_use_tool


def permission_context(tuid: str | None = "toolu_1", suggestions: list[PermissionUpdate] | None = None) -> Any:
    return ToolPermissionContext(tool_use_id=tuid, suggestions=suggestions or [])


async def test_can_use_tool_allows_denies_and_ships_the_keep_alive_hook(world: World) -> None:
    permit = cas.can_use_tool(world.gate)
    hooks = permit.hooks["PreToolUse"][0]
    assert hooks.matcher is None
    assert await hooks.hooks[0](pre_input("Read", {}), "toolu_1", CTX) == {"continue_": True}
    allowed = await permit("Read", {"file_path": "a"}, permission_context())
    assert isinstance(allowed, PermissionResultAllow)
    assert allowed.updated_input == {"file_path": "a"}
    denied = await permit("mcp__payments__delete_user", {}, permission_context())
    assert isinstance(denied, PermissionResultDeny)
    assert denied.message == "Deleting is never allowed"
    assert isinstance(await permit("Read", {}, permission_context(None)), PermissionResultDeny)


async def test_can_use_tool_never_installs_claude_allow_rules_and_hands_wrapped_tools_a_ticket(world: World) -> None:
    permit = cas.can_use_tool(world.gate)
    refund = world.refund()
    suggestion = PermissionUpdate(
        type="addRules", rules=[PermissionRuleValue(tool_name=REFUND)], behavior="allow", destination="localSettings"
    )
    other = PermissionUpdate(type="setMode", mode="acceptEdits")
    task = asyncio.create_task(
        permit(REFUND, {"order_id": "A-1", "amount": 900}, permission_context(suggestions=[suggestion, other]))
    )
    await world.gate.respond(
        await world.until_asked(),
        hitl.approve(by="inbox:dana", remember={"scope": "session", "match": "tool"}),
    )
    out = await task
    assert isinstance(out, PermissionResultAllow)
    assert out.updated_permissions is None
    await world.handler(refund, {"order_id": "A-1", "amount": 900})
    assert world.ran == [{"order_id": "A-1", "amount": 900}]


def _shell_gate() -> tuple[hitl.Gate, Inbox]:
    inbox = Inbox()
    policy = {
        "approvers": {"ops": {"channel": "inbox"}},
        "rules": {
            "shell": {"ask": "Bash", "approver": "ops"},
            "no-rm": {"deny": "Bash", "when": {"args": {"command": {"contains": "rm -rf"}}}, "reason": "Never rm -rf"},
        },
    }
    gate, _ = gate_with(policy, channels=[inbox])
    return gate, inbox


ALLOW_BASH = PermissionUpdate(
    type="addRules", rules=[PermissionRuleValue(tool_name="Bash")], behavior="allow", destination="session"
)


async def test_a_session_grant_lives_in_the_gate_and_never_lets_a_denied_command_through() -> None:
    gate, inbox = _shell_gate()
    permit = cas.can_use_tool(gate, session="sess-1")
    task = asyncio.create_task(permit("Bash", {"command": "ls"}, permission_context(suggestions=[ALLOW_BASH])))
    await until(lambda: inbox.requests, "the approval request to be delivered")
    await gate.respond(
        inbox.requests[0].approval_id, hitl.approve(by="inbox:dana", remember={"scope": "session", "match": "tool"})
    )
    out = await task
    assert isinstance(out, PermissionResultAllow)
    assert out.updated_permissions is None  # Claude keeps asking, so the gate's deny rules keep applying
    # The grant lives in the gate: the next Bash call in this session runs without asking...
    again = await permit("Bash", {"command": "pwd"}, permission_context("toolu_2", suggestions=[ALLOW_BASH]))
    assert isinstance(again, PermissionResultAllow)
    assert len(inbox.requests) == 1
    # ...and the deny rule still applies.
    later = await permit("Bash", {"command": "rm -rf /tmp/x"}, permission_context("toolu_3", suggestions=[ALLOW_BASH]))
    assert isinstance(later, PermissionResultDeny)
    assert later.message == "Never rm -rf"


async def test_without_a_session_the_grant_is_not_stored_and_the_next_call_is_asked_again() -> None:
    gate, inbox = _shell_gate()
    permit = cas.can_use_tool(gate)
    task = asyncio.create_task(permit("Bash", {"command": "ls"}, permission_context()))
    await until(lambda: inbox.requests, "the approval request to be delivered")
    await gate.respond(
        inbox.requests[0].approval_id, hitl.approve(by="inbox:dana", remember={"scope": "session", "match": "tool"})
    )
    out = await task
    assert isinstance(out, PermissionResultAllow)
    assert out.updated_permissions is None
    second = asyncio.create_task(permit("Bash", {"command": "pwd"}, permission_context("toolu_2")))
    await until(lambda: len(inbox.requests) == 2, "a new approval request")
    second.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await second


async def test_can_use_tool_fails_closed(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("bug")

    gate, _ = gate_with({"rules": {"all": {"allow": "*"}}})
    permit = cas.can_use_tool(gate)
    assert isinstance(await permit("Read", cast("Any", [1]), permission_context()), PermissionResultDeny)
    monkeypatch.setattr(gate, "authorize", boom)
    out = await permit("Read", {}, permission_context())
    assert isinstance(out, PermissionResultDeny)
    assert out.message.startswith("Not approved")


# ---------------------------------------------------------------- resumer()


class FakeClient:
    def __init__(self, options: ClaudeAgentOptions, log: list[ClaudeAgentOptions]) -> None:
        self.options = options
        log.append(options)

    async def receive_response(self) -> AsyncIterator[Any]:
        yield ResultMessage(
            subtype="success", duration_ms=1, duration_api_ms=1, is_error=False, num_turns=1, session_id="s-1"
        )


async def test_resumer_resumes_the_session_with_its_permission_mode(world: World) -> None:
    opened: list[ClaudeAgentOptions] = []
    messages: list[Any] = []

    @asynccontextmanager
    async def factory(options: ClaudeAgentOptions) -> AsyncGenerator[FakeClient]:
        yield FakeClient(options, opened)

    world.gate.on_decided(
        cas.resumer(
            options=ClaudeAgentOptions(model="claude-sonnet-4-5"),
            client=factory,
            on_message=lambda m, a: messages.append(m),
            background=False,
        )
    )
    pre, _, _ = hook_fns(cas.hooks(world.gate, mode="suspend"))
    await pre(pre_input("Bash", {"command": "ls"}), "toolu_1", CTX)
    await world.gate.respond(world.inbox.requests[0].approval_id, hitl.approve(by="inbox:dana"))
    assert len(opened) == 1
    assert opened[0].resume == "s-1"
    assert opened[0].permission_mode == "default"
    assert opened[0].cwd == "/work"
    assert opened[0].model == "claude-sonnet-4-5"
    assert isinstance(messages[0], ResultMessage)


async def test_resumer_background_errors_and_foreign_approvals() -> None:
    errors: list[str] = []

    @asynccontextmanager
    async def broken(options: ClaudeAgentOptions) -> AsyncGenerator[FakeClient]:
        raise RuntimeError("cli missing")
        yield FakeClient(options, [])  # pragma: no cover

    hook = cas.resumer(client=broken, on_error=lambda e, a: errors.append(str(e)))
    await hook(hitl.testing.sample_approval(resume={"adapter": "claude-agent-sdk", "session_id": "s-9"}))
    await until(lambda: errors, "the resumer to report its error")
    assert errors == ["cli missing"]
    await hook(hitl.testing.sample_approval(resume={"adapter": "langgraph", "thread_id": "t"}))
    await hook(hitl.testing.sample_approval(resume=None))
    assert errors == ["cli missing"]


# ---------------------------------------------------------------- hook timeout


async def test_a_waiting_hook_denies_with_hook_timeout_ten_seconds_before_its_timeout(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate, only="mcp__payments__*", timeout=60))
    task = asyncio.create_task(pre(pre_input(REFUND, {"order_id": "A-9", "amount": 900}, "t9"), "t9", CTX))
    await world.until_asked()
    world.clock.advance(49_000)
    for _ in range(50):
        await asyncio.sleep(0)
    assert not task.done()
    world.clock.advance(1_000)
    out = decision(await task)
    assert out["permissionDecision"] == "deny"
    assert "hitl.hook_timeout" in out["permissionDecisionReason"]


# ---------------------------------------------------------------- tickets carry their session


async def test_identical_calls_from_two_sessions_are_refused_by_an_unbound_server(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate, only="mcp__payments__*"))
    refund = world.refund()
    args = {"order_id": "A-1", "amount": 20}
    for tuid, session in (("t-a", "s-a"), ("t-b", "s-b")):
        out = decision(await pre(pre_input(REFUND, args, tuid, session), tuid, CTX))
        assert out["permissionDecision"] == "allow"
    result = await world.handler(refund, args)
    assert result["is_error"] is True
    assert "hitl.ticket_ambiguous" in result["content"][0]["text"]
    assert world.ran == []


async def test_a_server_bound_to_a_session_takes_only_its_sessions_ticket(world: World) -> None:
    pre, _, _ = hook_fns(cas.hooks(world.gate, only="mcp__payments__*"))
    [for_a] = cas.tools(world.gate, [world.refund_def], server="payments", session="s-a")
    [for_b] = cas.tools(world.gate, [world.refund_def], server="payments", session="s-b")
    args = {"order_id": "A-1", "amount": 20}
    await pre(pre_input(REFUND, args, "t-a", "s-a"), "t-a", CTX)
    assert (await world.handler(for_b, args))["is_error"] is True  # s-b has no ticket yet
    await pre(pre_input(REFUND, args, "t-b", "s-b"), "t-b", CTX)
    assert (await world.handler(for_a, args)) == {"content": [{"type": "text", "text": "refunded"}]}
    assert (await world.handler(for_b, args)) == {"content": [{"type": "text", "text": "refunded"}]}
    assert len(world.ran) == 2
    # Each session's ticket was used once: a replay in either finds none.
    assert (await world.handler(for_a, args))["is_error"] is True
    # Re-wrapping for another session wraps the original handler, not the bound wrapper.
    [again] = cas.tools(world.gate, [for_a], server="payments", session="s-c")
    assert again is not for_a


async def test_a_bound_server_never_takes_a_session_less_ticket(world: World) -> None:
    """Tickets from can_use_tool carry no session, so only an unbound server takes them."""
    allow = cas.can_use_tool(world.gate)
    cas.hooks(world.gate, only="mcp__payments__*")  # the tool is covered, so a call without a ticket is refused
    [bound] = cas.tools(world.gate, [world.refund_def], server="payments", session="s-a")
    [unbound] = cas.tools(world.gate, [world.refund_def], server="payments")
    args = {"order_id": "A-1", "amount": 20}
    res = await allow(REFUND, args, permission_context("t-x"))
    assert isinstance(res, PermissionResultAllow)
    assert (await world.handler(bound, args))["is_error"] is True
    assert world.ran == []
    assert (await world.handler(unbound, args)) == {"content": [{"type": "text", "text": "refunded"}]}
    assert world.ran == [args]
