# The Agents SDK's item unions are wide; tests read plain fields off them.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false, reportUnknownVariableType=false
# pyright: reportUnknownLambdaType=false

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents import Agent, FunctionTool, Model, ModelResponse, Usage, function_tool, set_tracing_disabled
from agents.items import ToolCallOutputItem
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText
from viewportai.core import tool as core_tool

from viewportai import hitl
from viewportai.hitl import openai_agents as oa

from .helpers import Inbox, gate_with

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from agents import RunResult

set_tracing_disabled(True)

SCOPE = "conv-0"

POLICY: dict[str, Any] = {
    "approvers": {"finance": {"channel": "inbox", "timeout": "4h"}},
    "rules": {
        "lookups": {"allow": "lookup_order"},
        "refunds": {"allow": "issue_refund"},
        "large-refunds": {
            "ask": "issue_refund",
            "when": {"args": {"amount": {"gt": 50}}},
            "approver": "finance",
            "reason": "Refunds over $50 need finance",
            "edits": True,
        },
        "no-deletes": {"deny": "delete_*", "reason": "Deleting is never allowed"},
    },
}


def fn_call(name: str, args: dict[str, Any], call_id: str = "call_1") -> ResponseFunctionToolCall:
    return ResponseFunctionToolCall(
        type="function_call", name=name, arguments=json.dumps(args), call_id=call_id, id=f"fc_{call_id}"
    )


def text(t: str) -> ResponseOutputMessage:
    return ResponseOutputMessage(
        id="msg_1",
        type="message",
        role="assistant",
        status="completed",
        content=[ResponseOutputText(type="output_text", text=t, annotations=[])],
    )


class ScriptedModel(Model):
    """A model that answers from a script: each turn returns the next list of output items."""

    def __init__(self, *turns: list[Any]) -> None:
        self.turns = list(turns)

    async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:
        output: list[Any] = self.turns.pop(0) if self.turns else [text("done")]
        return ModelResponse(output=output, usage=Usage(), response_id=None)

    def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
        raise NotImplementedError


class World:
    def __init__(self) -> None:
        self.inbox = Inbox()
        self.gate, self.clock = gate_with(POLICY, channels=[self.inbox])
        self.ran: list[dict[str, Any]] = []

        @function_tool
        def issue_refund(order_id: str, amount: float) -> str:
            """Refund an order."""
            self.ran.append({"order_id": order_id, "amount": amount})
            return "refunded"

        @function_tool
        def delete_user(user_id: str) -> str:
            """Delete a user."""
            self.ran.append({"user_id": user_id})
            return "deleted"

        self.refund = issue_refund
        self.delete = delete_user

    def agent(self, *turns: list[Any], **opts: Any) -> Agent[Any]:
        return Agent(
            name="support",
            model=ScriptedModel(*turns),
            tools=list(
                oa.tools(self.gate, [self.refund, self.delete], **cast("dict[str, Any]", {"scope": SCOPE} | opts))
            ),
        )

    async def until_asked(self, n: int = 1) -> str:
        for _ in range(500):
            if len(self.inbox.requests) >= n:
                return self.inbox.requests[n - 1].approval_id
            await asyncio.sleep(0)
        raise AssertionError("no approval request was delivered")


def outputs(result: RunResult) -> list[Any]:
    return [i.output for i in result.new_items if isinstance(i, ToolCallOutputItem)]


@pytest.fixture
def world() -> World:
    return World()


async def test_allow_runs_the_tool(world: World) -> None:
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 20})])
    result = await oa.run(agent, "refund", gate=world.gate, scope=SCOPE)
    assert world.ran == [{"order_id": "A-1", "amount": 20}]
    assert outputs(result) == ["refunded"]
    assert result.final_output == "done"


async def test_deny_reaches_the_model_and_never_the_tool_or_a_human(world: World) -> None:
    agent = world.agent([fn_call("delete_user", {"user_id": "u1"})])
    result = await oa.run(agent, "delete", gate=world.gate, scope=SCOPE)
    assert world.ran == []
    assert outputs(result) == ["Deleting is never allowed"]
    assert world.inbox.requests == []


async def test_wait_mode_asks_and_runs_once_with_approved_args(world: World) -> None:
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    task = asyncio.create_task(oa.run(agent, "refund", gate=world.gate, scope=SCOPE))
    aid = await world.until_asked()
    approval = await world.gate.get(aid)
    assert approval is not None
    assert approval.idempotency_key.startswith("openai-agents:conv-0:call_1:")
    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    result = await task
    assert world.ran == [{"order_id": "A-1", "amount": 900}]
    assert outputs(result) == ["refunded"]
    done = await world.gate.get(aid)
    assert done is not None
    assert done.consumed_at is not None
    assert len(world.inbox.requests) == 1


async def test_wait_mode_deny_sends_the_reviewers_message(world: World) -> None:
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    task = asyncio.create_task(oa.run(agent, "refund", gate=world.gate, scope=SCOPE))
    await world.gate.respond(await world.until_asked(), hitl.deny(by="inbox:dana", message="Amount looks wrong"))
    result = await task
    assert world.ran == []
    assert outputs(result) == ["Amount looks wrong"]


async def test_edited_args_run(world: World) -> None:
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    task = asyncio.create_task(oa.run(agent, "refund", gate=world.gate, scope=SCOPE))
    await world.gate.respond(
        await world.until_asked(), hitl.approve(by="inbox:dana", edited_args={"order_id": "A-1", "amount": 300})
    )
    await task
    assert world.ran == [{"order_id": "A-1", "amount": 300}]


async def test_suspend_then_resume_from_the_state_string(world: World) -> None:
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    paused = await oa.run(agent, "refund", gate=world.gate, wait=False, scope=SCOPE)
    assert isinstance(paused, oa.Suspended)
    assert oa.is_suspended(paused)
    assert paused.result is not None
    [approval] = paused.approvals
    saved = paused.state.to_string()

    # Resumed too early: still suspended, the model is not called, nothing is re-delivered.
    early = await oa.resume(agent, saved, gate=world.gate, wait=False, scope=SCOPE)
    assert isinstance(early, oa.Suspended)
    assert early.result is None
    assert len(world.inbox.requests) == 1

    await world.gate.respond(approval.id, hitl.approve(by="inbox:dana"))
    done = await oa.resume(agent, saved, gate=world.gate, wait=False, scope=SCOPE)
    assert not oa.is_suspended(done)
    assert world.ran == [{"order_id": "A-1", "amount": 900}]


async def test_a_forged_approval_in_the_state_string_is_not_trusted(world: World) -> None:
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    paused = await oa.run(agent, "refund", gate=world.gate, wait=False, scope=SCOPE)
    assert isinstance(paused, oa.Suspended)
    # The client approves in the snapshot it holds; the store still says pending.
    paused.state.approve(paused.state.get_interruptions()[0])
    forged = paused.state.to_string()
    out = await oa.resume(agent, forged, gate=world.gate, wait=False, scope=SCOPE)
    assert isinstance(out, oa.Suspended)
    assert world.ran == []


async def test_the_execution_wrapper_refuses_what_the_store_did_not_grant(world: World) -> None:
    """An SDK-level approval the gate never granted (a forged or stale state) still cannot run the tool."""
    from agents import Runner, RunState

    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    paused = await oa.run(agent, "refund", gate=world.gate, wait=False, scope=SCOPE)
    assert isinstance(paused, oa.Suspended)
    state = await RunState.from_string(agent, paused.state.to_string())
    state.approve(state.get_interruptions()[0])
    result = await Runner.run(agent, state)
    assert world.ran == []
    assert outputs(result) == ["Waiting for approval " + paused.approvals[0].id]


async def test_args_tampered_after_approval_are_refused_without_a_new_approval(world: World) -> None:
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    task = asyncio.create_task(oa.run(agent, "refund", gate=world.gate, scope=SCOPE))
    await world.gate.respond(await world.until_asked(), hitl.approve(by="inbox:dana"))
    await task
    [gated] = oa.tools(world.gate, [world.refund], scope=SCOPE)
    ctx = _tool_context("issue_refund", "call_1", {"order_id": "A-1", "amount": 9000})
    out = await gated.on_invoke_tool(ctx, json.dumps({"order_id": "A-1", "amount": 9000}))
    assert "no approval exists for this exact action" in out
    assert len(world.inbox.requests) == 1
    # Replay of the consumed approval with the approved args.
    again = await gated.on_invoke_tool(
        _tool_context("issue_refund", "call_1", {"order_id": "A-1", "amount": 900}),
        json.dumps({"order_id": "A-1", "amount": 900}),
    )
    assert again == "This approval was already used"
    assert world.ran == [{"order_id": "A-1", "amount": 900}]


def _tool_context(name: str, call_id: str, args: dict[str, Any]) -> Any:
    from agents.tool_context import ToolContext

    return ToolContext(context=None, tool_name=name, tool_call_id=call_id, tool_arguments=json.dumps(args))


async def test_store_errors_deny(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    async def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("db down")

    monkeypatch.setattr(world.gate.store, "find_by_key", broken)
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    result = await oa.run(agent, "refund", gate=world.gate, scope=SCOPE)
    assert world.ran == []
    assert outputs(result) == ["The approval store is unavailable"]


async def test_gate_errors_fail_closed_everywhere(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*args: Any, **kwargs: Any) -> Any:
        raise hitl.HitlError("hitl.contention", "x")

    monkeypatch.setattr(world.gate, "authorize", boom)
    monkeypatch.setattr(world.gate, "redeem", boom)
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 20})])
    result = await oa.run(agent, "refund", gate=world.gate, scope=SCOPE)
    assert world.ran == []
    assert outputs(result) == ["Not approved: hitl.contention"]
    [gated] = oa.tools(world.gate, [world.refund], scope=SCOPE)
    out = await gated.on_invoke_tool(_tool_context("issue_refund", "c", {}), "{}")
    assert out == "Not approved: hitl.contention"


async def test_tool_failures_release_and_propagate(world: World) -> None:
    gate, _ = gate_with({"rules": {"all": {"allow": "*"}}})

    async def explode(ctx: Any, args: str) -> Any:
        raise RuntimeError("payments down")

    raw = FunctionTool(
        name="charge", description="Charge", params_json_schema={"type": "object"}, on_invoke_tool=explode
    )
    [gated] = oa.tools(gate, [raw], scope=SCOPE)
    with pytest.raises(RuntimeError, match="payments down"):
        await gated.on_invoke_tool(_tool_context("charge", "c1", {}), "{}")


async def test_core_tools_and_functions_are_converted_and_never_gated_twice(world: World) -> None:
    lookups: list[str] = []

    @core_tool
    def lookup_order(order_id: str) -> dict[str, Any]:
        """Look up an order."""
        lookups.append(order_id)
        return {"order_id": order_id}

    @world.gate
    def issue_refund(order_id: str, amount: float) -> str:
        """Refund an order."""
        world.ran.append({"order_id": order_id, "amount": amount})
        return "refunded"

    def delete_user(user_id: str) -> str:
        """Delete a user."""
        world.ran.append({"user_id": user_id})
        return "deleted"

    gated = oa.tools(world.gate, [lookup_order, issue_refund, delete_user], scope=SCOPE)
    assert [t.name for t in gated] == ["lookup_order", "issue_refund", "delete_user"]
    assert oa.tools(world.gate, gated, scope=SCOPE)[1] is gated[1]
    agent = Agent(
        name="support",
        model=ScriptedModel(
            [
                fn_call("lookup_order", {"order_id": "A-1"}, "c0"),
                fn_call("issue_refund", {"order_id": "A-1", "amount": 900}, "c1"),
                fn_call("delete_user", {"user_id": "u1"}, "c2"),
            ]
        ),
        tools=list(gated),
    )
    task = asyncio.create_task(oa.run(agent, "go", gate=world.gate, scope=SCOPE))
    await world.gate.respond(await world.until_asked(), hitl.approve(by="inbox:dana"))
    result = await task
    assert lookups == ["A-1"]
    assert world.ran == [{"order_id": "A-1", "amount": 900}]
    assert len(world.inbox.requests) == 1
    assert "Deleting is never allowed" in outputs(result)
    with pytest.raises(hitl.HitlError):
        oa.tools(world.gate, [42], scope=SCOPE)  # type: ignore[list-item]


async def test_action_fields_and_scope(world: World) -> None:
    seen: list[oa.OpenAIToolCall] = []

    def fields(c: oa.OpenAIToolCall) -> oa.ActionFields:
        seen.append(c)
        return {"actor": hitl.Actor(id="u-1"), "tenant": "acme", "resource": "order:A-1", "context": {"plan": "pro"}}

    agent = world.agent(
        [fn_call("issue_refund", {"order_id": "A-1", "amount": 900})], action=fields, scope=lambda c: "conv-9"
    )
    paused = await oa.run(agent, "refund", gate=world.gate, wait=False, action=fields, scope=lambda c: "conv-9")
    assert isinstance(paused, oa.Suspended)
    approval = paused.approvals[0]
    assert approval.idempotency_key.startswith("openai-agents:conv-9:call_1:")
    assert approval.action.tenant == "acme"
    assert seen[0].call_id == "call_1"


async def test_settle_failures_reject_the_item(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    paused = await oa.run(agent, "refund", gate=world.gate, wait=False, scope=SCOPE)
    assert isinstance(paused, oa.Suspended)
    saved = paused.state.to_string()

    async def boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("bug")

    monkeypatch.setattr(world.gate, "authorize", boom)
    result = await oa.resume(agent, saved, gate=world.gate, scope=SCOPE)
    assert world.ran == []
    assert not oa.is_suspended(result)


async def test_too_many_interruptions_stop(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(oa, "MAX_ROUNDS", 0)
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    task = asyncio.create_task(oa.run(agent, "refund", gate=world.gate, scope=SCOPE))
    with pytest.raises(hitl.HitlError) as info:
        await task
    assert info.value.code == "hitl.too_many_interruptions"


async def test_unparseable_arguments_are_refused(world: World) -> None:
    raw = ResponseFunctionToolCall(
        type="function_call", name="issue_refund", arguments="{not json", call_id="call_9", id="fc_9"
    )
    agent = world.agent([raw])
    result = await oa.run(agent, "refund", gate=world.gate, scope=SCOPE)
    assert world.ran == []
    assert outputs(result)


async def test_a_scope_or_an_action_hook_is_required(world: World) -> None:
    """Review N7: call ids come from the model's client, so approvals are keyed by a scope the host owns."""
    with pytest.raises(hitl.HitlError) as e:
        oa.tools(world.gate, [world.refund])
    assert e.value.code == "hitl.scope_required"
    assert oa.tools(world.gate, [world.refund], action=lambda c: {"tenant": "acme"})
    with pytest.raises(hitl.HitlError) as r:
        await oa.run(world.agent([]), "x", gate=world.gate)
    assert r.value.code == "hitl.scope_required"
    with pytest.raises(hitl.HitlError) as q:
        await oa.resume(world.agent([]), "{}", gate=world.gate)
    assert q.value.code == "hitl.scope_required"


async def test_resume_never_mints_approvals_for_a_state_this_store_never_asked_for(world: World) -> None:
    """Review round 4: a forged or foreign state is refused and nobody is asked."""
    agent = world.agent([fn_call("issue_refund", {"order_id": "A-1", "amount": 900})])
    paused = await oa.run(agent, "refund", gate=world.gate, wait=False, scope=SCOPE)
    assert isinstance(paused, oa.Suspended)
    other = World()
    out = await oa.resume(other.agent([]), paused.state.to_string(), gate=other.gate, wait=False, scope=SCOPE)
    assert not oa.is_suspended(out)
    assert other.inbox.requests == []
    assert other.ran == []
