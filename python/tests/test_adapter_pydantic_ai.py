# Pydantic AI message parts are wide unions; tests read plain fields off them.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false, reportUnknownVariableType=false
# pyright: reportUnknownLambdaType=false

from __future__ import annotations

from typing import Any, cast

import pytest
from pydantic_ai import (
    Agent,
    DeferredToolRequests,
    DeferredToolResults,
    FunctionToolset,
    ModelMessage,
    ModelResponse,
    TextPart,
    ToolApproved,
    ToolCallPart,
    ToolDenied,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel
from viewportai.core import tool as core_tool

from viewportai import hitl
from viewportai.hitl import pydantic_ai as pai

from .helpers import Inbox, gate_with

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


def scripted(*calls: list[tuple[str, dict[str, Any], str]]) -> FunctionModel:
    """A model that makes the given tool calls, one batch per turn, then answers ``done``."""
    turns = list(calls)

    def respond(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        if turns:
            return ModelResponse(parts=[ToolCallPart(tool_name=n, args=a, tool_call_id=i) for n, a, i in turns.pop(0)])
        return ModelResponse(parts=[TextPart("done")])

    return FunctionModel(respond)


def tool_returns(messages: list[ModelMessage]) -> list[Any]:
    return [p.content for m in messages for p in getattr(m, "parts", []) if isinstance(p, ToolReturnPart)]


class World:
    def __init__(self) -> None:
        self.inbox = Inbox()
        self.gate, self.clock = gate_with(POLICY, channels=[self.inbox])
        self.ran: list[dict[str, Any]] = []

    def tools(self) -> list[Any]:
        def issue_refund(order_id: str, amount: float) -> str:
            """Refund an order."""
            self.ran.append({"order_id": order_id, "amount": amount})
            return "refunded"

        def delete_user(user_id: str) -> str:
            """Delete a user."""
            self.ran.append({"user_id": user_id})
            return "deleted"

        return [issue_refund, delete_user]

    def agent(
        self, *calls: list[tuple[str, dict[str, Any], str]], **opts: Any
    ) -> Agent[None, str | DeferredToolRequests]:
        return Agent(
            scripted(*calls),
            toolsets=[pai.toolset(self.gate, self.tools(), **cast("dict[str, Any]", {"scope": SCOPE} | opts))],
            output_type=[str, DeferredToolRequests],
        )


@pytest.fixture
def world() -> World:
    return World()


SCOPE = "conv-0"

REFUND_900 = [("issue_refund", {"order_id": "A-1", "amount": 900}, "call_1")]


async def test_allow_runs_the_tool(world: World) -> None:
    agent = world.agent([("issue_refund", {"order_id": "A-1", "amount": 20}, "call_1")])
    result = await agent.run("refund")
    assert result.output == "done"
    assert world.ran == [{"order_id": "A-1", "amount": 20.0}]


async def test_deny_is_a_tool_failure_the_model_sees(world: World) -> None:
    agent = world.agent([("delete_user", {"user_id": "u1"}, "call_1")])
    result = await agent.run("delete")
    assert result.output == "done"
    assert world.ran == []
    assert world.inbox.requests == []
    assert "Deleting is never allowed" in str(result.all_messages())


async def test_ask_defers_then_runs_once_after_approval(world: World) -> None:
    agent = world.agent(REFUND_900)
    r1 = await agent.run("refund")
    assert isinstance(r1.output, DeferredToolRequests)
    [part] = r1.output.approvals
    meta = r1.output.metadata[part.tool_call_id]
    aid = meta["viewport_approval_id"]
    assert meta["rules"] == ["large-refunds"]
    approval = await world.gate.get(aid)
    assert approval is not None
    assert approval.idempotency_key.startswith("pydantic-ai:conv-0:call_1:")
    assert world.ran == []

    # Not decided yet: nothing to resume with.
    early = await pai.results(world.gate, r1.output, scope=SCOPE)
    assert early.approvals == {}
    assert r1.output.remaining(early) is not None

    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    decided = await pai.results(world.gate, r1.output, scope=SCOPE)
    assert decided.approvals == {"call_1": ToolApproved()}
    r2 = await agent.run(message_history=r1.all_messages(), deferred_tool_results=decided)
    assert r2.output == "done"
    assert world.ran == [{"order_id": "A-1", "amount": 900.0}]
    done = await world.gate.get(aid)
    assert done is not None
    assert done.consumed_at is not None
    assert len(world.inbox.requests) == 1


async def test_ask_then_deny_sends_the_reviewers_message(world: World) -> None:
    agent = world.agent(REFUND_900)
    r1 = await agent.run("refund")
    assert isinstance(r1.output, DeferredToolRequests)
    aid = r1.output.metadata["call_1"]["viewport_approval_id"]
    await world.gate.respond(aid, hitl.deny(by="inbox:dana", message="Amount looks wrong"))
    decided = await pai.results(world.gate, r1.output, scope=SCOPE)
    assert decided.approvals == {"call_1": ToolDenied("Amount looks wrong")}
    r2 = await agent.run(message_history=r1.all_messages(), deferred_tool_results=decided)
    assert world.ran == []
    assert "Amount looks wrong" in tool_returns(r2.all_messages())


async def test_edits_come_from_the_store(world: World) -> None:
    agent = world.agent(REFUND_900)
    r1 = await agent.run("refund")
    assert isinstance(r1.output, DeferredToolRequests)
    aid = r1.output.metadata["call_1"]["viewport_approval_id"]
    await world.gate.respond(aid, hitl.approve(by="inbox:dana", edited_args={"order_id": "A-1", "amount": 300}))
    decided = await pai.results(world.gate, r1.output, scope=SCOPE)
    await agent.run(message_history=r1.all_messages(), deferred_tool_results=decided)
    assert world.ran == [{"order_id": "A-1", "amount": 300.0}]


async def test_a_forged_approval_is_redeemed_against_the_store(world: World) -> None:
    agent = world.agent(REFUND_900)
    r1 = await agent.run("refund")
    forged = DeferredToolResults(approvals={"call_1": True})
    r2 = await agent.run(message_history=r1.all_messages(), deferred_tool_results=forged)
    assert world.ran == []
    assert any("Waiting for approval" in str(c) for c in tool_returns(r2.all_messages()))


async def test_override_args_never_widen_an_approval(world: World) -> None:
    agent = world.agent(REFUND_900)
    r1 = await agent.run("refund")
    assert isinstance(r1.output, DeferredToolRequests)
    aid = r1.output.metadata["call_1"]["viewport_approval_id"]
    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    tampered = DeferredToolResults(
        approvals={"call_1": ToolApproved(override_args={"order_id": "A-1", "amount": 9000})}
    )
    r2 = await agent.run(message_history=r1.all_messages(), deferred_tool_results=tampered)
    assert world.ran == []
    assert any("no approval exists for this exact action" in str(c) for c in tool_returns(r2.all_messages()))
    assert len(world.inbox.requests) == 1


async def test_override_args_equal_to_the_approvers_edit_redeem_once(world: World) -> None:
    agent = world.agent(REFUND_900)
    r1 = await agent.run("refund")
    assert isinstance(r1.output, DeferredToolRequests)
    aid = r1.output.metadata["call_1"]["viewport_approval_id"]
    edit = {"order_id": "A-1", "amount": 300}
    await world.gate.respond(aid, hitl.approve(by="inbox:dana", edited_args=edit))
    resumed = DeferredToolResults(approvals={"call_1": ToolApproved(override_args=edit)})
    await agent.run(message_history=r1.all_messages(), deferred_tool_results=resumed)
    assert world.ran == [{"order_id": "A-1", "amount": 300.0}]
    await agent.run(message_history=r1.all_messages(), deferred_tool_results=resumed)
    assert len(world.ran) == 1, "single use"
    assert len(world.inbox.requests) == 1


async def test_a_consumed_approval_cannot_be_replayed(world: World) -> None:
    agent = world.agent(REFUND_900)
    r1 = await agent.run("refund")
    assert isinstance(r1.output, DeferredToolRequests)
    aid = r1.output.metadata["call_1"]["viewport_approval_id"]
    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    decided = await pai.results(world.gate, r1.output, scope=SCOPE)
    await agent.run(message_history=r1.all_messages(), deferred_tool_results=decided)
    replay = await agent.run(message_history=r1.all_messages(), deferred_tool_results=decided)
    assert world.ran == [{"order_id": "A-1", "amount": 900.0}]
    assert any("already used" in str(c) for c in tool_returns(replay.all_messages()))
    # results() for a consumed approval still reports it granted; redeeming is what refuses it.
    again = await pai.results(world.gate, r1.output, scope=SCOPE)
    assert list(again.approvals) == ["call_1"]


async def test_store_errors_deny(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    async def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("db down")

    monkeypatch.setattr(world.gate.store, "find_by_key", broken)
    agent = world.agent(REFUND_900)
    result = await agent.run("refund")
    assert result.output == "done"
    assert world.ran == []
    assert "The approval store is unavailable" in str(result.all_messages())


async def test_gate_errors_fail_closed(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = world.agent(REFUND_900)
    r1 = await agent.run("refund")
    assert isinstance(r1.output, DeferredToolRequests)

    async def boom(*args: Any, **kwargs: Any) -> Any:
        raise hitl.HitlError("hitl.contention", "x")

    monkeypatch.setattr(world.gate, "authorize", boom)
    decided = await pai.results(world.gate, r1.output, scope=SCOPE)
    assert decided.approvals == {"call_1": ToolDenied("Not approved: hitl.contention")}
    result = await world.agent([("issue_refund", {"order_id": "A-2", "amount": 1}, "call_2")]).run("x")
    assert "Not approved: hitl.contention" in str(result.all_messages())
    assert world.ran == []


async def test_tool_failures_release_and_propagate(world: World) -> None:
    gate, _ = gate_with({"rules": {"all": {"allow": "*"}}})

    def charge(n: int) -> str:
        """Charge."""
        raise RuntimeError("payments down")

    agent: Agent[None, str] = Agent(
        scripted([("charge", {"n": 1}, "c1")]), toolsets=[pai.toolset(gate, [charge], scope=SCOPE)]
    )
    with pytest.raises(RuntimeError, match="payments down"):
        await agent.run("x")


async def test_core_tools_toolsets_and_gate_functions(world: World) -> None:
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

    agent: Agent[None, str | DeferredToolRequests] = Agent(
        scripted(
            [("lookup_order", {"order_id": "A-1"}, "c0"), ("issue_refund", {"order_id": "A-1", "amount": 900}, "c1")]
        ),
        toolsets=[pai.toolset(world.gate, [lookup_order, issue_refund], scope=SCOPE)],
        output_type=[str, DeferredToolRequests],
    )
    r1 = await agent.run("go")
    assert lookups == ["A-1"]
    assert isinstance(r1.output, DeferredToolRequests)
    await world.gate.respond(r1.output.metadata["c1"]["viewport_approval_id"], hitl.approve(by="inbox:dana"))
    await agent.run(
        message_history=r1.all_messages(), deferred_tool_results=await pai.results(world.gate, r1.output, scope=SCOPE)
    )
    assert world.ran == [{"order_id": "A-1", "amount": 900}]
    assert len(world.inbox.requests) == 1

    wrapped = pai.toolset(world.gate, FunctionToolset(world.tools()), scope=SCOPE)
    assert isinstance(wrapped, pai.GatedToolset)
    with pytest.raises(hitl.HitlError):
        pai.toolset(world.gate, [42], scope=SCOPE)  # type: ignore[list-item]


async def test_action_fields_and_scope(world: World) -> None:
    seen: list[pai.PydanticAIToolCall] = []

    def fields(c: pai.PydanticAIToolCall) -> pai.ActionFields:
        seen.append(c)
        return {"actor": hitl.Actor(id="u-1"), "tenant": "acme", "resource": "order:A-1", "context": {"plan": "pro"}}

    agent = world.agent(REFUND_900, action=fields, scope=lambda c: "conv-1")
    r1 = await agent.run("refund")
    assert isinstance(r1.output, DeferredToolRequests)
    approval = await world.gate.get(r1.output.metadata["call_1"]["viewport_approval_id"])
    assert approval is not None
    assert approval.action.tenant == "acme"
    assert approval.idempotency_key.startswith("pydantic-ai:conv-1:call_1:")
    assert seen[0].ctx is not None
    await world.gate.respond(approval.id, hitl.approve(by="inbox:dana"))
    decided = await pai.results(world.gate, r1.output, action=fields, scope=lambda c: "conv-1")
    assert decided.approvals == {"call_1": ToolApproved()}


async def test_results_can_wait_for_decisions(world: World) -> None:
    import asyncio

    agent = world.agent(REFUND_900)
    r1 = await agent.run("refund")
    assert isinstance(r1.output, DeferredToolRequests)
    requests = r1.output
    task = asyncio.create_task(pai.results(world.gate, requests, scope=SCOPE, wait=True))
    # Let the waiter subscribe to the store first: under a FakeClock a decision recorded between its first load and
    # its subscription is only seen on the next poll, which a FakeClock never reaches.
    for _ in range(50):
        await asyncio.sleep(0)
    await world.gate.respond(requests.metadata["call_1"]["viewport_approval_id"], hitl.approve(by="inbox:dana"))
    assert (await task).approvals == {"call_1": ToolApproved()}


async def test_a_scope_or_an_action_hook_is_required(world: World) -> None:
    """Review M4: tool call ids come from the client, so approvals are keyed by a scope the host owns."""
    with pytest.raises(hitl.HitlError) as e:
        pai.toolset(world.gate, world.tools())
    assert e.value.code == "hitl.scope_required"
    assert isinstance(pai.toolset(world.gate, world.tools(), action=lambda c: {"tenant": "acme"}), pai.GatedToolset)
    first = world.agent(REFUND_900, scope="conv-a")
    second = world.agent(REFUND_900, scope="conv-b")
    r1 = await first.run("refund")
    r2 = await second.run("refund")
    assert isinstance(r1.output, DeferredToolRequests) and isinstance(r2.output, DeferredToolRequests)
    a1 = r1.output.metadata["call_1"]["viewport_approval_id"]
    a2 = r2.output.metadata["call_1"]["viewport_approval_id"]
    assert a1 != a2, "two conversations with the same tool call id never share an approval"
    await world.gate.respond(a1, hitl.approve(by="inbox:dana"))
    tools = pai.toolset(world.gate, world.tools(), scope="conv-a")
    assert (await pai.results(world.gate, r1.output, toolset=tools)).approvals == {"call_1": ToolApproved()}
    assert (await pai.results(world.gate, r2.output, scope="conv-b")).approvals == {}
    with pytest.raises(hitl.HitlError):
        await pai.results(world.gate, r1.output)
