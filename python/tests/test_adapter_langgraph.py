# LangChain and LangGraph objects are loosely typed at the edges we touch (messages, state dicts).
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false, reportUnknownVariableType=false
# pyright: reportUnknownLambdaType=false, reportMissingTypeStubs=false

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

import pytest
from langchain.agents import create_agent
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, BaseMessage, ToolMessage
from langchain_core.tools import BaseTool, StructuredTool
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.types import Command, Interrupt
from viewportai.core import tool as core_tool

from viewportai import hitl
from viewportai.hitl import langgraph as lg

from .helpers import Inbox, gate_with

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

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

INPUT: Any = {"messages": [{"role": "user", "content": "refund A-1"}]}


def config(thread: str = "t-1") -> Any:
    return {"configurable": {"thread_id": thread}}


class ScriptedModel(GenericFakeChatModel):
    """A fake chat model that emits scripted messages (tool calls included) and accepts any tools."""

    def bind_tools(self, tools: Sequence[Any], **kwargs: Any) -> Any:
        return self


def model(*messages: BaseMessage) -> ScriptedModel:
    return ScriptedModel(messages=iter(cast("list[AIMessage]", list(messages))))


def call(name: str, args: dict[str, Any], id: str = "c1") -> AIMessage:
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": id, "type": "tool_call"}])


class World:
    def __init__(self) -> None:
        self.ran: list[dict[str, Any]] = []
        self.inbox = Inbox()
        self.gate, self.clock = gate_with(POLICY, channels=[self.inbox])

    def refund_tool(self) -> BaseTool:
        def issue_refund(order_id: str, amount: float) -> str:
            """Refund an order."""
            self.ran.append({"order_id": order_id, "amount": amount})
            return "refunded"

        return StructuredTool.from_function(issue_refund)

    def delete_tool(self) -> BaseTool:
        def delete_user(user_id: str) -> str:
            """Delete a user."""
            self.ran.append({"user_id": user_id})
            return "deleted"

        return StructuredTool.from_function(delete_user)

    def agent(self, *messages: BaseMessage, checkpointer: bool = True, **mw: Any) -> Any:
        return create_agent(
            model(*messages),
            [self.refund_tool(), self.delete_tool()],
            middleware=[lg.middleware(self.gate, **mw)],
            checkpointer=InMemorySaver() if checkpointer else None,
        )


def tool_messages(result: Any) -> list[ToolMessage]:
    messages = result.value["messages"] if hasattr(result, "value") else result["messages"]
    return [m for m in messages if isinstance(m, ToolMessage)]


def interrupts(result: Any) -> tuple[Interrupt, ...]:
    return tuple(result.interrupts)


def viewport(result: Any) -> dict[str, Any]:
    return interrupts(result)[0].value["viewport"]


@pytest.fixture
def world() -> World:
    return World()


# ---------------------------------------------------------------- middleware


async def test_allow_runs_the_tool_with_the_frozen_args(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 20}), AIMessage("done"))
    r = await agent.ainvoke(INPUT, config(), version="v2")
    assert r.interrupts == ()
    assert world.ran == [{"order_id": "A-1", "amount": 20}]
    assert tool_messages(r)[0].content == "refunded"


async def test_deny_tells_the_model_and_never_runs_the_tool(world: World) -> None:
    agent = world.agent(call("delete_user", {"user_id": "u1"}), AIMessage("ok"))
    r = await agent.ainvoke(INPUT, config(), version="v2")
    assert world.ran == []
    tm = tool_messages(r)[0]
    assert tm.content == "Deleting is never allowed"
    assert tm.status == "error"


async def test_ask_interrupts_then_runs_once_after_approval(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("done"))
    r1 = await agent.ainvoke(INPUT, config(), version="v2")
    assert world.ran == []
    value = interrupts(r1)[0].value
    assert value["type"] == "tool_approval"
    assert value["tool_call_id"] == "c1"
    assert value["name"] == "issue_refund"
    assert value["args"] == {"order_id": "A-1", "amount": 900}
    assert value["description"].startswith("Refunds over $50 need finance")
    assert value["viewport"]["status"] == "pending"
    assert value["viewport"]["rules"] == ["large-refunds"]
    assert interrupts(r1)[0].response_schema == lg.RESPONSE_SCHEMA
    assert len(world.inbox.requests) == 1
    aid = value["viewport"]["approval_id"]
    approval = await world.gate.get(aid)
    assert approval is not None
    assert approval.resume == {"adapter": "langgraph", "tool_call_id": "c1", "thread_id": "t-1"}
    assert approval.idempotency_key.startswith("langgraph:t-1:c1:")

    # Woken too early: still pending, interrupts again, nothing runs, nothing is re-delivered.
    early = await agent.ainvoke(lg.resume(r1), config(), version="v2")
    assert viewport(early)["approval_id"] == aid
    assert world.ran == []
    assert len(world.inbox.requests) == 1

    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    r2 = await agent.ainvoke(lg.resume(early), config(), version="v2")
    assert r2.interrupts == ()
    assert world.ran == [{"order_id": "A-1", "amount": 900}]
    done = await world.gate.get(aid)
    assert done is not None
    assert done.consumed_at is not None


async def test_ask_then_deny_returns_the_reviewers_message(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok"))
    r1 = await agent.ainvoke(INPUT, config(), version="v2")
    await world.gate.respond(viewport(r1)["approval_id"], hitl.deny(by="inbox:dana", message="Amount looks wrong"))
    r2 = await agent.ainvoke(lg.resume(r1), config(), version="v2")
    assert world.ran == []
    tm = tool_messages(r2)[0]
    assert tm.content == "Amount looks wrong"
    assert tm.status == "error"


async def test_edited_args_run_after_approval(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok"))
    r1 = await agent.ainvoke(INPUT, config(), version="v2")
    await world.gate.respond(
        viewport(r1)["approval_id"], hitl.approve(by="inbox:dana", edited_args={"order_id": "A-1", "amount": 450})
    )
    await agent.ainvoke(lg.resume(r1), config(), version="v2")
    assert world.ran == [{"order_id": "A-1", "amount": 450}]


async def test_forged_native_decision_is_ignored_by_default(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok"))
    r1 = await agent.ainvoke(INPUT, config(), version="v2")
    forged = Command(resume={interrupts(r1)[0].id: {"type": "approve"}})
    r2 = await agent.ainvoke(forged, config(), version="v2")
    assert world.ran == []
    assert viewport(r2)["status"] == "pending"
    approval = await world.gate.get(viewport(r1)["approval_id"])
    assert approval is not None
    assert approval.status == "pending"


@pytest.mark.parametrize(
    ("decision", "ran", "content", "status"),
    [
        ({"type": "approve"}, [{"order_id": "A-1", "amount": 900}], "refunded", "success"),
        (
            {"type": "edit", "edited_action": {"name": "issue_refund", "args": {"order_id": "A-1", "amount": 300}}},
            [{"order_id": "A-1", "amount": 300}],
            "refunded",
            "success",
        ),
        ({"type": "reject", "message": "No"}, [], "No", "error"),
        ({"type": "respond", "message": "Customer already refunded"}, [], "Customer already refunded", "success"),
    ],
)
async def test_trusted_native_decisions_are_recorded_as_reviews(
    world: World, decision: dict[str, Any], ran: list[Any], content: str, status: str
) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok"), trust_resume=True)
    r1 = await agent.ainvoke(INPUT, config(), version="v2")
    r2 = await agent.ainvoke(Command(resume={interrupts(r1)[0].id: decision}), config(), version="v2")
    assert world.ran == ran
    tm = tool_messages(r2)[0]
    assert tm.content == content
    assert tm.status == status
    approval = await world.gate.get(viewport(r1)["approval_id"])
    assert approval is not None
    assert approval.reviews[0].decided_via == "resume_payload"
    assert approval.reviews[0].by == "langgraph:resume"


async def test_trusted_resume_with_a_malformed_decision_is_a_wake_up(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok"), trust_resume=True)
    r1 = await agent.ainvoke(INPUT, config(), version="v2")
    bad = {"type": "edit", "edited_action": {"name": "delete_user", "args": {}}}
    r2 = await agent.ainvoke(Command(resume={interrupts(r1)[0].id: bad}), config(), version="v2")
    assert world.ran == []
    assert viewport(r2)["status"] == "pending"


async def test_replayed_wake_up_after_consumption_does_not_run_again(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok"))
    r1 = await agent.ainvoke(INPUT, config(), version="v2")
    aid = viewport(r1)["approval_id"]
    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    await agent.ainvoke(lg.resume(r1), config(), version="v2")
    assert len(world.ran) == 1
    # A second graph replaying the same call (same thread id, same call id) finds the consumed approval.
    other = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok"))
    r3 = await other.ainvoke(INPUT, config(), version="v2")
    assert len(world.ran) == 1
    tm = tool_messages(r3)[0]
    assert tm.status == "error"
    assert tm.content == "This approval was already used"


async def test_tampered_args_after_approval_get_their_own_approval(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok"))
    r1 = await agent.ainvoke(INPUT, config(), version="v2")
    aid = viewport(r1)["approval_id"]
    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    # Same thread and call id, different args: the approved digest does not cover them.
    other = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 9000}), AIMessage("ok"))
    r2 = await other.ainvoke(INPUT, config("t-1"), version="v2")
    assert world.ran == []
    assert viewport(r2)["approval_id"] != aid


async def test_requires_a_checkpointer(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 20}), AIMessage("ok"), checkpointer=False)
    with pytest.raises(hitl.HitlError) as info:
        await agent.ainvoke(INPUT, config())
    assert info.value.code == "hitl.checkpointer_required"
    assert world.ran == []


async def test_store_errors_deny(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    async def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("db down")

    monkeypatch.setattr(world.gate.store, "find_by_key", broken)
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok"))
    r = await agent.ainvoke(INPUT, config(), version="v2")
    assert world.ran == []
    tm = tool_messages(r)[0]
    assert tm.status == "error"
    assert tm.content == "The approval store is unavailable"


async def test_unexpected_gate_errors_deny(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(*args: Any, **kwargs: Any) -> Any:
        raise hitl.HitlError("hitl.contention", "boom")

    monkeypatch.setattr(world.gate, "authorize", boom)
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 20}), AIMessage("ok"))
    r = await agent.ainvoke(INPUT, config(), version="v2")
    assert world.ran == []
    assert tool_messages(r)[0].content == "Not approved: hitl.contention"


async def test_a_call_without_an_id_is_refused(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 20}, id=""), AIMessage("ok"))
    r = await agent.ainvoke(INPUT, config(), version="v2")
    assert world.ran == []
    assert "has no tool call id" in str(tool_messages(r)[0].content)


async def test_action_fields_and_tool_failures(world: World) -> None:
    seen: list[lg.LangGraphToolCall] = []

    def fields(c: lg.LangGraphToolCall) -> lg.ActionFields:
        seen.append(c)
        return {"actor": hitl.Actor(id="u-7"), "tenant": "acme", "resource": "order:A-1", "context": {"plan": "pro"}}

    def broken(order_id: str, amount: float) -> str:
        """Refund an order."""
        raise ValueError("payments down")

    agent = create_agent(
        model(call("issue_refund", {"order_id": "A-1", "amount": 20}), AIMessage("ok")),
        [StructuredTool.from_function(broken, name="issue_refund")],
        middleware=[lg.middleware(world.gate, action=fields)],
        checkpointer=InMemorySaver(),
    )
    with pytest.raises(ValueError, match="payments down"):
        await agent.ainvoke(INPUT, config())
    assert seen[0].name == "issue_refund"
    assert seen[0].id == "c1"
    assert seen[0].config["configurable"]["thread_id"] == "t-1"


# ---------------------------------------------------------------- sync drivers


def test_sync_invoke_allows_asks_and_resumes(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("done"), trust_resume=False)
    r1 = agent.invoke(INPUT, config(), version="v2")
    aid = viewport(r1)["approval_id"]
    world.gate.sync.respond(aid, hitl.approve(by="inbox:dana"))
    r2 = agent.invoke(lg.resume(r1), config(), version="v2")
    assert r2.interrupts == ()
    assert world.ran == [{"order_id": "A-1", "amount": 900}]


def test_sync_invoke_denies_and_records_trusted_decisions(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok"), trust_resume=True)
    r1 = agent.invoke(INPUT, config(), version="v2")
    r2 = agent.invoke(Command(resume={interrupts(r1)[0].id: {"type": "reject"}}), config(), version="v2")
    assert world.ran == []
    assert tool_messages(r2)[0].status == "error"


# ---------------------------------------------------------------- no double gating


async def test_gate_functions_passed_to_create_agent_are_not_gated_twice(world: World) -> None:
    @world.gate
    async def issue_refund(order_id: str, amount: float) -> str:
        """Refund an order."""
        world.ran.append({"order_id": order_id, "amount": amount})
        return "refunded"

    agent = create_agent(
        model(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("ok")),
        lg.tools(world.gate, [issue_refund]),
        middleware=[lg.middleware(world.gate)],
        checkpointer=InMemorySaver(),
    )
    r1 = await agent.ainvoke(INPUT, config(), version="v2")
    assert len(interrupts(r1)) == 1
    aid = viewport(r1)["approval_id"]
    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    r2 = await agent.ainvoke(lg.resume(r1), config(), version="v2")
    assert world.ran == [{"order_id": "A-1", "amount": 900}]
    assert tool_messages(r2)[0].content == "refunded"
    assert len(world.inbox.requests) == 1
    # Wrapping again is a no-op.
    wrapped = lg.tools(world.gate, [issue_refund])
    assert lg.tools(world.gate, wrapped)[0] is wrapped[0]


async def test_a_gated_function_given_directly_runs_ungated_behind_the_middleware(world: World) -> None:
    @world.gate
    def issue_refund(order_id: str, amount: float) -> str:
        """Refund an order."""
        world.ran.append({"order_id": order_id, "amount": amount})
        return "refunded"

    agent = create_agent(
        model(call("issue_refund", {"order_id": "A-1", "amount": 20}), AIMessage("ok")),
        [issue_refund],
        middleware=[lg.middleware(world.gate)],
        checkpointer=InMemorySaver(),
    )
    r = await agent.ainvoke(INPUT, config(), version="v2")
    assert world.ran == [{"order_id": "A-1", "amount": 20}]
    assert tool_messages(r)[0].content == "refunded"


# ---------------------------------------------------------------- tools() in a custom graph


def custom_graph(tools: list[BaseTool], *messages: BaseMessage) -> Any:
    llm = model(*messages)

    def agent_node(state: MessagesState) -> dict[str, Any]:
        return {"messages": [llm.invoke(state["messages"])]}

    def route(state: MessagesState) -> str:
        last = state["messages"][-1]
        return "tools" if isinstance(last, AIMessage) and last.tool_calls else "__end__"

    g = StateGraph(MessagesState)
    g.add_node("agent", agent_node)
    g.add_node("tools", ToolNode(tools))
    g.add_edge(START, "agent")
    g.add_conditional_edges("agent", route)
    g.add_edge("tools", "agent")
    return g.compile(checkpointer=InMemorySaver())


@pytest.mark.parametrize("mode", ["async", "sync"])
async def test_tools_gate_inside_a_tool_node(world: World, mode: str) -> None:
    lookups: list[str] = []

    @core_tool
    def lookup_order(order_id: str) -> dict[str, Any]:
        """Look up an order."""
        lookups.append(order_id)
        return {"order_id": order_id, "total": 900}

    gated = lg.tools(world.gate, [world.refund_tool(), lookup_order, world.delete_tool()])
    graph = custom_graph(
        gated,
        AIMessage(
            content="",
            tool_calls=[
                {"name": "lookup_order", "args": {"order_id": "A-1"}, "id": "c0", "type": "tool_call"},
                {"name": "delete_user", "args": {"user_id": "u1"}, "id": "c2", "type": "tool_call"},
            ],
        ),
        call("issue_refund", {"order_id": "A-1", "amount": 900}),
        AIMessage("done"),
    )

    def invoke(inp: Any) -> Any:
        return graph.invoke(inp, config(), version="v2")

    async def ainvoke(inp: Any) -> Any:
        return await graph.ainvoke(inp, config(), version="v2")

    run: Callable[[Any], Any] = invoke if mode == "sync" else ainvoke

    async def go(inp: Any) -> Any:
        out = run(inp)
        return await out if mode == "async" else out

    r1 = await go(INPUT)
    assert lookups == ["A-1"]
    msgs = tool_messages(r1)
    assert msgs[0].content == '{"order_id": "A-1", "total": 900}'
    assert msgs[1].content == "Deleting is never allowed"
    aid = viewport(r1)["approval_id"]
    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    r2 = await go(lg.resume(r1))
    assert world.ran == [{"order_id": "A-1", "amount": 900}]
    assert r2.interrupts == ()


async def test_tools_called_outside_a_graph_need_a_checkpointer(world: World) -> None:
    [gated] = lg.tools(world.gate, [world.refund_tool()])
    with pytest.raises(hitl.HitlError) as info:
        await gated.ainvoke({"order_id": "A-1", "amount": 20}, config())
    assert info.value.code == "hitl.checkpointer_required"
    assert world.ran == []


def test_tools_reject_unknown_inputs(world: World) -> None:
    with pytest.raises(hitl.HitlError) as info:
        lg.tools(world.gate, [object()])  # type: ignore[list-item]
    assert info.value.code == "hitl.adapter_options"


# ---------------------------------------------------------------- resume() and resumer()


def test_resume_reads_every_result_shape() -> None:
    i = Interrupt(value={"viewport": {"approval_id": "apr_1"}}, id="i1")
    other = Interrupt(value="not ours", id="i2")
    for source in ([i, other], {"__interrupt__": [i, other]}, type("Out", (), {"interrupts": (i, other)})()):
        assert lg.resume(source).resume == {"i1": {"viewport_approval_id": "apr_1"}}
    assert lg.resume(None).resume == {}


async def test_resumer_resumes_the_thread_when_decided(world: World) -> None:
    agent = world.agent(call("issue_refund", {"order_id": "A-1", "amount": 900}), AIMessage("done"))
    resumed: list[Any] = []
    world.gate.on_decided(lg.resumer(agent, background=False, on_resumed=lambda r, a: resumed.append(a.id)))
    r1 = await agent.ainvoke(INPUT, config(), version="v2")
    aid = viewport(r1)["approval_id"]
    await world.gate.respond(aid, hitl.approve(by="inbox:dana"))
    assert resumed == [aid]
    assert world.ran == [{"order_id": "A-1", "amount": 900}]


async def test_resumer_in_the_background_and_its_errors(world: World) -> None:
    errors: list[str] = []

    class Broken:
        async def aget_state(self, config: Any, /) -> Any:
            raise RuntimeError("state down")

        async def ainvoke(self, input: Any, config: Any, /) -> Any:
            raise AssertionError

    hook = lg.resumer(Broken(), on_error=lambda e, a: errors.append(str(e)))
    approval = hitl.testing.sample_approval(resume={"adapter": "langgraph", "thread_id": "t-9"})
    await hook(approval)
    import asyncio

    await asyncio.sleep(0)
    await asyncio.sleep(0)
    assert errors == ["state down"]
    # Approvals from other adapters, or with nothing to resume, are ignored.
    await hook(hitl.testing.sample_approval(resume={"adapter": "openai-agents"}))
    await lg.resumer(Broken(), background=False)(hitl.testing.sample_approval(resume=None))

    class NoMatch:
        async def aget_state(self, config: Any, /) -> Any:
            return type("S", (), {"tasks": ()})()

        async def ainvoke(self, input: Any, config: Any, /) -> Any:
            raise AssertionError

    await lg.resumer(NoMatch(), background=False)(approval)
