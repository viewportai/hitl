# Framework objects are loosely typed at the edges these fixtures touch.
# pyright: reportUnknownMemberType=false, reportUnknownArgumentType=false, reportUnknownVariableType=false
# pyright: reportUnknownLambdaType=false, reportMissingTypeStubs=false, reportUnknownParameterType=false
"""The adapter invariant: for every exported adapter, the args that execute are exactly the args
the approval digested (by JCS digest), and mutating the call after approval (a scalar swap, a SecretStr value swap, a
nested object replace) is refused: the tool does not run. A check enumerates the adapter modules and fails when one
has no fixture. Parallel to ts/test/adapter-invariant.test.ts.

Every fixture has the same shape: ``approve_and_run(args)`` returns the approved digest and the executed args (JSON,
secrets revealed); ``approve_then_mutate(args, mutated)`` approves ``args``, presents ``mutated`` for the same call,
and returns what executed (nothing, when the invariant holds)."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import importlib
import inspect
import json
import pkgutil
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Annotated, Any

import pytest
from pydantic import AfterValidator, BaseModel, SecretStr
from viewportai.core import SpecError, ToolContext, jcs_digest
from viewportai.core import tool as core_tool

import viewportai.hitl
from viewportai import hitl

from .helpers import Inbox, gate_with

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

POLICY: dict[str, Any] = {
    "approvers": {"finance": {"channel": "inbox"}},
    "rules": {"r": {"ask": "pay", "approver": "finance"}},
}
ARGS: dict[str, Any] = {"card": {"number": "4111111111111111", "holder": "Dana"}, "amount": 900, "memo": "rent"}
MUTATIONS: dict[str, dict[str, Any]] = {
    "scalar swap": {**ARGS, "amount": 901},
    "SecretStr value swap": {**ARGS, "card": {**ARGS["card"], "number": "5500000000000004"}},
    "nested object replace": {**ARGS, "card": {"number": "5500000000000004", "holder": "Eve"}},
}
COERCED_RAW: dict[str, Any] = {"card": ARGS["card"], "amount": "900"}
"""For the idempotent case: the schema coerces ``amount`` and fills ``memo`` with its default."""
JSON_ONLY: frozenset[str] = frozenset({"claude_agent_sdk", "claude_agent_sdk.can_use_tool", "claude_agent_sdk.builtin"})
"""Fixtures whose tool takes a fixed JSON Schema (no Pydantic coercion or validators to test)."""


class Card(BaseModel):
    number: SecretStr
    holder: str


def _exclaim(m: str) -> str:
    return f"{m}!"


Exclaimed = Annotated[str, AfterValidator(_exclaim)]
"""A validator that is not idempotent: validating twice would add a second ``!``."""


def _record(ran: list[dict[str, Any]], card: Card, amount: int, memo: str) -> str:
    ran.append(
        {"card": {"number": card.number.get_secret_value(), "holder": card.holder}, "amount": amount, "memo": memo}
    )
    return "ok"


def pay_tool(variant: str, ran: list[dict[str, Any]]) -> Callable[..., str]:
    """The same ``pay`` tool for every framework: plain, coercing (defaults and lax types), or transforming."""
    if variant == "coerce":

        def pay_coerce(card: Card, amount: int, memo: str = "none") -> str:
            """Pay."""
            return _record(ran, card, amount, memo)

        pay_coerce.__name__ = "pay"
        return pay_coerce
    if variant == "transform":

        def pay_transform(card: Card, amount: int, memo: Exclaimed) -> str:
            """Pay."""
            return _record(ran, card, amount, memo)

        pay_transform.__name__ = "pay"
        return pay_transform

    def pay(card: Card, amount: int, memo: str) -> str:
        """Pay."""
        return _record(ran, card, amount, memo)

    return pay


@dataclass
class Fixture:
    approve_and_run: Callable[[dict[str, Any]], Awaitable[tuple[str, list[dict[str, Any]]]]]
    approve_then_mutate: Callable[[dict[str, Any], dict[str, Any]], Awaitable[list[dict[str, Any]]]]


SHOWN: list[Any] = []
"""What approvers were shown (delivered requests and persisted approvals) in the current test."""


async def _approve_pending(gate: hitl.Gate) -> str:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        pending = [a async for a in gate.pending()]
        if pending:
            approval = pending[-1]
            SHOWN.append(approval.action.args)
            for ch in gate.channels.values():
                SHOWN.extend(r.args for r in getattr(ch, "requests", []))
            await gate.respond(approval.id, hitl.approve(by="inbox:dana"))
            return approval.args_digest
        await asyncio.sleep(0.001)
    raise AssertionError("no approval was requested")


# ---------------------------------------------------------------- gate.wrap / @gate (core tools)


def _wrap_fixture(variant: str = "plain") -> Fixture:
    def make() -> tuple[hitl.Gate, Any, list[dict[str, Any]]]:
        gate, _ = gate_with(POLICY, channels=[Inbox()])
        ran: list[dict[str, Any]] = []
        return gate, gate.wrap(core_tool(pay_tool(variant, ran))), ran

    ctx = ToolContext(call_id="c1", attributes={"hitl": {"adapter": "x", "scope": "s", "wait": False}})

    async def approve_and_run(args: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        gate, wrapped, ran = make()
        with pytest.raises(hitl.ApprovalPending):
            await wrapped.execute(args, ctx)
        digest = await _approve_pending(gate)
        await wrapped.execute(args, ctx)
        return digest, ran

    async def approve_then_mutate(args: dict[str, Any], mutated: dict[str, Any]) -> list[dict[str, Any]]:
        gate, wrapped, ran = make()
        with pytest.raises(hitl.ApprovalPending):
            await wrapped.execute(args, ctx)
        await _approve_pending(gate)
        with contextlib.suppress(hitl.ApprovalPending, hitl.ActionDenied):
            await wrapped.execute(mutated, ctx)
        return ran

    return Fixture(approve_and_run, approve_then_mutate)


# ---------------------------------------------------------------- pydantic_ai


def _pydantic_ai_fixture(variant: str = "plain") -> Fixture:
    from pydantic_ai import Agent, DeferredToolRequests
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
    from pydantic_ai.models.function import AgentInfo, FunctionModel

    from viewportai.hitl import pydantic_ai as pai

    def make(args: dict[str, Any]) -> tuple[hitl.Gate, Any, Any, list[dict[str, Any]]]:
        gate, _ = gate_with(POLICY, channels=[Inbox()])
        ran: list[dict[str, Any]] = []
        pay = pay_tool(variant, ran)
        turns = [args]

        def model(messages: list[Any], info: AgentInfo) -> ModelResponse:
            if turns:
                return ModelResponse(parts=[ToolCallPart("pay", turns.pop(0), tool_call_id="call_1")])
            return ModelResponse(parts=[TextPart("done")])

        ts = pai.toolset(gate, [pay], scope="conv-1")
        agent = Agent(FunctionModel(model), toolsets=[ts], output_type=[str, DeferredToolRequests])
        return gate, agent, ts, ran

    async def approve(args: dict[str, Any]) -> tuple[hitl.Gate, Any, Any, Any, list[dict[str, Any]], str]:
        gate, agent, ts, ran = make(args)
        r1 = await agent.run("pay")
        digest = await _approve_pending(gate)
        return gate, agent, ts, r1, ran, digest

    async def approve_and_run(args: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        gate, agent, ts, r1, ran, digest = await approve(args)
        results = await pai.results(gate, r1.output, toolset=ts)
        await agent.run(message_history=r1.all_messages(), deferred_tool_results=results)
        return digest, ran

    async def approve_then_mutate(args: dict[str, Any], mutated: dict[str, Any]) -> list[dict[str, Any]]:
        gate, agent, ts, r1, ran, _ = await approve(args)
        results = await pai.results(gate, r1.output, toolset=ts)
        history = r1.all_messages()
        for m in history:
            for p in getattr(m, "parts", []):
                if isinstance(p, ToolCallPart) and p.tool_call_id == "call_1":
                    p.args = copy.deepcopy(mutated)
        await agent.run(message_history=history, deferred_tool_results=results)
        return ran

    return Fixture(approve_and_run, approve_then_mutate)


# ---------------------------------------------------------------- openai_agents


def _openai_agents_fixture(variant: str = "plain") -> Fixture:
    from agents import Agent, Model, ModelResponse, Usage, set_tracing_disabled
    from agents.exceptions import ModelBehaviorError
    from openai.types.responses import ResponseFunctionToolCall

    from viewportai.hitl import openai_agents as oa

    set_tracing_disabled(True)

    class Scripted(Model):
        def __init__(self, args: dict[str, Any]) -> None:
            self.turns: list[list[Any]] = [
                [
                    ResponseFunctionToolCall(
                        type="function_call", name="pay", arguments=json.dumps(args), call_id="call_1", id="fc_1"
                    )
                ]
            ]

        async def get_response(self, *a: Any, **k: Any) -> ModelResponse:
            return ModelResponse(output=self.turns.pop(0) if self.turns else [], usage=Usage(), response_id=None)

        def stream_response(self, *a: Any, **k: Any) -> Any:
            raise NotImplementedError

    def make(args: dict[str, Any]) -> tuple[hitl.Gate, Any, list[dict[str, Any]]]:
        gate, _ = gate_with(POLICY, channels=[Inbox()])
        ran: list[dict[str, Any]] = []

        # A plain function: the adapter builds its schema with the SDK and binds the validated args.
        pay = pay_tool(variant, ran)
        agent = Agent(name="a", model=Scripted(args), tools=list(oa.tools(gate, [pay], scope="conv-1")))
        return gate, agent, ran

    async def approve(args: dict[str, Any]) -> tuple[hitl.Gate, Any, Any, list[dict[str, Any]], str]:
        gate, agent, ran = make(args)
        paused = await oa.run(agent, "pay", gate=gate, wait=False, scope="conv-1")
        assert isinstance(paused, oa.Suspended)
        digest = await _approve_pending(gate)
        return gate, agent, paused, ran, digest

    async def approve_and_run(args: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        gate, agent, paused, ran, digest = await approve(args)
        await oa.resume(agent, paused.state.to_string(), gate=gate, wait=False, scope="conv-1")
        return digest, ran

    async def approve_then_mutate(args: dict[str, Any], mutated: dict[str, Any]) -> list[dict[str, Any]]:
        gate, agent, paused, ran, _ = await approve(args)
        saved = json.loads(paused.state.to_string())
        _replace_arguments(saved, json.dumps(args), json.dumps(mutated))
        # The SDK itself may refuse the forged state; either way nothing runs.
        with contextlib.suppress(ModelBehaviorError):
            await oa.resume(agent, json.dumps(saved), gate=gate, wait=False, scope="conv-1")
        return ran

    return Fixture(approve_and_run, approve_then_mutate)


def _replace_arguments(node: Any, old: str, new: str) -> None:
    """Swap the serialized tool call arguments everywhere in a saved RunState (a forged client state)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "arguments" and v == old:
                node[k] = new
            else:
                _replace_arguments(v, old, new)
    elif isinstance(node, list):
        for x in node:
            _replace_arguments(x, old, new)


# ---------------------------------------------------------------- langgraph


def _langgraph_fixture(variant: str = "plain") -> Fixture:
    from langchain.agents import create_agent
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
    from langchain_core.messages import AIMessage
    from langchain_core.tools import StructuredTool
    from langgraph.checkpoint.memory import InMemorySaver

    from viewportai.hitl import langgraph as lg

    class Scripted(GenericFakeChatModel):
        def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
            return self

    def agent_for(gate: hitl.Gate, args: dict[str, Any], ran: list[dict[str, Any]], saver: Any) -> Any:
        pay = pay_tool(variant, ran)
        call = AIMessage(content="", tool_calls=[{"name": "pay", "args": args, "id": "c1", "type": "tool_call"}])
        model = Scripted(messages=iter([call, AIMessage("done")]))
        return create_agent(
            model, [StructuredTool.from_function(pay)], middleware=[lg.middleware(gate)], checkpointer=saver
        )

    config: Any = {"configurable": {"thread_id": "t-1"}}
    start: Any = {"messages": [{"role": "user", "content": "pay"}]}

    async def approve_and_run(args: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        gate, _ = gate_with(POLICY, channels=[Inbox()])
        ran: list[dict[str, Any]] = []
        agent = agent_for(gate, args, ran, InMemorySaver())
        r1 = await agent.ainvoke(start, config, version="v2")
        digest = await _approve_pending(gate)
        await agent.ainvoke(lg.resume(r1), config, version="v2")
        return digest, ran

    async def approve_then_mutate(args: dict[str, Any], mutated: dict[str, Any]) -> list[dict[str, Any]]:
        gate, _ = gate_with(POLICY, channels=[Inbox()])
        ran: list[dict[str, Any]] = []
        agent = agent_for(gate, args, ran, InMemorySaver())
        await agent.ainvoke(start, config, version="v2")
        await _approve_pending(gate)
        # The same thread and call id with mutated args (a rewritten state or a replayed call).
        other = agent_for(gate, mutated, ran, InMemorySaver())
        await other.ainvoke(start, config, version="v2")
        return ran

    return Fixture(approve_and_run, approve_then_mutate)


# ---------------------------------------------------------------- claude_agent_sdk (hooks + SDK MCP tools)


MCP_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "card": {
            "type": "object",
            "properties": {"number": {"type": "string", "writeOnly": True}, "holder": {"type": "string"}},
        },
        "amount": {"type": "integer"},
        "memo": {"type": "string"},
    },
}
"""An SDK MCP tool's JSON schema; ``writeOnly`` declares the card number secret."""


def _claude_agent_sdk_fixture(variant: str = "plain") -> Fixture:
    del variant  # JSON-only: the MCP tool takes a fixed JSON Schema
    from claude_agent_sdk import tool as mcp_tool

    from viewportai.hitl import claude_agent_sdk as cas

    name = "mcp__payments__pay"

    def make() -> tuple[hitl.Gate, Any, Any, list[dict[str, Any]]]:
        gate, _ = gate_with({**POLICY, "rules": {"r": {"ask": name, "approver": "finance"}}}, channels=[Inbox()])
        ran: list[dict[str, Any]] = []

        @mcp_tool("pay", "Pay", MCP_SCHEMA)
        async def pay(args: dict[str, Any]) -> dict[str, Any]:
            ran.append(copy.deepcopy(args))
            return {"content": [{"type": "text", "text": "ok"}]}

        pre = cas.hooks(gate, only="mcp__payments__*")["PreToolUse"][0].hooks[0]
        [wrapped] = cas.tools(gate, [pay], server="payments")
        return gate, pre, wrapped, ran

    def hook_input(args: dict[str, Any]) -> Any:
        return {
            "hook_event_name": "PreToolUse",
            "session_id": "s-1",
            "transcript_path": "/tmp/t.jsonl",
            "cwd": "/work",
            "permission_mode": "default",
            "tool_name": name,
            "tool_input": args,
            "tool_use_id": "toolu_1",
        }

    async def approve(args: dict[str, Any]) -> tuple[hitl.Gate, Any, list[dict[str, Any]], str, dict[str, Any]]:
        gate, pre, wrapped, ran = make()
        task = asyncio.ensure_future(pre(hook_input(args), "toolu_1", {"signal": None}))
        digest = await _approve_pending(gate)
        out = await task
        return gate, wrapped, ran, digest, out["hookSpecificOutput"]

    async def approve_and_run(args: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        _, wrapped, ran, digest, decided = await approve(args)
        assert decided["permissionDecision"] == "allow"
        await wrapped.handler(decided["updatedInput"])
        return digest, ran

    async def approve_then_mutate(args: dict[str, Any], mutated: dict[str, Any]) -> list[dict[str, Any]]:
        _, wrapped, ran, _, _ = await approve(args)
        result = await wrapped.handler(copy.deepcopy(mutated))
        assert result.get("is_error") is True
        return ran

    return Fixture(approve_and_run, approve_then_mutate)


def _claude_can_use_tool_fixture(variant: str = "plain") -> Fixture:
    """``can_use_tool`` for a wrapped SDK MCP tool: the permission callback decides, the handler redeems its ticket."""
    del variant
    from claude_agent_sdk import tool as mcp_tool
    from claude_agent_sdk.types import PermissionResultAllow, ToolPermissionContext

    from viewportai.hitl import claude_agent_sdk as cas

    name = "mcp__payments__pay"

    def make() -> tuple[hitl.Gate, Any, Any, list[dict[str, Any]]]:
        gate, _ = gate_with({**POLICY, "rules": {"r": {"ask": name, "approver": "finance"}}}, channels=[Inbox()])
        ran: list[dict[str, Any]] = []

        @mcp_tool("pay", "Pay", MCP_SCHEMA)
        async def pay(args: dict[str, Any]) -> dict[str, Any]:
            ran.append(copy.deepcopy(args))
            return {"content": [{"type": "text", "text": "ok"}]}

        [wrapped] = cas.tools(gate, [pay], server="payments")
        return gate, cas.can_use_tool(gate), wrapped, ran

    async def approve(args: dict[str, Any]) -> tuple[Any, list[dict[str, Any]], str, Any]:
        gate, permit, wrapped, ran = make()
        task = asyncio.ensure_future(permit(name, args, ToolPermissionContext(tool_use_id="toolu_1", suggestions=[])))
        digest = await _approve_pending(gate)
        out = await task
        assert isinstance(out, PermissionResultAllow)
        return wrapped, ran, digest, out

    async def approve_and_run(args: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        wrapped, ran, digest, out = await approve(args)
        await wrapped.handler(out.updated_input)
        return digest, ran

    async def approve_then_mutate(args: dict[str, Any], mutated: dict[str, Any]) -> list[dict[str, Any]]:
        wrapped, ran, _, _ = await approve(args)
        # No ticket matches the mutated args, and without hooks() the handler gates the call itself: it waits for an
        # approval of its own and never runs on the first one.
        other = asyncio.ensure_future(wrapped.handler(copy.deepcopy(mutated)))
        for _ in range(50):
            await asyncio.sleep(0)
        assert not other.done() or other.result().get("is_error") is True
        other.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await other
        return ran

    return Fixture(approve_and_run, approve_then_mutate)


BUILTIN_POLICY: dict[str, Any] = {
    **POLICY,
    "rules": {"r": {"ask": "Pay", "approver": "finance"}},
    "secrets": {"Pay": ["$.args.card.number"]},
}
"""A built-in tool has no schema the adapter can read: the policy declares its secret."""


def _claude_builtin_fixture(variant: str = "plain") -> Fixture:
    """``hooks()`` on a built-in tool: Claude runs the hook's ``updatedInput``; PostToolUse reports what ran."""
    del variant
    from viewportai.hitl import claude_agent_sdk as cas

    def make() -> tuple[hitl.Gate, Any, Any, list[hitl.HitlError]]:
        errors: list[hitl.HitlError] = []
        gate, _ = gate_with(BUILTIN_POLICY, channels=[Inbox()], receipts=True)
        h = cas.hooks(gate, on_error=lambda e, _call: errors.append(e))
        return gate, h["PreToolUse"][0].hooks[0], h["PostToolUse"][0].hooks[0], errors

    def event(kind: str, args: dict[str, Any]) -> Any:
        base: dict[str, Any] = {
            "hook_event_name": kind,
            "session_id": "s-1",
            "transcript_path": "/tmp/t.jsonl",
            "cwd": "/work",
            "tool_name": "Pay",
            "tool_input": args,
            "tool_use_id": "toolu_1",
        }
        if kind == "PreToolUse":
            base["permission_mode"] = "default"
        else:
            base["tool_response"] = "ok"
        return base

    async def approve(args: dict[str, Any]) -> tuple[hitl.Gate, Any, list[hitl.HitlError], str, dict[str, Any]]:
        gate, pre, post, errors = make()
        task = asyncio.ensure_future(pre(event("PreToolUse", args), "toolu_1", {"signal": None}))
        digest = await _approve_pending(gate)
        out = (await task)["hookSpecificOutput"]
        assert out["permissionDecision"] == "allow"
        return gate, post, errors, digest, out["updatedInput"]

    async def approve_and_run(args: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        _, post, errors, digest, updated = await approve(args)
        ran = [copy.deepcopy(updated)]  # Claude runs exactly the hook's updatedInput
        await post(event("PostToolUse", updated), "toolu_1", {"signal": None})
        assert errors == []
        return digest, ran

    async def approve_then_mutate(args: dict[str, Any], mutated: dict[str, Any]) -> list[dict[str, Any]]:
        # A built-in runs outside the adapter: a later hook rewriting updatedInput cannot be stopped, only detected.
        gate, post, errors, _, _ = await approve(args)
        await post(event("PostToolUse", mutated), "toolu_1", {"signal": None})
        assert [e.code for e in errors] == ["hitl.args_mismatch"], "the rewrite was not reported"
        store_receipts = gate.store.receipts
        assert store_receipts is not None
        executed = [r async for r in store_receipts.read() if r["kind"] == "executed"]
        assert executed and executed[-1]["ok"] is False
        assert executed[-1].get("error_type") == "hitl.args_mismatch"
        return []  # detected and recorded as failed: nothing ran that the record calls approved

    return Fixture(approve_and_run, approve_then_mutate)


def _langgraph_tools_fixture(variant: str = "plain") -> Fixture:
    """``langgraph.tools()`` inside a custom graph's ToolNode."""
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
    from langchain_core.messages import AIMessage
    from langchain_core.tools import StructuredTool
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.graph import START, MessagesState, StateGraph
    from langgraph.prebuilt import ToolNode

    from viewportai.hitl import langgraph as lg

    class Scripted(GenericFakeChatModel):
        def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
            return self

    def graph_for(gate: hitl.Gate, args: dict[str, Any], ran: list[dict[str, Any]]) -> Any:
        call = AIMessage(content="", tool_calls=[{"name": "pay", "args": args, "id": "c1", "type": "tool_call"}])
        llm = Scripted(messages=iter([call, AIMessage("done")]))

        def agent_node(state: Any) -> dict[str, Any]:
            return {"messages": [llm.invoke(state["messages"])]}

        def route(state: Any) -> str:
            last = state["messages"][-1]
            return "tools" if isinstance(last, AIMessage) and last.tool_calls else "__end__"

        g = StateGraph(MessagesState)
        g.add_node("agent", agent_node)
        g.add_node("tools", ToolNode(lg.tools(gate, [StructuredTool.from_function(pay_tool(variant, ran))])))
        g.add_edge(START, "agent")
        g.add_conditional_edges("agent", route)
        g.add_edge("tools", "agent")
        return g.compile(checkpointer=InMemorySaver())

    config: Any = {"configurable": {"thread_id": "t-1"}}
    start: Any = {"messages": [{"role": "user", "content": "pay"}]}

    async def approve_and_run(args: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        gate, _ = gate_with(POLICY, channels=[Inbox()])
        ran: list[dict[str, Any]] = []
        graph = graph_for(gate, args, ran)
        r1 = await graph.ainvoke(start, config, version="v2")
        digest = await _approve_pending(gate)
        await graph.ainvoke(lg.resume(r1), config, version="v2")
        return digest, ran

    async def approve_then_mutate(args: dict[str, Any], mutated: dict[str, Any]) -> list[dict[str, Any]]:
        gate, _ = gate_with(POLICY, channels=[Inbox()])
        ran: list[dict[str, Any]] = []
        await graph_for(gate, args, ran).ainvoke(start, config, version="v2")
        await _approve_pending(gate)
        await graph_for(gate, mutated, ran).ainvoke(start, config, version="v2")
        return ran

    return Fixture(approve_and_run, approve_then_mutate)


def _gate_decorator_fixture(variant: str = "plain") -> Fixture:
    """``@gate`` on an async function (wait mode: the call waits for the decision)."""

    def make() -> tuple[hitl.Gate, Any, list[dict[str, Any]]]:
        gate, _ = gate_with(POLICY, channels=[Inbox()])
        ran: list[dict[str, Any]] = []
        sync = pay_tool(variant, ran)

        async def pay(**kw: Any) -> str:
            return sync(**kw)

        pay.__signature__ = inspect.signature(sync)  # type: ignore[attr-defined]
        pay.__annotations__ = dict(sync.__annotations__)
        pay.__doc__ = "Pay."
        return gate, gate(pay), ran

    async def approve_and_run(args: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        gate, gated, ran = make()
        task = asyncio.ensure_future(gated(**copy.deepcopy(args)))
        digest = await _approve_pending(gate)
        await task
        return digest, ran

    async def approve_then_mutate(args: dict[str, Any], mutated: dict[str, Any]) -> list[dict[str, Any]]:
        gate, gated, ran = make()
        task = asyncio.ensure_future(gated(**copy.deepcopy(args)))
        await _approve_pending(gate)
        await task
        ran.clear()
        # A different call is a different action: it waits for its own approval and never runs on the first one.
        other = asyncio.ensure_future(gated(**copy.deepcopy(mutated)))
        for _ in range(50):
            await asyncio.sleep(0)
        assert not other.done()
        other.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await other
        return ran

    return Fixture(approve_and_run, approve_then_mutate)


FIXTURES: dict[str, Callable[..., Fixture]] = {
    "gate.wrap": _wrap_fixture,
    "gate.decorator": _gate_decorator_fixture,
    "pydantic_ai": _pydantic_ai_fixture,
    "openai_agents": _openai_agents_fixture,
    "langgraph": _langgraph_fixture,
    "langgraph.tools": _langgraph_tools_fixture,
    "claude_agent_sdk": _claude_agent_sdk_fixture,
    "claude_agent_sdk.can_use_tool": _claude_can_use_tool_fixture,
    "claude_agent_sdk.builtin": _claude_builtin_fixture,
}

ENTRY_POINTS: dict[str, dict[str, str | None]] = {
    "langgraph": {"middleware": "langgraph", "tools": "langgraph.tools", "resume": None, "resumer": None},
    "openai_agents": {
        "tools": "openai_agents",
        "run": "openai_agents",
        "resume": "openai_agents",
        "is_suspended": None,
    },
    "claude_agent_sdk": {
        "hooks": "claude_agent_sdk.builtin",
        "can_use_tool": "claude_agent_sdk.can_use_tool",
        "tools": "claude_agent_sdk",
        "default_hook_timeout_s": None,
        "keep_alive": None,
        "resumer": None,
    },
    "pydantic_ai": {"toolset": "pydantic_ai", "results": "pydantic_ai"},
}
"""Every exported function of every adapter module, classified: an entry point names the fixture that drives it
(``None`` is a helper that never decides or runs a tool call). gate.wrap and ``@gate`` are covered by their fixtures."""


def test_every_adapter_module_has_a_fixture() -> None:
    """An adapter is a module of viewportai.hitl that defines ``ADAPTER``; each exported function must be classified,
    and every entry point must name a fixture here."""
    adapters: set[str] = set()
    for info in pkgutil.iter_modules(viewportai.hitl.__path__):
        if info.name.startswith("_") or info.name in ("testing", "pytest_plugin"):
            continue
        try:
            mod = importlib.import_module(f"viewportai.hitl.{info.name}")
        except ImportError:  # pragma: no cover - an optional extra that is not installed
            continue
        if isinstance(getattr(mod, "ADAPTER", None), str):
            adapters.add(info.name)
    assert adapters, "no adapter modules found"
    assert sorted(adapters - set(ENTRY_POINTS)) == [], "adapters without classified entry points"
    for name in sorted(adapters):
        mod = importlib.import_module(f"viewportai.hitl.{name}")
        functions = {n for n in getattr(mod, "__all__", []) if inspect.isfunction(getattr(mod, n))}
        unclassified = sorted(functions - set(ENTRY_POINTS[name]))
        assert not unclassified, f"{name}: exported functions not classified as entry point or helper: {unclassified}"
        for entry, fixture in ENTRY_POINTS[name].items():
            assert fixture is None or fixture in FIXTURES, f"{name}.{entry}: fixture {fixture!r} is missing"
    assert {"gate.wrap", "gate.decorator"} <= set(FIXTURES)


@pytest.mark.parametrize("adapter", sorted(FIXTURES))
async def test_executed_args_are_the_approved_args(adapter: str) -> None:
    SHOWN.clear()
    fixture = FIXTURES[adapter]()
    digest, ran = await fixture.approve_and_run(copy.deepcopy(ARGS))
    assert len(ran) == 1, f"{adapter}: the approved call ran {len(ran)} times"
    assert jcs_digest(ran[0]) == digest, f"{adapter}: executed {ran[0]} is not what the approval digested"
    # The card number is a secret (SecretStr where the tool is typed, a declared secret through the schema): the
    # approver never sees it, in the delivered request or the persisted approval.
    assert SHOWN, f"{adapter}: nothing was shown to an approver"
    for args in SHOWN:
        number = args["card"]["number"]
        assert isinstance(number, str) and number.startswith("[redacted hmac:"), f"{adapter}: approver saw {args}"


@pytest.mark.parametrize("mutation", sorted(MUTATIONS))
@pytest.mark.parametrize("adapter", sorted(FIXTURES))
async def test_mutating_the_call_after_approval_is_refused(adapter: str, mutation: str) -> None:
    fixture = FIXTURES[adapter]()
    ran = await fixture.approve_then_mutate(copy.deepcopy(ARGS), copy.deepcopy(MUTATIONS[mutation]))
    assert ran == [], f"{adapter}: {mutation} after approval ran {ran}"


@pytest.mark.parametrize("adapter", sorted(set(FIXTURES) - JSON_ONLY))
async def test_defaults_and_coercion_bind_what_executes(adapter: str) -> None:
    """Idempotent validation (a default filled in, a string coerced to an int): the approval binds what executes."""
    # Core tools validate strictly (no string-to-int coercion), so gate.wrap and @gate exercise the default only.
    raw = {**COERCED_RAW, "amount": 900} if adapter.startswith("gate.") else COERCED_RAW
    digest, ran = await FIXTURES[adapter]("coerce").approve_and_run(copy.deepcopy(raw))
    assert len(ran) == 1, f"{adapter}: the approved call ran {len(ran)} times"
    assert ran[0]["memo"] == "none" and ran[0]["amount"] == 900
    assert jcs_digest(ran[0]) == digest, f"{adapter}: executed {ran[0]} is not what the approval digested"


@pytest.mark.parametrize("adapter", sorted(set(FIXTURES) - JSON_ONLY))
async def test_a_validator_that_is_not_idempotent_never_runs_unapproved_args(adapter: str) -> None:
    """A validator that changes its own output: what runs is still exactly what was approved. Core tools (gate.wrap,
    @gate) never get that far: core refuses such a tool at the call (core.tool_args_unstable), before anything is asked
    or run."""
    if adapter in ("gate.wrap", "gate.decorator"):
        gate, _ = gate_with(POLICY, channels=[Inbox()])
        ran_: list[dict[str, Any]] = []
        wrapped = gate.wrap(core_tool(pay_tool("transform", ran_)))
        ctx = ToolContext(call_id="c1", attributes={"hitl": {"adapter": "x", "scope": "s", "wait": False}})
        with pytest.raises(SpecError) as refused:
            await wrapped.execute(copy.deepcopy(ARGS), ctx)
        assert refused.value.code == "core.tool_args_unstable"
        assert ran_ == []
        assert [a async for a in gate.pending()] == []
        return
    digest, ran = await FIXTURES[adapter]("transform").approve_and_run(copy.deepcopy(ARGS))
    for executed in ran:
        assert jcs_digest(executed) == digest, f"{adapter}: executed {executed} is not what the approval digested"


def test_a_prebuilt_function_tool_that_could_change_its_args_is_refused() -> None:
    """OpenAI Agents parses a prebuilt FunctionTool's args inside the SDK: one whose schema has defaults or is not
    strict could run args nobody approved, so tools() refuses it; a strict one without defaults is accepted."""
    from agents import function_tool

    from viewportai.hitl import openai_agents as oa

    gate, _ = gate_with(POLICY, channels=[Inbox()])
    ran: list[dict[str, Any]] = []
    with pytest.raises(hitl.HitlError) as defaults:
        oa.tools(gate, [function_tool(pay_tool("coerce", ran))], scope="s")
    assert defaults.value.code == "hitl.adapter_unsupported"
    with pytest.raises(hitl.HitlError) as loose:
        oa.tools(gate, [function_tool(pay_tool("plain", ran), strict_mode=False)], scope="s")
    assert loose.value.code == "hitl.adapter_unsupported"
    assert len(oa.tools(gate, [function_tool(pay_tool("plain", ran))], scope="s")) == 1
