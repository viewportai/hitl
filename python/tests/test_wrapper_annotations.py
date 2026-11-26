"""Every callable the package hands to a framework (or that frameworks introspect) has annotations resolvable at
runtime: typing.get_type_hints and inspect.signature(eval_str=True) succeed. Python 3.14 evaluates annotations lazily
(PEP 649/749), so a name imported only under TYPE_CHECKING breaks LangChain, Pydantic and SDK schema inference."""

from __future__ import annotations

import inspect
import typing
from typing import Any

import pytest
from viewportai.core import tool as core_tool

from .helpers import gate_with

if typing.TYPE_CHECKING:
    from viewportai import hitl


def _check(obj: object, where: str) -> None:
    # A function or method, or a wrapper that presents itself as one (``__wrapped__``), is introspected directly;
    # any other callable object through its bound ``__call__``.
    direct = inspect.isroutine(obj) or hasattr(obj, "__wrapped__")
    targets: list[object] = [obj] if direct else []
    if not inspect.isroutine(obj):
        targets.append(obj.__call__)  # type: ignore[operator]
    for t in targets:
        try:
            typing.get_type_hints(t)
            inspect.signature(cast_callable(t), eval_str=True)
        except Exception as e:  # pragma: no cover - the failure message names the wrapper
            pytest.fail(f"{where}: {type(e).__name__}: {e}")


def cast_callable(t: object) -> Any:
    return t


def _gate() -> hitl.Gate:
    gate, _ = gate_with({"default": "allow"})
    return gate


def test_gate_decorator_and_wrap() -> None:
    gate = _gate()

    @gate
    def sync_fn(order_id: str, amount: float) -> str:
        """Sync."""
        return order_id

    @gate
    async def async_fn(order_id: str, amount: float) -> str:
        """Async."""
        return order_id

    _check(sync_fn, "@gate sync")
    _check(async_fn, "@gate async")

    @core_tool
    def plain(order_id: str) -> str:
        """Plain."""
        return order_id

    wrapped = gate.wrap(plain)
    _check(wrapped.execute, "gate.wrap(...).execute")


def test_langgraph_wrappers() -> None:
    from langchain_core.tools import StructuredTool

    from viewportai.hitl import langgraph as lg

    gate = _gate()

    def pay(order_id: str) -> str:
        """Pay."""
        return order_id

    mw = lg.middleware(gate)
    for name in ("wrap_tool_call", "awrap_tool_call"):
        _check(getattr(mw, name), f"langgraph middleware.{name}")

    @core_tool
    def core_pay(order_id: str) -> str:
        """Pay."""
        return order_id

    for t in lg.tools(gate, [StructuredTool.from_function(pay), core_pay]):
        for name in ("invoke", "ainvoke", "_run"):
            _check(getattr(t, name), f"langgraph tools().{name}")


def test_openai_agents_wrappers() -> None:
    from viewportai.hitl import openai_agents as oa

    gate = _gate()

    def pay(order_id: str) -> str:
        """Pay."""
        return order_id

    @core_tool
    def core_pay(order_id: str) -> str:
        """Pay."""
        return order_id

    for t in oa.tools(gate, [pay, core_pay], scope="s"):
        _check(t.on_invoke_tool, f"openai tools({t.name}).on_invoke_tool")
        if callable(t.needs_approval):
            _check(t.needs_approval, f"openai tools({t.name}).needs_approval")
        for g in t.tool_input_guardrails or []:
            _check(g.guardrail_function, f"openai tools({t.name}) guardrail")


def test_claude_agent_sdk_wrappers() -> None:
    from claude_agent_sdk import tool as mcp_tool

    from viewportai.hitl import claude_agent_sdk as cas

    gate = _gate()
    for event, matchers in cas.hooks(gate).items():
        for m in matchers:
            for h in m.hooks:
                _check(h, f"claude hooks()[{event}]")
    permit = cas.can_use_tool(gate)
    _check(permit, "claude can_use_tool")

    @mcp_tool("pay", "Pay", {"order_id": str})
    async def pay(args: dict[str, Any]) -> dict[str, Any]:
        return {"content": []}

    [t] = cas.tools(gate, [pay], server="payments")
    _check(t.handler, "claude tools().handler")
    _check(cas.resumer(client=lambda options: None), "claude resumer()")  # type: ignore[arg-type]


def test_pydantic_ai_wrappers() -> None:
    from viewportai.hitl import pydantic_ai as pai

    gate = _gate()

    def pay(order_id: str) -> str:
        """Pay."""
        return order_id

    @core_tool
    def core_pay(order_id: str) -> str:
        """Pay."""
        return order_id

    ts = pai.toolset(gate, [pay, core_pay], scope="s")
    _check(ts.call_tool, "pydantic_ai toolset().call_tool")
    for t in getattr(ts.wrapped, "tools", {}).values():
        _check(t.function, f"pydantic_ai toolset() tool {t.name}")
