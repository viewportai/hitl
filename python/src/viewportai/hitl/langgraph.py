"""``viewportai.hitl.langgraph``: LangGraph / LangChain v1 integration (DESIGN 7.2), ``viewport-hitl[langgraph]``.

    agent = create_agent(model, tools, middleware=[hitl.langgraph.middleware(gate)], checkpointer=InMemorySaver())
    result = agent.invoke({"messages": [...]}, config, version="v2")   # result.interrupts holds pending approvals
    agent.invoke(hitl.langgraph.resume(result), config)                # after the approval was decided anywhere

Pending approvals use LangGraph's own ``interrupt()``: the value is a superset of LangChain's per-call
``tool_approval`` request plus a ``viewport`` key, so existing LangGraph UIs render it. The resume value is a wake-up
by default: the decision is read from the gate's store, where it arrived through an authenticated channel. Native
decisions in the resume payload count only with ``trust_resume=True`` (recorded as ``decided_via: resume_payload``).

The approval is consumed right before the tool runs (digest of the args about to run, current policy, limits, single
use), in the same wrapper that interrupted, so it is the execution-time check as well.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal, Protocol, TypeAlias, TypedDict, TypeGuard, TypeVar, cast

# Imported at runtime, not under TYPE_CHECKING: frameworks introspect the callables this module hands them
# (typing.get_type_hints, inspect.signature), and Python 3.14 resolves their annotations lazily (PEP 649/749).
from langchain.agents.middleware import AgentMiddleware, ToolCallRequest
from langchain_core.messages import ToolMessage
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import BaseTool
from langgraph.config import get_config
from langgraph.errors import GraphBubbleUp
from langgraph.types import Command, Interrupt, interrupt
from pydantic import ConfigDict
from viewportai.core import Tool, ToolContext

from ._authorization import Authorization
from ._digest import freeze_args
from ._errors import HitlError
from ._gate import Gate, gated_by
from ._pydantic_args import pydantic_parser
from ._sync import run_sync
from ._types import Actor, Approval

__all__ = [
    "ActionFields",
    "HitlMiddleware",
    "LangGraphToolCall",
    "ResumableGraph",
    "ViewportInterrupt",
    "WakeUp",
    "middleware",
    "resume",
    "resumer",
    "tools",
]

ADAPTER: Final = "langgraph"
CHECKPOINTER_KEY: Final = "__pregel_checkpointer"
_SELF_GATED: Final = "__viewport_hitl_langgraph__"

R = TypeVar("R")


class ActionFields(TypedDict, total=False):
    """Extra action fields derived per call: who the agent acts for, tenant, resource, extra context."""

    actor: Actor | Mapping[str, Any]
    tenant: str
    resource: str
    context: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class LangGraphToolCall:
    """One tool call as the adapter sees it."""

    name: str
    args: Any
    id: str | None
    config: Mapping[str, Any]
    """The LangGraph config of the running task (``configurable.thread_id``...)."""
    schema: Mapping[str, Any] | None = None
    """The tool's JSON schema, when known: it declares secrets for masking (review H6-2), never validates."""


ActionFn: TypeAlias = Callable[[LangGraphToolCall], "ActionFields | None"]


def _tool_schema(tool: object) -> dict[str, Any] | None:
    """A LangChain tool's input JSON schema (``get_input_jsonschema``), or None when it has none."""
    get = getattr(tool, "get_input_jsonschema", None)
    if not callable(get):
        return None
    try:
        out = get()
    except Exception:
        return None
    return dict(cast("Mapping[str, Any]", out)) if isinstance(out, Mapping) else None


class ViewportInterrupt(TypedDict):
    """The interrupt value: LangChain's per-call ``tool_approval`` request plus a ``viewport`` key."""

    type: Literal["tool_approval"]
    tool_call_id: str
    name: str
    args: Any
    description: str
    viewport: dict[str, Any]


class WakeUp(TypedDict):
    """The wake-up resume value: the decision is read from the store."""

    viewport_approval_id: str


RESPONSE_SCHEMA: Final[dict[str, Any]] = {
    "anyOf": [
        {
            "type": "object",
            "properties": {"viewport_approval_id": {"type": "string"}},
            "required": ["viewport_approval_id"],
        },
        {"type": "object", "properties": {"type": {"const": "approve"}}, "required": ["type"]},
        {
            "type": "object",
            "properties": {
                "type": {"const": "edit"},
                "edited_action": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}, "args": {"type": "object"}},
                    "required": ["name", "args"],
                },
            },
            "required": ["type", "edited_action"],
        },
        {
            "type": "object",
            "properties": {"type": {"const": "reject"}, "message": {"type": "string"}},
            "required": ["type"],
        },
        {
            "type": "object",
            "properties": {"type": {"const": "respond"}, "message": {"type": "string"}},
            "required": ["type", "message"],
        },
    ]
}
"""JSON Schema for the resume value, surfaced to clients as ``Interrupt.response_schema`` (not used to validate)."""


# ---------------------------------------------------------------- helpers


def _is_mapping(v: object) -> TypeGuard[Mapping[str, Any]]:
    return isinstance(v, Mapping)


def _configurable(config: Mapping[str, Any]) -> Mapping[str, Any]:
    c = config.get("configurable")
    return c if _is_mapping(c) else {}


def _current_config(fallback: Mapping[str, Any] | None = None) -> Mapping[str, Any]:
    try:
        return cast("Mapping[str, Any]", get_config())
    except RuntimeError:
        return fallback or {}


def _fail_text(e: BaseException) -> str:
    reason = e.code if isinstance(e, HitlError) else "the approval check failed, so the call was denied"
    return f"Not approved: {reason}"


def _refusal(auth: Authorization) -> str:
    return auth.message or f"Not approved: {auth.status}"


def _content(result: object) -> str:
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(result)


@dataclass(frozen=True, slots=True)
class _Native:
    """A native LangChain decision from a trusted resume payload."""

    type: Literal["approve", "edit", "reject", "respond"]
    args: Mapping[str, Any] | None = None
    message: str | None = None


def _parse_decision(v: object, tool: str) -> _Native | None:
    if not _is_mapping(v):
        return None
    kind = v.get("type")
    message = v.get("message")
    if kind == "approve":
        return _Native("approve")
    if kind == "edit":
        ea = v.get("edited_action")
        if not _is_mapping(ea) or ea.get("name") != tool or not _is_mapping(ea.get("args")):
            return None
        return _Native("edit", args=dict(cast("Mapping[str, Any]", ea["args"])))
    if kind == "reject" and (message is None or isinstance(message, str)):
        return _Native("reject", message=message)
    if kind == "respond" and isinstance(message, str):
        return _Native("respond", message=message)
    return None


# ---------------------------------------------------------------- the gating core


@dataclass(frozen=True, slots=True)
class _Refuse:
    message: str
    status: Literal["error", "success"] = "error"


class _Gating:
    """What one gated call does, independent of sync or async drivers and of who runs the tool."""

    __slots__ = ("_action", "_gate", "_resume_by", "_trust_resume")

    def __init__(self, gate: Gate, *, trust_resume: bool, resume_by: str, action: ActionFn | None) -> None:
        self._gate = gate
        self._trust_resume = trust_resume
        self._resume_by = resume_by
        self._action = action

    @property
    def gate(self) -> Gate:
        return self._gate

    def precheck(self, call: LangGraphToolCall) -> _Refuse | None:
        if not _configurable(call.config).get(CHECKPOINTER_KEY):
            raise HitlError(
                "hitl.checkpointer_required",
                "The LangGraph adapter needs a checkpointer (e.g. InMemorySaver) so pending approvals survive; "
                "pass one to create_agent or compile()",
            )
        if not call.id:
            return _Refuse(f"Not approved: the call to {call.name} has no tool call id")
        return None

    def request(self, call: LangGraphToolCall) -> tuple[dict[str, Any], dict[str, Any]]:
        """The action and the ``authorize`` options for this call."""
        conf = _configurable(call.config)
        thread = conf.get("thread_id")
        thread_id = str(thread) if thread is not None else None
        extra: ActionFields = (self._action(call) if self._action is not None else None) or {}
        context: dict[str, Any] = dict(extra.get("context") or {})
        if thread_id is not None:
            context["thread_id"] = thread_id
        action: dict[str, Any] = {"tool": call.name, "args": call.args, "call_id": call.id, "context": context}
        if "actor" in extra:
            actor = extra["actor"]
            action["actor"] = actor.to_json() if isinstance(actor, Actor) else dict(actor)
        if "tenant" in extra:
            action["tenant"] = extra["tenant"]
        if "resource" in extra:
            action["resource"] = extra["resource"]
        resume: dict[str, Any] = {"adapter": ADAPTER, "tool_call_id": call.id}
        if thread_id is not None:
            resume["thread_id"] = thread_id
        opts: dict[str, Any] = {"wait": False, "adapter": ADAPTER, "scope": thread_id or "-", "resume": resume}
        if call.schema is not None:
            opts["secrets_schema"] = call.schema
        return action, opts

    async def authorize(self, action: Mapping[str, Any], opts: Mapping[str, Any]) -> Authorization:
        return await self._gate.authorize(action, **opts)

    async def apply_resume(self, approval: Approval, resumed: object, tool: str) -> str | None:
        """Record a native decision from a trusted resume payload. Returns the ``respond`` message, if any."""
        native = _parse_decision(resumed, tool) if self._trust_resume else None
        if native is None:
            return None
        by = self._resume_by
        review: dict[str, Any]
        if native.type == "approve":
            review = {"answer": "approve", "by": by}
        elif native.type == "edit":
            review = {"answer": "approve", "by": by, "edited_args": native.args}
        else:
            review = {"answer": "deny", "by": by}
            if native.message is not None:
                review["message"] = native.message
        await self._gate.respond(approval.id, review, trusted=True, via="resume_payload")
        return native.message if native.type == "respond" else None

    @staticmethod
    def interrupt_value(call: LangGraphToolCall, auth: Authorization, approval: Approval) -> ViewportInterrupt:
        reason = approval.decision.reason
        lead = reason if reason else "Tool execution requires approval"
        return {
            "type": "tool_approval",
            "tool_call_id": cast("str", call.id),
            "name": call.name,
            # The stored (redacted) args: what reviewers may see.
            "args": approval.action.args,
            "description": f"{lead}\n\nTool: {call.name}",
            "viewport": {
                "approval_id": approval.id,
                "action_digest": approval.action_digest,
                "status": approval.status,
                "risk": auth.decision.risk,
                "rules": list(approval.decision.rules),
                "reason": reason,
                "expires_at": approval.expires_at,
            },
        }

    @staticmethod
    def outcome(auth: Authorization, responded: str | None) -> _Refuse | None:
        if auth.granted:
            return None
        if responded is not None and auth.status == "denied":
            return _Refuse(responded, "success")
        return _Refuse(_refusal(auth))


def _reraise(e: BaseException) -> bool:
    return isinstance(e, GraphBubbleUp) or (isinstance(e, HitlError) and e.code == "hitl.checkpointer_required")


def _unstable(parse: Callable[[Any], Any] | None, granted: Any) -> HitlError | None:  # noqa: ANN401
    """H6-3: the tool validates the granted args again; an error when that would change them."""
    if parse is None:
        return None
    try:
        if freeze_args(parse(granted)).args == granted:
            return None
    except Exception:  # noqa: S110 - a validation failure is unstable too
        pass
    return HitlError(
        "hitl.args_unstable", "Not approved: the tool's input validation changes the approved args, so they cannot run"
    )


def _bind(call: LangGraphToolCall, parse: Callable[[Any], Any] | None) -> LangGraphToolCall | _Refuse:
    """H6-3: gate the args the tool will run with (its schema's output), not the model's raw args. Args the schema
    rejects are refused here; the tool never runs ungated."""
    if parse is None:
        return call
    try:
        return dataclasses.replace(call, args=parse(call.args))
    except Exception:
        return _Refuse(f"Not approved: the args do not match {call.name}'s input schema")


async def _agate(
    g: _Gating,
    call: LangGraphToolCall,
    run: Callable[[Any], Awaitable[R]],
    failed: Callable[[R], bool],
    parse: Callable[[Any], Any] | None = None,
) -> R | _Refuse:
    """Gate one call inside a running LangGraph task (async driver). Every error that is not LangGraph control flow
    denies."""
    refused = g.precheck(call)
    if refused is not None:
        return refused
    responded: str | None = None
    try:
        action, opts = g.request(call)
        auth = await g.authorize(action, opts)
        while auth.pending and auth.approval is not None:
            approval = auth.approval
            # Raises GraphInterrupt the first time; returns the resume value on replay.
            resumed = interrupt(g.interrupt_value(call, auth, approval), response_schema=RESPONSE_SCHEMA)
            responded = await g.apply_resume(approval, resumed, call.name)
            auth = await g.authorize(action, opts)
    except Exception as e:
        if _reraise(e):
            raise
        return _Refuse(_fail_text(e))
    out = g.outcome(auth, responded)
    if out is not None:
        return out
    unstable = _unstable(parse, auth.args)
    if unstable is not None:
        await auth.failed(unstable)
        return _Refuse(unstable.message)
    stop = auth.keep_alive()
    try:
        result = await run(auth.args)
    except BaseException as e:
        stop()
        await auth.failed(e)
        raise
    stop()
    if failed(result):
        await auth.failed(RuntimeError("the tool returned an error message"))
    else:
        await auth.succeeded()
    return result


def _gate_sync(
    g: _Gating,
    call: LangGraphToolCall,
    run: Callable[[Any], R],
    failed: Callable[[R], bool],
    parse: Callable[[Any], Any] | None = None,
) -> R | _Refuse:
    """The sync driver: the same steps, with the gate's coroutines run to completion and ``interrupt()`` called in the
    graph's own thread (it reads the task's config)."""
    refused = g.precheck(call)
    if refused is not None:
        return refused
    responded: str | None = None
    try:
        action, opts = g.request(call)
        auth = run_sync(g.authorize(action, opts))
        while auth.pending and auth.approval is not None:
            approval = auth.approval
            resumed = interrupt(g.interrupt_value(call, auth, approval), response_schema=RESPONSE_SCHEMA)
            responded = run_sync(g.apply_resume(approval, resumed, call.name))
            auth = run_sync(g.authorize(action, opts))
    except Exception as e:
        if _reraise(e):
            raise
        return _Refuse(_fail_text(e))
    out = g.outcome(auth, responded)
    if out is not None:
        return out
    unstable = _unstable(parse, auth.args)
    if unstable is not None:
        run_sync(auth.failed(unstable))
        return _Refuse(unstable.message)
    try:
        result = run(auth.args)
    except BaseException as e:
        run_sync(auth.failed(e))
        raise
    if failed(result):
        run_sync(auth.failed(RuntimeError("the tool returned an error message")))
    else:
        run_sync(auth.succeeded())
    return result


def _refusal_message(call: LangGraphToolCall, r: _Refuse) -> ToolMessage:
    return ToolMessage(content=r.message, tool_call_id=call.id or "", name=call.name, status=r.status)


def _is_error_message(r: object) -> bool:
    return isinstance(r, ToolMessage) and r.status == "error"


def _core_result(call: LangGraphToolCall, result: object) -> ToolMessage:
    return ToolMessage(content=_content(result), tool_call_id=call.id or "", name=call.name)


def _core_tool_of(tool: BaseTool | None, gate: Gate) -> Tool[Any] | None:
    """The ungated core Tool behind a LangChain tool built from a function this gate already gates."""
    if tool is None:
        return None
    for fn in (getattr(tool, "func", None), getattr(tool, "coroutine", None)):
        mark = gated_by(fn) if fn is not None else None
        if mark is not None and mark.gate is gate:
            return mark.tool
    return None


# ---------------------------------------------------------------- middleware


class HitlMiddleware(AgentMiddleware):
    """The agent middleware for ``create_agent``: every tool call is gated in ``wrap_tool_call`` / ``awrap_tool_call``
    (LangChain's per-call mode). Allow runs it with the frozen args, deny returns the reason to the model as an error
    ``ToolMessage``, ask interrupts. Tools built with ``tools(gate, ...)`` for the same gate gate themselves and pass
    straight through; a function this gate already gates (``@gate``) runs ungated behind the middleware, so a call is
    never gated twice."""

    def __init__(
        self,
        gate: Gate,
        *,
        trust_resume: bool = False,
        resume_by: str = "langgraph:resume",
        action: ActionFn | None = None,
    ) -> None:
        super().__init__()
        self._g = _Gating(gate, trust_resume=trust_resume, resume_by=resume_by, action=action)

    @property
    def name(self) -> str:
        return "viewport-hitl"

    def _call(self, request: ToolCallRequest) -> LangGraphToolCall:
        tc = request.tool_call
        runtime: object = cast("Any", request).runtime
        runtime_config = cast("Mapping[str, Any] | None", getattr(runtime, "config", None))
        return LangGraphToolCall(
            name=tc["name"],
            args=tc["args"],
            id=tc.get("id"),
            config=_current_config(runtime_config),
            schema=_tool_schema(request.tool),
        )

    def _passes(self, request: ToolCallRequest) -> bool:
        return getattr(request.tool, _SELF_GATED, None) is self._g.gate

    def wrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], ToolMessage | Command[Any]],
    ) -> ToolMessage | Command[Any]:
        if self._passes(request):
            return handler(request)
        inner = _core_tool_of(request.tool, self._g.gate)
        parse = None if inner is not None else pydantic_parser(getattr(request.tool, "args_schema", None))
        bound = _bind(self._call(request), parse)
        if isinstance(bound, _Refuse):
            return _refusal_message(self._call(request), bound)
        call = bound

        def run(args: Any) -> ToolMessage | Command[Any]:  # noqa: ANN401 - args are any JSON
            if inner is not None:
                return _core_result(call, run_sync(inner.execute(args, ToolContext(call_id=call.id))))
            return handler(request.override(tool_call={**request.tool_call, "args": args}))

        out = _gate_sync(self._g, call, run, _is_error_message, parse)
        return _refusal_message(call, out) if isinstance(out, _Refuse) else out

    async def awrap_tool_call(
        self,
        request: ToolCallRequest,
        handler: Callable[[ToolCallRequest], Awaitable[ToolMessage | Command[Any]]],
    ) -> ToolMessage | Command[Any]:
        if self._passes(request):
            return await handler(request)
        inner = _core_tool_of(request.tool, self._g.gate)
        parse = None if inner is not None else pydantic_parser(getattr(request.tool, "args_schema", None))
        bound = _bind(self._call(request), parse)
        if isinstance(bound, _Refuse):
            return _refusal_message(self._call(request), bound)
        call = bound

        async def run(args: Any) -> ToolMessage | Command[Any]:  # noqa: ANN401 - args are any JSON
            if inner is not None:
                return _core_result(call, await inner.execute(args, ToolContext(call_id=call.id)))
            return await handler(request.override(tool_call={**request.tool_call, "args": args}))

        out = await _agate(self._g, call, run, _is_error_message, parse)
        return _refusal_message(call, out) if isinstance(out, _Refuse) else out


def middleware(
    gate: Gate,
    *,
    trust_resume: bool = False,
    resume_by: str = "langgraph:resume",
    action: ActionFn | None = None,
) -> HitlMiddleware:
    """The ``create_agent`` middleware that gates every tool call (DESIGN 7.2).

    ``trust_resume`` accepts native LangChain decisions (``approve | edit | reject | respond``) in the resume payload
    as reviews. Off by default: whoever can call ``graph.invoke(Command(resume=...))`` could otherwise approve
    anything. ``action`` derives per-call action fields (actor, tenant, resource, context)."""
    return HitlMiddleware(gate, trust_resume=trust_resume, resume_by=resume_by, action=action)


# ---------------------------------------------------------------- tools for custom graphs


ToolInput: TypeAlias = "BaseTool | Tool[Any] | Callable[..., Any]"
"""A LangChain tool, a core Tool (gated or not), or a function gated with ``@gate``."""


class _GatedTool(BaseTool):
    """A LangChain tool that gates itself, so ``interrupt()`` fires inside the tool node."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    gating: Any = None
    inner_lc: Any = None
    inner_core: Any = None

    def _run(self, *args: Any, **kwargs: Any) -> Any:  # noqa: ANN401 - BaseTool's own signature
        raise NotImplementedError  # invoke and ainvoke are overridden

    def _split(self, input: Any, config: RunnableConfig | None) -> LangGraphToolCall:  # noqa: ANN401
        cfg = _current_config(cast("Mapping[str, Any] | None", config))
        if _is_mapping(input) and input.get("type") == "tool_call":
            return LangGraphToolCall(
                name=self.name, args=input.get("args"), id=input.get("id"), config=cfg, schema=_tool_schema(self)
            )
        return LangGraphToolCall(name=self.name, args=input, id=None, config=cfg, schema=_tool_schema(self))

    def _lc_input(self, call: LangGraphToolCall, args: Any) -> Any:  # noqa: ANN401
        return {"name": self.name, "args": args, "id": call.id, "type": "tool_call"}

    def _parser(self) -> Callable[[Any], Any] | None:
        return None if self.inner_core is not None else pydantic_parser(getattr(self.inner_lc, "args_schema", None))

    def invoke(self, input: Any, config: RunnableConfig | None = None, **kwargs: Any) -> Any:  # noqa: ANN401
        parse = self._parser()
        bound = _bind(self._split(input, config), parse)
        if isinstance(bound, _Refuse):
            return _refusal_message(self._split(input, config), bound)
        call = bound
        g = cast("_Gating", self.gating)

        def run(args: Any) -> Any:  # noqa: ANN401
            if self.inner_core is not None:
                core = cast("Tool[Any]", self.inner_core)
                return _core_result(call, run_sync(core.execute(args, ToolContext(call_id=call.id))))
            return cast("BaseTool", self.inner_lc).invoke(self._lc_input(call, args), config, **kwargs)

        out = _gate_sync(g, call, run, _is_error_message, parse)
        return _refusal_message(call, out) if isinstance(out, _Refuse) else out

    async def ainvoke(self, input: Any, config: RunnableConfig | None = None, **kwargs: Any) -> Any:  # noqa: ANN401
        parse = self._parser()
        bound = _bind(self._split(input, config), parse)
        if isinstance(bound, _Refuse):
            return _refusal_message(self._split(input, config), bound)
        call = bound
        g = cast("_Gating", self.gating)

        async def run(args: Any) -> Any:  # noqa: ANN401
            if self.inner_core is not None:
                core = cast("Tool[Any]", self.inner_core)
                return _core_result(call, await core.execute(args, ToolContext(call_id=call.id)))
            return await cast("BaseTool", self.inner_lc).ainvoke(self._lc_input(call, args), config, **kwargs)

        out = await _agate(g, call, run, _is_error_message, parse)
        return _refusal_message(call, out) if isinstance(out, _Refuse) else out


def _core_of(t: object) -> Tool[Any] | None:
    """The ungated core Tool behind a core Tool or an ``@gate`` function."""
    mark = gated_by(t)
    if mark is not None:
        return mark.tool
    return cast("Tool[Any]", t) if isinstance(t, Tool) else None  # type: ignore[redundant-cast]  # pyright sees Tool[Unknown]


def tools(
    gate: Gate,
    tools: Sequence[ToolInput],
    *,
    trust_resume: bool = False,
    resume_by: str = "langgraph:resume",
    action: ActionFn | None = None,
) -> list[BaseTool]:
    """Gated LangChain tools for custom graphs (``ToolNode``) and for passing core or ``@gate`` tools to
    ``create_agent``: the gate runs inside the tool, so ``interrupt()`` fires in the tool node. Gated core tools are
    unwrapped, so a call is never gated twice; ``middleware(gate)`` lets these through.

    Caveat from LangGraph: with several calls in one bare ``ToolNode`` task, every call in that task replays on
    resume. The gate's idempotency makes gated replays safe, but other tools in the same node must be idempotent too.
    """
    g = _Gating(gate, trust_resume=trust_resume, resume_by=resume_by, action=action)
    out: list[BaseTool] = []
    for t in tools:
        if isinstance(t, BaseTool):
            if getattr(t, _SELF_GATED, None) is gate:
                out.append(t)
                continue
            wrapped = _GatedTool(
                name=t.name,
                description=t.description,
                args_schema=t.args_schema,
                gating=g,
                inner_lc=t,
            )
        else:
            core = _core_of(t)
            if core is None:
                raise HitlError(
                    "hitl.adapter_options",
                    f"tools() takes LangChain tools, core Tools or @gate functions, got {type(t).__name__}",
                )
            wrapped = _GatedTool(
                name=core.name,
                description=core.description or core.name,
                args_schema=dict(core.input_schema),
                gating=g,
                inner_core=core,
            )
        object.__setattr__(wrapped, _SELF_GATED, gate)
        out.append(wrapped)
    return out


# ---------------------------------------------------------------- resuming


def _viewport_id(i: Interrupt) -> str | None:
    v: object = i.value
    vp = v.get("viewport") if _is_mapping(v) else None
    aid = vp.get("approval_id") if _is_mapping(vp) else None
    return aid if isinstance(aid, str) else None


def _interrupts_of(source: object) -> Sequence[Interrupt]:
    if source is None:
        return ()
    if _is_mapping(source):
        return cast("Sequence[Interrupt]", source.get("__interrupt__") or ())
    found = getattr(source, "interrupts", None)
    if found is not None:
        return cast("Sequence[Interrupt]", found)
    return cast("Sequence[Interrupt]", source)


def resume(interrupts: object) -> Command[Any]:
    """The resume command for pending Viewport interrupts: ``Command(resume={interrupt_id: {"viewport_approval_id":
    ...}})``. Accepts the interrupts, a ``GraphOutput`` (``version="v2"``) or a v1 result dict with ``__interrupt__``.
    Other interrupts are left pending. The value is a wake-up: the decision is always read from the store."""
    wake: dict[str, WakeUp] = {}
    for i in _interrupts_of(interrupts):
        aid = _viewport_id(i)
        if aid is not None:
            wake[i.id] = {"viewport_approval_id": aid}
    return Command(resume=wake)


class ResumableGraph(Protocol):
    """The parts of a compiled graph the resumer uses: ``aget_state`` and ``ainvoke``."""

    async def aget_state(self, config: Any, /) -> Any: ...  # noqa: ANN401 - LangGraph's own types
    async def ainvoke(self, input: Any, config: Any, /) -> Any: ...  # noqa: ANN401


def resumer(
    graph: ResumableGraph,
    *,
    configurable: Mapping[str, Any] | None = None,
    on_resumed: Callable[[Any, Approval], object] | None = None,
    on_error: Callable[[BaseException, Approval], object] | None = None,
    background: bool = True,
) -> Callable[[Approval], Awaitable[None]]:
    """An ``on_decided`` hook that resumes the right thread when an approval is decided anywhere:
    ``gate.on_decided(hitl.langgraph.resumer(agent))``. It finds the thread's interrupt for the approval and invokes
    the graph with a wake-up (never a decision). By default it runs in the background, so a channel callback is not
    held open by the agent run; ``background=False`` awaits it (tests, scripts)."""
    tasks: set[asyncio.Task[None]] = set()

    async def run(approval: Approval) -> None:
        r = approval.resume or {}
        thread_id = r.get("thread_id")
        config = {"configurable": {**(configurable or {}), "thread_id": thread_id}}
        try:
            state = await graph.aget_state(config)
            pending = [i for t in getattr(state, "tasks", ()) for i in (getattr(t, "interrupts", None) or ())]
            match = next((i for i in pending if _viewport_id(i) == approval.id), None)
            if match is None:
                return
            result = await graph.ainvoke(Command(resume={match.id: {"viewport_approval_id": approval.id}}), config)
            if on_resumed is not None:
                on_resumed(result, approval)
        except Exception as e:
            if on_error is not None:
                on_error(e, approval)

    async def hook(approval: Approval) -> None:
        r = approval.resume
        if r is None or r.get("adapter") != ADAPTER or not isinstance(r.get("thread_id"), str):
            return
        if not background:
            await run(approval)
            return
        task = asyncio.get_running_loop().create_task(run(approval))
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    return hook
