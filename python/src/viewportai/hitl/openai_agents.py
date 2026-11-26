"""``viewportai.hitl.openai_agents``: OpenAI Agents SDK (Python) integration (DESIGN 7.4), ``[openai-agents]``.

    agent = Agent(name="support", tools=hitl.openai_agents.tools(gate, [issue_refund]))
    result = await hitl.openai_agents.run(agent, "Refund A-1002 for $900", gate=gate)    # waits for each decision
    paused = await hitl.openai_agents.run(agent, text, gate=gate, wait=False)          # Suspended(state, approvals)
    done = await hitl.openai_agents.resume(agent, saved_state, gate=gate)              # re-checks the store

Per gated tool: ``needs_approval`` asks the gate (true only while an approval is pending), a tool input guardrail
refuses anything the gate does not grant (policy denials never reach a human or the tool), and an execution wrapper
around ``on_invoke_tool`` redeems the approval right before the function runs: the args about to run must digest to an
approved, unconsumed approval. A serialized ``RunState`` is unauthenticated, so approvals it carries are never trusted:
``run`` and ``resume`` read every decision from the gate's store before applying it to the state.

Local MCP tools: wrap the function tools ``MCPUtil.get_function_tools(...)`` returns with ``tools(gate, ...)``. The
``require_approval`` callable an MCP server takes receives ``(run_context, agent, tool)``, never the call's args or id,
so it cannot bind an approval to an action.
"""

from __future__ import annotations

import dataclasses
import json
import weakref
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import (
    Any,
    Final,
    Generic,
    Literal,
    TypeAlias,
    TypedDict,
    TypeGuard,
    TypeVar,
    cast,
    overload,
)

# Imported at runtime, not under TYPE_CHECKING: frameworks introspect the callables this module hands them
# (typing.get_type_hints, inspect.signature), and Python 3.14 resolves their annotations lazily (PEP 649/749).
from agents import (
    Agent,
    FunctionTool,
    RunContextWrapper,
    Runner,
    RunResult,
    RunState,
    ToolApprovalItem,
    ToolGuardrailFunctionOutput,
    ToolInputGuardrailData,
    function_tool,
    tool_input_guardrail,
)
from agents.function_schema import function_schema
from agents.tool_context import ToolContext as AgentsToolContext
from pydantic_core import to_jsonable_python
from viewportai.core import Event, Tool, ToolContext

from ._authorization import Authorization
from ._digest import freeze_args
from ._errors import HitlError
from ._gate import Gate, gated_by
from ._pydantic_args import with_secrets
from ._types import Actor, Approval

__all__ = [
    "ActionFields",
    "OpenAIToolCall",
    "Suspended",
    "is_suspended",
    "resume",
    "run",
    "tools",
]

ADAPTER: Final = "openai-agents"
GUARDRAIL: Final = "viewport-hitl"
MAX_ROUNDS: Final = 1000
_GATED: Final = "__viewport_hitl_openai__"

TContext = TypeVar("TContext")


class ActionFields(TypedDict, total=False):
    """Extra action fields derived per call: who the agent acts for, tenant, resource, extra context."""

    actor: Actor | Mapping[str, Any]
    tenant: str
    resource: str
    context: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class OpenAIToolCall:
    """One tool call as the adapter sees it."""

    name: str
    args: Any
    call_id: str | None
    context: RunContextWrapper[Any] | None
    """The run context: ``context.context`` is your own context object."""


ActionFn: TypeAlias = Callable[[OpenAIToolCall], "ActionFields | None"]
ScopeFn: TypeAlias = Callable[[OpenAIToolCall], "str | None"]


@dataclass(frozen=True, slots=True)
class _Options:
    action: ActionFn | None
    scope: str | ScopeFn | None

    @staticmethod
    def checked(action: ActionFn | None, scope: str | ScopeFn | None) -> _Options:
        """Call ids come from the model's client, so approval keys need a scope the host owns (review N7)."""
        if scope is None and action is None:
            raise HitlError(
                "hitl.scope_required",
                "openai_agents needs scope=... (a conversation or user id) or an action hook that sets the actor or "
                "tenant: tool call ids come from the client",
            )
        return _Options(action=action, scope=scope)

    def action_of(self, call: OpenAIToolCall) -> dict[str, Any]:
        extra: ActionFields = (self.action(call) if self.action is not None else None) or {}
        out: dict[str, Any] = {"tool": call.name, "args": call.args}
        if call.call_id is not None:
            out["call_id"] = call.call_id
        if "actor" in extra:
            actor = extra["actor"]
            out["actor"] = actor.to_json() if isinstance(actor, Actor) else dict(actor)
        if "tenant" in extra:
            out["tenant"] = extra["tenant"]
        if "resource" in extra:
            out["resource"] = extra["resource"]
        if "context" in extra:
            out["context"] = dict(extra["context"])
        return out

    def scope_of(self, call: OpenAIToolCall) -> str:
        """Idempotency scope for approval keys (``-`` when only an action hook scopes the call)."""
        s = self.scope if isinstance(self.scope, str) else self.scope(call) if self.scope is not None else None
        return s if s else "-"


def _silent(_event: Event) -> None:
    """Hook-mode checks stay silent; the call's outcome is emitted once, where it ends (refusal or execution)."""


def _parse_args(text: str | None) -> Any:  # noqa: ANN401 - args are any JSON
    if text is None or text == "":
        return {}
    return json.loads(text)


def _refusal(auth: Authorization) -> str:
    return auth.message or f"Not approved: {auth.status}"


def _fail_text(e: BaseException) -> str:
    reason = e.code if isinstance(e, HitlError) else "the approval check failed, so the call was denied"
    return f"Not approved: {reason}"


# ---------------------------------------------------------------- tools


ToolInput: TypeAlias = "FunctionTool | Tool[Any] | Callable[..., Any]"
"""An SDK ``FunctionTool`` (from ``@function_tool`` or MCP), a core Tool (gated or not), or a plain or ``@gate``
function."""


def _from_core(inner: Tool[Any]) -> FunctionTool:
    async def invoke(ctx: AgentsToolContext[Any], args: str) -> Any:  # noqa: ANN401 - any tool result
        return await inner.execute(_parse_args(args), ToolContext(call_id=ctx.tool_call_id))

    return FunctionTool(
        name=inner.name,
        description=inner.description or inner.name,
        params_json_schema=dict(inner.input_schema) or {"type": "object", "properties": {}},
        on_invoke_tool=invoke,
        strict_json_schema=False,
    )


Parse: TypeAlias = Callable[[Any], Any]
"""Raw tool args to the validated args the tool will run with, in JSON form (``SecretStr`` restored)."""


def _function_parser(fn: Callable[..., Any]) -> Parse:
    """The SDK's own schema for ``fn`` (``function_schema``): the gate binds the validated args (review H6-3)."""
    model = function_schema(fn).params_pydantic_model

    def parse(raw: Any) -> Any:  # noqa: ANN401 - args are any JSON
        validated = model.model_validate(raw)
        return with_secrets(to_jsonable_python(validated, bytes_mode="base64"), validated)

    return parse


def _schema_unbindable(schema: object) -> str | None:
    """Why a prebuilt FunctionTool's schema cannot be bound to what executes, or None: defaults the SDK fills in, or
    a non-strict object (extra keys) whose parse happens inside the SDK."""
    if isinstance(schema, Mapping):
        m = cast("Mapping[str, Any]", schema)
        if "default" in m:
            return "its schema has defaults"
        if (m.get("type") == "object" or "properties" in m) and m.get("additionalProperties") is not False:
            return "its schema is not strict (additionalProperties is not false)"
        for v in m.values():
            why = _schema_unbindable(v)
            if why is not None:
                return why
    elif isinstance(schema, list):
        for v in cast("list[object]", schema):
            why = _schema_unbindable(v)
            if why is not None:
                return why
    return None


def _base_tool(t: object) -> tuple[FunctionTool, Parse | None]:
    """The tool to gate and, for a plain function, how its args validate. A prebuilt FunctionTool parses inside the
    SDK, so it is accepted only when its schema cannot change the args (strict, no defaults); pass plain functions to
    bind defaults, coercion and validators (``hitl.adapter_unsupported`` otherwise)."""
    if isinstance(t, FunctionTool):
        why = _schema_unbindable(t.params_json_schema)
        if why is not None or not t.strict_json_schema:
            raise HitlError(
                "hitl.adapter_unsupported",
                f"tools(): the FunctionTool {t.name!r} parses its args inside the SDK and {why or 'is not strict'}, "
                "so the gate cannot bind what it executes; pass the plain function instead",
            )
        return t, None
    mark = gated_by(t)
    if mark is not None:
        return _from_core(mark.tool), None
    if isinstance(t, Tool):
        core: Tool[Any] = t  # pyright: ignore[reportUnknownVariableType]
        return _from_core(core), None
    if callable(t):
        fn = cast("Callable[..., Any]", t)
        return function_tool(fn), _function_parser(fn)
    raise HitlError(
        "hitl.adapter_options", f"tools() takes FunctionTools, core Tools or functions, got {type(t).__name__}"
    )


def tools(
    gate: Gate,
    tools: Sequence[ToolInput],
    *,
    action: ActionFn | None = None,
    scope: str | ScopeFn | None = None,
) -> list[FunctionTool]:
    """Gate SDK function tools: ``needs_approval``, a tool input guardrail, and an execution wrapper that redeems the
    approval right before the function runs. Core tools and ``@gate`` functions are converted (gated ones unwrapped,
    so a call is never gated twice); tools already gated by this gate are returned as they are.

    ``action`` derives per-call action fields (actor, tenant, resource, context), e.g. from ``call.context.context``.
    ``scope`` (a conversation or user id, or a function of the call) keys approvals: call ids come from the model's
    client, so ``scope`` or an ``action`` hook that sets the actor or tenant is required (``hitl.scope_required``).
    Pass the same ``scope`` and ``action`` to ``run`` and ``resume``.
    """
    opts = _Options.checked(action, scope)
    out: list[FunctionTool] = []
    for t in tools:
        if isinstance(t, FunctionTool) and getattr(t, _GATED, None) is gate:
            out.append(t)
        else:
            base, parse = _base_tool(t)
            out.append(_gate_tool(gate, base, opts, parse))
    return out


_SCHEMAS: weakref.WeakKeyDictionary[Gate, dict[str, dict[str, Any]]] = weakref.WeakKeyDictionary()
"""Gated tools' parameter schemas by gate and tool name: they declare secrets for masking (review H6-2)."""
_PARSERS: weakref.WeakKeyDictionary[Gate, dict[str, Parse]] = weakref.WeakKeyDictionary()
"""Plain-function tools' parsers by gate and tool name, so resumed interruptions digest like the tool (H6-3)."""


def _bind(gate: Gate, name: str, args: Any) -> Any:  # noqa: ANN401 - args are any JSON
    """The args the gate digests for a call to ``name``: the validated form for plain-function tools, else raw."""
    parse = _PARSERS.get(gate, {}).get(name)
    return parse(args) if parse is not None else args


def _schema_of(gate: Gate, name: str) -> dict[str, Any] | None:
    return _SCHEMAS.get(gate, {}).get(name)


def _gate_tool(gate: Gate, base: FunctionTool, opts: _Options, parse: Parse | None = None) -> FunctionTool:
    schema: dict[str, Any] = dict(base.params_json_schema)
    _SCHEMAS.setdefault(gate, {})[base.name] = schema
    if parse is not None:
        _PARSERS.setdefault(gate, {})[base.name] = parse
    else:
        _PARSERS.get(gate, {}).pop(base.name, None)

    def call_of(args: Any, call_id: str | None, context: RunContextWrapper[Any] | None) -> OpenAIToolCall:  # noqa: ANN401
        # H6-3: plain-function tools are gated on the args they will run with (validated), not the raw arguments.
        return OpenAIToolCall(
            name=base.name, args=parse(args) if parse is not None else args, call_id=call_id, context=context
        )

    async def needs_approval(ctx: RunContextWrapper[Any], args: dict[str, Any], call_id: str) -> bool:
        try:
            call = call_of(args, call_id, ctx)
            auth = await gate.authorize(
                opts.action_of(call),
                wait=False,
                adapter=ADAPTER,
                scope=opts.scope_of(call),
                consume=False,
                sink=_silent,
                secrets_schema=schema,
            )
        except Exception:
            return (
                True  # Unknown: pause for a decision; the guardrail and the wrapper still refuse what is not granted.
            )
        # Pending: a human must decide (the run pauses). Anything else is settled by the guardrail and the wrapper.
        return auth.pending

    @tool_input_guardrail(name=GUARDRAIL)
    async def guardrail(data: ToolInputGuardrailData) -> ToolGuardrailFunctionOutput:
        tc = data.context
        try:
            call = call_of(_parse_args(tc.tool_arguments), tc.tool_call_id, tc)
            auth = await gate.authorize(
                opts.action_of(call),
                wait=False,
                adapter=ADAPTER,
                scope=opts.scope_of(call),
                consume=False,
                secrets_schema=schema,
            )
        except Exception as e:
            return ToolGuardrailFunctionOutput.reject_content(_fail_text(e))
        if auth.granted:
            return ToolGuardrailFunctionOutput.allow()
        return ToolGuardrailFunctionOutput.reject_content(_refusal(auth))

    async def invoke(ctx: AgentsToolContext[Any], args: str) -> Any:  # noqa: ANN401 - any tool result
        try:
            # Redeem only: tampered args find no approval and are refused without asking anyone again.
            call = call_of(_parse_args(args), ctx.tool_call_id, ctx)
            auth = await gate.redeem(
                opts.action_of(call), adapter=ADAPTER, scope=opts.scope_of(call), secrets_schema=schema
            )
        except Exception as e:
            return _fail_text(e)
        if not auth.granted:
            return _refusal(auth)
        # H6-3: the SDK validates the granted args again; that must leave them unchanged, or nobody approved them.
        if parse is not None:
            try:
                stable = freeze_args(parse(auth.args)).args == auth.args
            except Exception:
                stable = False
            if not stable:
                unstable = HitlError(
                    "hitl.args_unstable",
                    f"Not approved: {base.name}'s input validation changes the approved args, so they cannot run",
                )
                await auth.failed(unstable)
                return unstable.message
        stop = auth.keep_alive()
        try:
            result = await base.on_invoke_tool(ctx, json.dumps(auth.args))
        except BaseException as e:
            stop()
            await auth.failed(e)
            raise
        stop()
        await auth.succeeded()
        return result

    gated = dataclasses.replace(
        base,
        needs_approval=needs_approval,
        tool_input_guardrails=[*(base.tool_input_guardrails or []), guardrail],
        on_invoke_tool=invoke,
    )
    object.__setattr__(gated, _GATED, gate)
    return gated


# ---------------------------------------------------------------- resolving interruptions


@dataclass(frozen=True, slots=True)
class Suspended(Generic[TContext]):
    """A run paused for approvals (``wait=False``). Persist ``state.to_string()`` and call ``resume`` later."""

    state: RunState[TContext]
    approvals: tuple[Approval, ...]
    """The pending approvals, as stored by the gate."""
    result: RunResult | None = None
    """The paused run's result (``None`` when ``resume`` found approvals still pending and did not run the model)."""
    status: Literal["suspended"] = "suspended"


def is_suspended(value: object) -> TypeGuard[Suspended[Any]]:
    """Narrows ``run()`` / ``resume()`` results: ``if is_suspended(r): r.approvals ... else: r.final_output``."""
    return isinstance(value, Suspended)


def _item_call(item: ToolApprovalItem, context: RunContextWrapper[Any] | None) -> OpenAIToolCall:
    try:
        args = _parse_args(item.arguments)
    except ValueError:
        args = {"__unparsed_arguments": item.arguments}
    return OpenAIToolCall(name=item.name or "unknown", args=args, call_id=item.call_id, context=context)


async def _settle_interruptions(
    gate: Gate,
    state: RunState[Any],
    interruptions: Sequence[ToolApprovalItem],
    opts: _Options,
    *,
    wait: bool,
    create: bool = True,
) -> list[Approval]:
    """Decide every pending interruption from the gate's store: approve what the gate granted, reject the rest with
    the gate's message. Returns the approvals still pending (suspend mode only). With ``create=False`` (resume) an
    item whose call has no approval in the store is refused instead of asked."""
    pending: list[Approval] = []
    context: RunContextWrapper[Any] | None = state._context  # pyright: ignore[reportPrivateUsage]
    for item in interruptions:
        call = _item_call(item, context)
        try:
            call = dataclasses.replace(call, args=_bind(gate, call.name, call.args))
            # A resumed state is client data: it may only redeem approvals that exist, never mint new requests.
            auth = await gate.authorize(
                opts.action_of(call),
                wait=wait,
                adapter=ADAPTER,
                scope=opts.scope_of(call),
                consume=False,
                create=create,
                secrets_schema=_schema_of(gate, call.name),
            )
        except Exception as e:
            state.reject(item, rejection_message=_fail_text(e))
            continue
        if auth.pending and auth.approval is not None:
            pending.append(auth.approval)
        elif auth.granted:
            state.approve(item)
        else:
            state.reject(item, rejection_message=_refusal(auth))
    return pending


async def _loop(
    agent: Agent[Any],
    first: str | list[Any] | RunState[Any],
    gate: Gate,
    opts: _Options,
    *,
    wait: bool,
    runner_kwargs: Mapping[str, Any],
) -> RunResult | Suspended[Any]:
    result = await Runner.run(agent, first, **runner_kwargs)
    rounds = 0
    while result.interruptions:
        rounds += 1
        if rounds > MAX_ROUNDS:
            raise HitlError("hitl.too_many_interruptions", "The run kept pausing for approvals")
        state = result.to_state()
        pending = await _settle_interruptions(gate, state, result.interruptions, opts, wait=wait)
        if pending:
            return Suspended(state=state, approvals=tuple(pending), result=result)
        result = await Runner.run(agent, state, **runner_kwargs)
    return result


@overload
async def run(
    agent: Agent[Any],
    input: str | list[Any] | RunState[Any],
    *,
    gate: Gate,
    wait: Literal[True] = True,
    action: ActionFn | None = None,
    scope: str | ScopeFn | None = None,
    **runner_kwargs: Any,  # noqa: ANN401 - forwarded to Runner.run
) -> RunResult: ...
@overload
async def run(
    agent: Agent[Any],
    input: str | list[Any] | RunState[Any],
    *,
    gate: Gate,
    wait: bool,
    action: ActionFn | None = None,
    scope: str | ScopeFn | None = None,
    **runner_kwargs: Any,  # noqa: ANN401
) -> RunResult | Suspended[Any]: ...
async def run(
    agent: Agent[Any],
    input: str | list[Any] | RunState[Any],
    *,
    gate: Gate,
    wait: bool = True,
    action: ActionFn | None = None,
    scope: str | ScopeFn | None = None,
    **runner_kwargs: Any,
) -> RunResult | Suspended[Any]:
    """Run an agent and resolve its approval interruptions from the gate. Wait mode (default) waits for each decision
    and returns the final ``RunResult``; ``wait=False`` returns ``Suspended`` while any approval is pending. Other
    keyword arguments go to ``Runner.run`` (``context``, ``max_turns``, ``run_config``, ``session``...)."""
    opts = _Options.checked(action, scope)
    return await _loop(agent, input, gate, opts, wait=wait, runner_kwargs=runner_kwargs)


async def resume(
    agent: Agent[Any],
    state: str,
    *,
    gate: Gate,
    wait: bool = True,
    action: ActionFn | None = None,
    scope: str | ScopeFn | None = None,
    context_override: Any = None,  # noqa: ANN401 - the caller's context object
    **runner_kwargs: Any,  # noqa: ANN401 - forwarded to Runner.run
) -> RunResult | Suspended[Any]:
    """Resume a suspended run from its serialized state. The state string is unauthenticated: approvals it carries
    are ignored, and every pending item is decided again from the gate's store before the run continues. The gate's
    execution wrapper still refuses any call that was not granted."""
    opts = _Options.checked(action, scope)
    restored: RunState[Any] = (
        await RunState.from_string(agent, state, context_override=context_override)
        if context_override is not None
        else await RunState.from_string(agent, state)
    )
    pending = await _settle_interruptions(gate, restored, restored.get_interruptions(), opts, wait=wait, create=False)
    if pending:
        # Still waiting: hand back the (re-decided) state without running the model.
        return Suspended(state=restored, approvals=tuple(pending))
    return await _loop(agent, restored, gate, opts, wait=wait, runner_kwargs=runner_kwargs)
