"""``viewportai.hitl.pydantic_ai``: Pydantic AI integration (DESIGN 7.7), ``viewport-hitl[pydantic-ai]``.

    tools = hitl.pydantic_ai.toolset(gate, [issue_refund], scope=conversation_id)
    agent = Agent(model, toolsets=[tools], output_type=[str, DeferredToolRequests])
    result = await agent.run("Refund A-1002 for $900")                 # output: DeferredToolRequests while pending
    # later, after the approval was decided anywhere:
    results = await hitl.pydantic_ai.results(gate, result.output, toolset=tools)  # decisions from the gate's store
    await agent.run(message_history=result.all_messages(), deferred_tool_results=results)

Pending approvals use Pydantic AI's deferred tools: the gated call raises ``ApprovalRequired`` and the run ends with
``DeferredToolRequests``. Policy denials are tool failures the model sees (``ToolFailed``), never a human's problem.
``DeferredToolResults`` come from the caller, so they are never trusted as decisions: ``results()`` builds them from
the store, and on resume the toolset redeems the approval right before the function runs (args digest, current
policy, limits, single use). An approver's edits are applied there, from the store: ``override_args`` redeem
only when they are exactly the approved args or the approver's edit.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, TypeAlias, TypedDict, cast

from pydantic import SecretStr

# Imported at runtime, not under TYPE_CHECKING: frameworks introspect the callables this module hands them
# (typing.get_type_hints, inspect.signature), and Python 3.14 resolves their annotations lazily (PEP 649/749).
from pydantic_ai import (
    AbstractToolset,
    ApprovalRequired,
    DeferredToolRequests,
    DeferredToolResults,
    FunctionToolset,
    RunContext,
    ToolApproved,
    ToolDenied,
    ToolFailed,
    ToolsetTool,
    WrapperToolset,
)
from pydantic_ai import Tool as PydanticTool
from pydantic_core import to_jsonable_python
from viewportai.core import Tool, ToolContext

from ._authorization import Authorization
from ._digest import freeze_args
from ._errors import HitlError
from ._gate import Gate, gated_by
from ._pydantic_args import with_secrets
from ._types import Actor

__all__ = [
    "ActionFields",
    "GatedToolset",
    "PydanticAIToolCall",
    "results",
    "toolset",
]

ADAPTER: Final = "pydantic-ai"


class ActionFields(TypedDict, total=False):
    """Extra action fields derived per call: who the agent acts for, tenant, resource, extra context."""

    actor: Actor | Mapping[str, Any]
    tenant: str
    resource: str
    context: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class PydanticAIToolCall:
    """One tool call as the adapter sees it."""

    name: str
    args: Any
    tool_call_id: str | None
    ctx: RunContext[Any] | None
    """The run context while the agent runs (``ctx.deps`` is your dependencies); ``None`` inside ``results()``."""


ActionFn: TypeAlias = Callable[[PydanticAIToolCall], "ActionFields | None"]
ScopeFn: TypeAlias = Callable[[PydanticAIToolCall], "str | None"]


@dataclass(frozen=True, slots=True)
class _Options:
    action: ActionFn | None
    scope: str | ScopeFn | None

    @staticmethod
    def checked(action: ActionFn | None, scope: str | ScopeFn | None) -> _Options:
        """Tool call ids come from the model's client, so approval keys need a scope the host owns (review M4)."""
        if scope is None and action is None:
            raise HitlError(
                "hitl.scope_required",
                "toolset(gate, tools, scope=...) needs a scope (a conversation or user id) or an action hook that sets "
                "the actor or tenant: tool call ids come from the client",
            )
        return _Options(action=action, scope=scope)

    def action_of(self, call: PydanticAIToolCall) -> dict[str, Any]:
        extra: ActionFields = (self.action(call) if self.action is not None else None) or {}
        out: dict[str, Any] = {"tool": call.name, "args": call.args}
        if call.tool_call_id:
            out["call_id"] = call.tool_call_id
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

    def scope_of(self, call: PydanticAIToolCall) -> str:
        s = self.scope if isinstance(self.scope, str) else self.scope(call) if self.scope is not None else None
        return s if s else "-"


_MASKED: Final = "**********"
"""How Pydantic renders a ``SecretStr`` in JSON form."""


def _secrets_from_raw(form: Any, raw: Any) -> Any:  # noqa: ANN401 - args are any JSON
    """``form`` with each masked ``**********`` replaced by the raw string at the same place (as ``SecretStr``): the
    JSON form ``DeferredToolRequests.validated_args`` carries, made to digest like the toolset does."""
    if form == _MASKED and isinstance(raw, str):
        return SecretStr(raw)
    if isinstance(form, dict) and isinstance(raw, dict):
        r = cast("dict[str, Any]", raw)
        return {k: _secrets_from_raw(x, r.get(k)) for k, x in cast("dict[str, Any]", form).items()}
    if isinstance(form, list) and isinstance(raw, list):
        r_list = cast("list[Any]", raw)  # type: ignore[redundant-cast]
        f_list = cast("list[Any]", form)  # type: ignore[redundant-cast]
        return [_secrets_from_raw(x, r_list[i] if i < len(r_list) else None) for i, x in enumerate(f_list)]
    return cast("Any", form)


def _call_args(tool_args: dict[str, Any]) -> Any:  # noqa: ANN401 - args are any JSON
    """What the gate digests (review H6-3): the args that will execute (validated, defaults and coercion applied),
    in JSON form with ``SecretStr`` values restored. Values JSON cannot represent refuse the call."""
    return with_secrets(to_jsonable_python(tool_args, bytes_mode="base64"), tool_args)


def _refusal(auth: Authorization) -> str:
    return auth.message or f"Not approved: {auth.status}"


def _fail_text(e: BaseException) -> str:
    reason = e.code if isinstance(e, HitlError) else "the approval check failed, so the call was denied"
    return f"Not approved: {reason}"


# ---------------------------------------------------------------- the toolset


@dataclass
class GatedToolset(WrapperToolset[Any]):
    """A toolset whose every call goes through the gate. Allow runs the call, deny is a tool failure the model sees,
    ask raises ``ApprovalRequired`` (the run ends with ``DeferredToolRequests``). A resumed call (``ctx.
    tool_call_approved``) only redeems an approval that exists in the store for this exact action, then runs with the
    granted (possibly edited) args."""

    gate: Gate | None = None
    options: _Options | None = None

    async def call_tool(
        self, name: str, tool_args: dict[str, Any], ctx: RunContext[Any], tool: ToolsetTool[Any]
    ) -> Any:  # noqa: ANN401 - any tool result
        gate = self.gate
        opts = self.options
        if gate is None or opts is None:  # pragma: no cover - always set by toolset()
            raise HitlError("hitl.adapter_options", "GatedToolset needs a gate; build it with toolset(gate, tools)")
        try:
            if not ctx.tool_call_id:
                raise ToolFailed(f"Not approved: the call to {name} has no tool call id")
            call = PydanticAIToolCall(name=name, args=_call_args(tool_args), tool_call_id=ctx.tool_call_id, ctx=ctx)
            action = opts.action_of(call)
            scope = opts.scope_of(call)
            # The tool's schema declares secrets for masking (review H6-2); it never validates here.
            schema = dict(tool.tool_def.parameters_json_schema)
            if ctx.tool_call_approved:
                # The approval arrived in DeferredToolResults, which the caller supplies: redeem only, never create.
                auth = await gate.redeem(action, adapter=ADAPTER, scope=scope, secrets_schema=schema)
            else:
                auth = await gate.authorize(action, wait=False, adapter=ADAPTER, scope=scope, secrets_schema=schema)
        except ToolFailed:
            raise
        except Exception as e:
            raise ToolFailed(_fail_text(e)) from e
        if auth.pending and auth.approval is not None and not ctx.tool_call_approved:
            approval = auth.approval
            raise ApprovalRequired(
                metadata={
                    "viewport_approval_id": approval.id,
                    "action_digest": approval.action_digest,
                    "rules": list(approval.decision.rules),
                    "reason": approval.decision.reason,
                    "expires_at": approval.expires_at,
                }
            )
        if not auth.granted:
            raise ToolFailed(_refusal(auth))
        stop = auth.keep_alive()
        try:
            granted = auth.args
            # Run exactly what the gate digested: the validated args it bound, or the approver's edit validated by the
            # tool, which must survive that validation unchanged (else nobody approved what would run).
            if granted == freeze_args(call.args).args:
                run_args = tool_args
            else:
                run_args = tool.args_validator.validate_python(granted)
                if freeze_args(_call_args(run_args)).args != granted:
                    raise HitlError(
                        "hitl.args_unstable",
                        f"Not approved: {name}'s input validation changes the approved args, so they cannot run as "
                        "approved",
                    )
            result = await self.wrapped.call_tool(name, run_args, ctx, tool)
        except BaseException as e:
            stop()
            await auth.failed(e)
            raise
        stop()
        await auth.succeeded()
        return result


ToolInput: TypeAlias = "AbstractToolset[Any] | PydanticTool[Any] | Tool[Any] | Callable[..., Any]"
"""A Pydantic AI toolset, a Pydantic AI ``Tool``, a core Tool (gated or not), or a plain or ``@gate`` function."""


def _from_core(core: Tool[Any]) -> PydanticTool[Any]:
    async def run(ctx: RunContext[Any], **kwargs: Any) -> Any:  # noqa: ANN401 - any tool result
        return await core.execute(kwargs, ToolContext(call_id=ctx.tool_call_id))

    return PydanticTool.from_schema(
        run,
        name=core.name,
        description=core.description,
        json_schema=dict(core.input_schema),
        takes_ctx=True,
    )


def _as_tool(t: object) -> PydanticTool[Any] | Callable[..., Any]:
    mark = gated_by(t)
    if mark is not None:
        return _from_core(mark.tool)
    if isinstance(t, Tool):
        core: Tool[Any] = t  # pyright: ignore[reportUnknownVariableType]
        return _from_core(core)
    if isinstance(t, PydanticTool):
        pt: PydanticTool[Any] = t  # pyright: ignore[reportUnknownVariableType]
        return pt
    if callable(t):
        return t
    raise HitlError("hitl.adapter_options", f"toolset() takes toolsets, tools or functions, got {type(t).__name__}")


def toolset(
    gate: Gate,
    tools: AbstractToolset[Any] | Sequence[ToolInput],
    *,
    action: ActionFn | None = None,
    scope: str | ScopeFn | None = None,
) -> GatedToolset:
    """A gated toolset for ``Agent(toolsets=[...])``. Pass a toolset (an MCP server, a ``FunctionToolset``) or a list
    of tools and functions; ``@gate`` functions and gated core tools are unwrapped, so a call is never gated twice.
    Give the agent ``output_type=[..., DeferredToolRequests]`` so a pending approval ends the run instead of failing it.

    ``scope`` (a conversation or user id, or a function of the call) keys approvals: tool call ids come from the
    model's client, so ``scope`` or an ``action`` hook that sets the actor or tenant is required
    (``hitl.scope_required``). ``action`` derives per-call action fields (actor, tenant, resource, context), e.g. from
    ``call.ctx.deps``."""
    if isinstance(tools, AbstractToolset):
        inner: AbstractToolset[Any] = tools
    else:
        inner = FunctionToolset([_as_tool(t) for t in tools])
    return GatedToolset(wrapped=inner, gate=gate, options=_Options.checked(action, scope))


# ---------------------------------------------------------------- resuming


async def results(
    gate: Gate,
    requests: DeferredToolRequests,
    *,
    wait: bool = False,
    toolset: GatedToolset | None = None,
    action: ActionFn | None = None,
    scope: str | ScopeFn | None = None,
) -> DeferredToolResults:
    """``DeferredToolResults`` for the approvals in ``requests``, decided from the gate's store: ``ToolApproved()`` for
    granted calls (the toolset applies any edits from the store when it redeems), ``ToolDenied(message)`` for refused
    ones. Calls still pending are left out (``requests.remaining(results)`` lists them); ``wait=True`` waits for each
    decision instead. Never creates an approval. Pass the ``toolset`` the agent ran with (its scope and action hook
    are reused), or the same ``action`` and ``scope`` as to ``toolset()``."""
    opts = toolset.options if toolset is not None and toolset.options is not None else _Options.checked(action, scope)
    approvals: dict[str, bool | ToolApproved | ToolDenied] = {}
    for part in requests.approvals:
        tid = part.tool_call_id
        try:
            # The validated args, as the toolset digests them (H6-3), with SecretStr values taken from the raw args.
            raw = part.args_as_dict(raise_if_invalid=True)
            form = requests.validated_args.get(tid)
            call = PydanticAIToolCall(
                name=part.tool_name,
                args=_secrets_from_raw(form, raw) if form is not None else raw,
                tool_call_id=tid,
                ctx=None,
            )
            auth = await gate.authorize(
                opts.action_of(call), wait=wait, adapter=ADAPTER, scope=opts.scope_of(call), consume=False, create=False
            )
        except Exception as e:
            approvals[tid] = ToolDenied(_fail_text(e))
            continue
        if auth.pending:
            continue
        approvals[tid] = ToolApproved() if auth.granted else ToolDenied(_refusal(auth))
    return DeferredToolResults(approvals=approvals)
