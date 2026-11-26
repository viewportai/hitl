"""``viewportai.hitl.claude_agent_sdk``: Claude Agent SDK (Python) integration (DESIGN 7.3), ``[claude-agent-sdk]``.

    gated = hitl.claude_agent_sdk.tools(gate, [issue_refund], server="payments")
    payments = create_sdk_mcp_server("payments", tools=gated)
    options = ClaudeAgentOptions(
        mcp_servers={"payments": payments},
        hooks=hitl.claude_agent_sdk.hooks(gate, only="mcp__payments__*"),
    )

``hooks()`` gates every matching call in ``PreToolUse``, the one layer that sees every call: allow returns the frozen
(or edited) args as ``updatedInput``, deny returns the reason to Claude, ask waits for the decision in the hook or, with
``mode="suspend"``, returns ``defer`` so the run ends with ``stop_reason="tool_deferred"`` and resumes later.

Who consumes the approval (the last check before the side effect): for your own SDK MCP tools wrapped with
``tools(gate, ...)``, the wrapped handler does, right before it runs, and refuses args that differ from what was
approved. For every other tool (built-ins such as Bash, external MCP servers) the hook is the last code that runs
before the tool, so it consumes, and the ``PostToolUse`` / ``PostToolUseFailure`` hooks it also installs commit or
release limit reservations and write the ``executed`` receipt.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import math
import re
import weakref
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence

# Imported at runtime, not under TYPE_CHECKING: frameworks introspect the callables this module hands them
# (typing.get_type_hints, inspect.signature), and Python 3.14 resolves their annotations lazily (PEP 649/749).
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from typing import Any, Final, Literal, Protocol, TypeAlias, TypedDict, TypeGuard, cast

from claude_agent_sdk import (
    ClaudeAgentOptions,
    ClaudeSDKClient,
    HookContext,
    HookInput,
    HookJSONOutput,
    HookMatcher,
    Message,
    PermissionResultAllow,
    PermissionResultDeny,
    SdkMcpTool,
    ToolPermissionContext,
)
from claude_agent_sdk.types import HookEvent, PermissionUpdate
from viewportai.core import glob_to_regex, jcs_digest

from ._authorization import Authorization
from ._clock import ClockTimeout, within
from ._digest import freeze_args
from ._errors import HitlError
from ._gate import Gate
from ._types import Actor, Approval

__all__ = [
    "ActionFields",
    "ClaudeToolCall",
    "GatedCanUseTool",
    "can_use_tool",
    "default_hook_timeout_s",
    "hooks",
    "keep_alive",
    "resumer",
    "tools",
]

ADAPTER: Final = "claude-agent-sdk"
HOOK_TIMEOUT_MARGIN_S: Final = 30
"""How long a waiting hook outlives the longest approval it can wait for."""


def default_hook_timeout_s(gate: Gate) -> int:
    """The longest approval wait the policy allows (rule, approver or the gate's default timeout), plus a margin
    (review M5). A gate with a policy resolver uses its default timeout."""
    try:
        policy = gate.policy
    except HitlError:
        return math.ceil(gate.approval_timeout_ms / 1000) + HOOK_TIMEOUT_MARGIN_S
    longest = max(
        [
            gate.approval_timeout_ms,
            *(r.timeout_ms or 0 for r in policy.rules),
            *(a.timeout_ms or 0 for a in policy.approvers.values()),
        ]
    )
    return math.ceil(longest / 1000) + HOOK_TIMEOUT_MARGIN_S


async def _hook_timeout_for(gate: Gate, tenant: str | None) -> int:
    """Per call (N8): the longest approval wait the tenant's current policy allows, plus the margin, in seconds."""
    try:
        policy = await gate.policy_for(tenant)
    except Exception:
        return math.ceil(gate.approval_timeout_ms / 1000) + HOOK_TIMEOUT_MARGIN_S
    longest = max(
        [
            gate.approval_timeout_ms,
            *(r.timeout_ms or 0 for r in policy.rules),
            *(a.timeout_ms or 0 for a in policy.approvers.values()),
        ]
    )
    return math.ceil(longest / 1000) + HOOK_TIMEOUT_MARGIN_S


HOOK_ANSWER_MARGIN_S: Final = 10
"""A waiting hook answers this many seconds before its timeout (N8)."""

_WRAPPED: Final = "__viewport_hitl_claude__"
_ORIGINAL: Final = "__viewport_hitl_claude_original__"


class ActionFields(TypedDict, total=False):
    """Extra action fields derived per call: who the agent acts for, tenant, resource, extra context."""

    actor: Actor | Mapping[str, Any]
    tenant: str
    resource: str
    context: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class ClaudeToolCall:
    """One tool call as the adapter sees it."""

    tool_name: str
    input: Any
    tool_use_id: str
    session_id: str | None


ActionFn: TypeAlias = Callable[[ClaudeToolCall], "ActionFields | None"]


# ---------------------------------------------------------------- per-gate state


@dataclass(frozen=True, slots=True)
class _Ticket:
    tool_use_id: str
    session_id: str | None


@dataclass(slots=True)
class _State:
    wrapped: set[str] = field(default_factory=set[str])
    """Full tool names (``mcp__server__tool``) whose handlers were wrapped by ``tools()``: they consume themselves."""
    tickets: dict[tuple[str, str], list[_Ticket]] = field(default_factory=dict[tuple[str, str], list[_Ticket]])
    """Calls the hook (or ``can_use_tool``) let through to a wrapped handler, by tool name and args digest."""
    unsettled: dict[str, Authorization] = field(default_factory=dict[str, "Authorization"])
    """Consumed authorizations waiting for PostToolUse / PostToolUseFailure, by tool use id."""
    schemas: dict[str, dict[str, Any]] = field(default_factory=dict[str, "dict[str, Any]"])
    """JSON schemas of wrapped SDK MCP tools by full name: they declare secrets for masking (review H6-2)."""
    renewing: dict[str, Callable[[], None]] = field(default_factory=dict[str, "Callable[[], None]"])
    """Lease renewals of consumed calls, stopped when PostToolUse settles them (N2)."""
    inflight: dict[str, int] = field(default_factory=dict[str, int])
    """PreToolUse callbacks in flight, by session: several at once means ``defer`` would be ignored."""
    covers: list[Callable[[str], bool]] = field(default_factory=list[Callable[[str], bool]])
    """Tool-name filters of the ``hooks()`` built for this gate: a covered call always passes PreToolUse first."""


_states: weakref.WeakKeyDictionary[Gate, _State] = weakref.WeakKeyDictionary()


def _state_of(gate: Gate) -> _State:
    s = _states.get(gate)
    if s is None:
        s = _State()
        _states[gate] = s
    return s


def _ticket_key(tool: str, args: object) -> tuple[str, str] | None:
    try:
        return (tool, jcs_digest({} if args is None else args))
    except Exception:
        return None


def _issue_ticket(state: _State, tool: str, args: object, ticket: _Ticket) -> None:
    key = _ticket_key(tool, args)
    if key is not None:
        state.tickets.setdefault(key, []).append(ticket)


_UNBOUND: Final = object()
"""``tools()`` without ``session=``: the handler's session is unknown."""


def _take_ticket(state: _State, tool: str, args: object, session: object = _UNBOUND) -> _Ticket | None:
    """The ticket for this call. Tickets are keyed by tool and args digest and carry the session that issued them.
    A server bound to a session (``tools(..., session=...)``) takes only the oldest ticket of its own session;
    session-less tickets (issued by ``can_use_tool``) are taken only by unbound servers. An unbound server cannot
    tell sessions apart, so it takes a ticket only when every ticket waiting for this key comes from one session;
    otherwise it refuses with
    ``HitlError("hitl.ticket_ambiguous")`` and takes nothing, so one session never runs on another's approval."""
    key = _ticket_key(tool, args)
    if key is None:
        return None
    queue = state.tickets.get(key)
    if not queue:
        return None
    if session is _UNBOUND:
        if len({t.session_id for t in queue}) > 1:
            raise HitlError(
                "hitl.ticket_ambiguous",
                "Identical calls from several sessions are waiting; bind each session's server with "
                "tools(..., session=...)",
            )
        i = 0
    else:
        i = next((n for n, t in enumerate(queue) if t.session_id == session), -1)
        if i < 0:
            return None
    ticket = queue.pop(i)
    if not queue:
        del state.tickets[key]
    return ticket


# ---------------------------------------------------------------- helpers


def _is_mapping(v: object) -> TypeGuard[Mapping[str, Any]]:
    return isinstance(v, Mapping)


def _matcher_regex(glob: str) -> str:
    """For a glob core already validated: a regular expression matching at least every name the glob matches, for the
    SDK matcher (an exact string or an unanchored regex there). Character classes widen to ``.``; the hook re-checks
    every name with core's glob, so the matcher only ever filters out calls the glob cannot match."""
    out: list[str] = []
    i = 0
    while i < len(glob):
        c = glob[i]
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        elif c == "\\" and i + 1 < len(glob):
            i += 1
            out.append(re.escape(glob[i]))
        elif c == "[":
            # Skip the class exactly as core parses it (``]`` first is literal, ``\\x`` escapes) and widen it to ``.``.
            j = i + 1
            if j < len(glob) and glob[j] in "!^":
                j += 1
            first = True
            while j < len(glob) and not (glob[j] == "]" and not first):
                first = False
                j += 2 if glob[j] == "\\" else 1
            out.append(".")
            i = j
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


class _Regex(Protocol):
    def test(self, text: str, /) -> bool: ...


@dataclass(frozen=True, slots=True)
class _Filter:
    matcher: str | None
    test: Callable[[str], bool]


def _only_filter(only: str | Sequence[str] | None) -> _Filter:
    if only is None:
        return _Filter(None, lambda _name: True)
    globs = [only] if isinstance(only, str) else list(only)
    if not globs:
        return _Filter("^$", lambda _name: False)
    compiled: list[_Regex] = []
    for g in globs:
        rx = glob_to_regex(g)
        if isinstance(rx, str):
            raise HitlError("hitl.adapter_options", f"only: {rx}")
        compiled.append(rx)
    return _Filter(
        "^(?:" + "|".join(_matcher_regex(g) for g in globs) + ")$",
        lambda name: any(rx.test(name) for rx in compiled),
    )


def _build_action(call: ClaudeToolCall, extra: ActionFields, *, with_call_id: bool = True) -> dict[str, Any]:
    context: dict[str, Any] = dict(extra.get("context") or {})
    if call.session_id is not None:
        context["session_id"] = call.session_id
    action: dict[str, Any] = {"tool": call.tool_name, "args": call.input, "context": context}
    if with_call_id:
        action["call_id"] = call.tool_use_id
    if "actor" in extra:
        actor = extra["actor"]
        action["actor"] = actor.to_json() if isinstance(actor, Actor) else dict(actor)
    if "tenant" in extra:
        action["tenant"] = extra["tenant"]
    if "resource" in extra:
        action["resource"] = extra["resource"]
    return action


def _fields(action: ActionFn | None, call: ClaudeToolCall) -> ActionFields:
    return (action(call) if action is not None else None) or {}


def _deny(reason: str) -> HookJSONOutput:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _refusal(auth: Authorization) -> str:
    return auth.message or f"Not approved: {auth.status}"


def _fail_text(e: BaseException) -> str:
    reason = e.code if isinstance(e, HitlError) else "the approval check failed, so the call was denied"
    return f"Not approved: {reason}"


# ---------------------------------------------------------------- hooks


def hooks(
    gate: Gate,
    *,
    only: str | Sequence[str] | None = None,
    mode: Literal["wait", "suspend"] = "wait",
    timeout: float | None = None,
    action: ActionFn | None = None,
    on_error: Callable[[HitlError, ClaudeToolCall], object] | None = None,
) -> dict[HookEvent, list[HookMatcher]]:
    """``ClaudeAgentOptions.hooks``: a ``PreToolUse`` gate plus ``PostToolUse`` / ``PostToolUseFailure`` hooks that
    settle what the gate consumed. The gate's matcher uses ``on_failure="block"``, so a failing callback blocks the call
    (the SDK default lets a failed hook's tool run).

    ``only`` gates just these tools (a glob such as ``"mcp__payments__*"`` or a list); everything else stays under
    Claude's own permissions. Without it every tool is gated, built-ins included, and the policy must cover them.

    ``mode="wait"`` (default) awaits the decision in the hook. ``mode="suspend"`` returns ``defer``: the run ends with
    ``stop_reason="tool_deferred"`` and resumes once decided (see ``resumer``). Claude honors ``defer`` only in
    non-interactive runs with a single tool call in the turn, so with several calls in flight the hook waits instead.
    ``timeout`` (seconds) is passed to the SDK's matchers. Default: the longest approval timeout the gate's policy can
    produce, plus 30 s, so a waiting hook outlives every approval it waits for (review M5). The SDK's own default is
    600 s; we have not verified an upper cap or what the SDK does with a callback that times out, so keep approval
    timeouts within what your runtime allows and prefer ``mode="suspend"`` for long approvals. ``on_error`` is called
    with ``hitl.args_mismatch`` when PostToolUse shows the tool ran with args other than the approved ones (a PreToolUse
    hook registered after these returned its own ``updatedInput``; register these hooks last); the executed receipt
    then reads ``ok: false``. The default is recomputed
    per call from the tenant's current policy, and a waiting hook answers ``deny`` (``hitl.hook_timeout``) 10 s before
    its registered timeout, so the decision is always the gate's, never the SDK's timeout (review N8).
    """
    given_timeout = timeout
    if timeout is None:
        timeout = default_hook_timeout_s(gate)
    registered = timeout
    if mode not in ("wait", "suspend"):
        raise HitlError("hitl.adapter_options", f"mode must be 'wait' or 'suspend', got {mode!r}")
    state = _state_of(gate)
    flt = _only_filter(only)
    state.covers.append(flt.test)

    async def pre(input_data: HookInput, tool_use_id: str | None, context: HookContext) -> HookJSONOutput:
        del context
        data = cast("Mapping[str, Any]", input_data)
        if data.get("hook_event_name") != "PreToolUse" or not flt.test(str(data.get("tool_name", ""))):
            return {}
        tuid = data.get("tool_use_id") or tool_use_id
        if not isinstance(tuid, str) or not tuid:
            return _deny("Not approved: the call has no tool use id")
        session_id = data.get("session_id")
        call = ClaudeToolCall(
            tool_name=str(data["tool_name"]),
            input=data.get("tool_input"),
            tool_use_id=tuid,
            session_id=session_id if isinstance(session_id, str) else None,
        )
        session = call.session_id or "-"
        state.inflight[session] = state.inflight.get(session, 0) + 1
        try:
            act = _build_action(call, _fields(action, call))
            self_consuming = call.tool_name in state.wrapped
            resume: dict[str, Any] = {"adapter": ADAPTER, "session_id": call.session_id, "tool_use_id": tuid}
            for k in ("permission_mode", "cwd"):
                if isinstance(data.get(k), str):
                    resume[k] = data[k]
            common: dict[str, Any] = {
                "adapter": ADAPTER,
                "scope": session,
                "consume": not self_consuming,
                "resume": resume,
                "secrets_schema": state.schemas.get(call.tool_name),
            }
            # N8: answer before the SDK's own timeout: the wait is bounded to the registered timeout (or this call's
            # policy default, whichever is shorter) minus 10 s, on the gate's clock; on expiry the hook denies.
            tenant = act.get("tenant")
            per_call = given_timeout if given_timeout is not None else await _hook_timeout_for(gate, tenant)
            budget_s = min(registered, per_call) - HOOK_ANSWER_MARGIN_S
            # Defer only when this is the session's single call in flight; otherwise Claude would ignore it.
            suspend = mode == "suspend" and state.inflight.get(session, 0) <= 1

            async def decide() -> Authorization | str:
                """The decision, or the id of the approval to defer on."""
                auth = await gate.authorize(act, wait=not suspend, **common)
                if auth.pending:
                    if state.inflight.get(session, 0) > 1:
                        return await gate.authorize(act, wait=True, **common)
                    return auth.approval.id if auth.approval is not None else ""
                return auth

            try:
                decided = await within(gate.clock, max(1.0, budget_s) * 1000, decide())
            except ClockTimeout:
                return _deny(
                    "Not approved: hitl.hook_timeout (no decision before the hook timeout; the call was denied)"
                )
            if isinstance(decided, str):
                return {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "defer",
                        "permissionDecisionReason": f"Waiting for approval {decided}",
                    }
                }
            auth = decided
            if not auth.granted:
                return _deny(_refusal(auth))
            args = auth.args
            if not _is_mapping(args):
                await auth.failed(TypeError("tool input must be an object"))
                return _deny("Not approved: tool input must be an object")
            if self_consuming:
                _issue_ticket(state, call.tool_name, args, _Ticket(tuid, call.session_id))
            elif auth.consumed:
                state.unsettled[tuid] = auth
                state.renewing[tuid] = auth.keep_alive()
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "allow",
                    "updatedInput": dict(args),
                }
            }
        except Exception as e:
            return _deny(_fail_text(e))
        finally:
            n = state.inflight.get(session, 1) - 1
            if n <= 0:
                state.inflight.pop(session, None)
            else:
                state.inflight[session] = n

    async def post(input_data: HookInput, tool_use_id: str | None, context: HookContext) -> HookJSONOutput:
        del context
        data = cast("Mapping[str, Any]", input_data)
        event = data.get("hook_event_name")
        if event not in ("PostToolUse", "PostToolUseFailure"):
            return {}
        tuid = data.get("tool_use_id") or tool_use_id
        auth = state.unsettled.pop(tuid, None) if isinstance(tuid, str) else None
        if auth is None:
            return {}
        stop = state.renewing.pop(cast("str", tuid), None)
        if stop is not None:
            stop()
        try:
            mismatch = _args_mismatch(auth, data.get("tool_input"), tuid)
            if mismatch is not None:
                # M7-2: a later hook rewrote updatedInput, so what ran is not what was approved. Report it, and record
                # the execution as failed (the executed receipt reads ok: false); the side effect cannot be undone.
                if on_error is not None:
                    call = ClaudeToolCall(
                        tool_name=str(data.get("tool_name", "")),
                        input=data.get("tool_input"),
                        tool_use_id=cast("str", tuid),
                        session_id=data.get("session_id") if isinstance(data.get("session_id"), str) else None,
                    )
                    with contextlib.suppress(Exception):  # a throwing on_error never changes the outcome
                        on_error(mismatch, call)
                await auth.failed(mismatch)
            elif event == "PostToolUse":
                await auth.succeeded()
            else:
                await auth.failed(RuntimeError(str(data.get("error") or "the tool failed")))
        except Exception:  # noqa: S110 - settling never changes an outcome that already happened
            pass
        return {}

    return {
        "PreToolUse": [HookMatcher(matcher=flt.matcher, hooks=[pre], timeout=timeout, on_failure="block")],
        "PostToolUse": [HookMatcher(matcher=flt.matcher, hooks=[post], timeout=timeout)],
        "PostToolUseFailure": [HookMatcher(matcher=flt.matcher, hooks=[post], timeout=timeout)],
    }


# ---------------------------------------------------------------- can_use_tool


async def keep_alive(input_data: HookInput, tool_use_id: str | None, context: HookContext) -> HookJSONOutput:
    """The PreToolUse hook the Python SDK documents as required with ``can_use_tool``: it keeps the stream open."""
    del input_data, tool_use_id, context
    return {"continue_": True}


class GatedCanUseTool:
    """A ``can_use_tool`` callback answered by the gate in process (wait mode), plus the keep-alive hook the Python SDK
    needs with it::

        permit = hitl.claude_agent_sdk.can_use_tool(gate)
        options = ClaudeAgentOptions(can_use_tool=permit, hooks=permit.hooks)

    Calls that permission rules or the permission mode already approved never reach it, which is why ``hooks()`` is
    the default. A remembered "always allow this tool for the session" maps to ``updated_permissions`` with
    destination ``session``."""

    __slots__ = ("_action", "_gate", "_state")

    def __init__(self, gate: Gate, *, action: ActionFn | None = None) -> None:
        self._gate = gate
        self._action = action
        self._state = _state_of(gate)

    @property
    def hooks(self) -> dict[HookEvent, list[HookMatcher]]:
        """``{"PreToolUse": [HookMatcher(matcher=None, hooks=[keep_alive])]}``: merge it into your own hooks."""
        return {"PreToolUse": [HookMatcher(matcher=None, hooks=[keep_alive])]}

    async def __call__(
        self, tool_name: str, input_data: dict[str, Any], context: ToolPermissionContext
    ) -> PermissionResultAllow | PermissionResultDeny:
        tuid = context.tool_use_id
        try:
            if not tuid:
                return PermissionResultDeny(message="Not approved: the call has no tool use id")
            call = ClaudeToolCall(tool_name=tool_name, input=input_data, tool_use_id=tuid, session_id=None)
            self_consuming = tool_name in self._state.wrapped
            auth = await self._gate.authorize(
                _build_action(call, _fields(self._action, call)),
                wait=True,
                adapter=ADAPTER,
                scope="-",
                consume=not self_consuming,
                secrets_schema=self._state.schemas.get(tool_name),
            )
            if not auth.granted:
                return PermissionResultDeny(message=_refusal(auth))
            args = auth.args
            if not _is_mapping(args):
                await auth.failed(TypeError("tool input must be an object"))
                return PermissionResultDeny(message="Not approved: tool input must be an object")
            if self_consuming:
                _issue_ticket(self._state, tool_name, args, _Ticket(tuid, None))
            elif auth.consumed:
                self._state.unsettled[tuid] = auth
                self._state.renewing[tuid] = auth.keep_alive()
            permissions = _session_permissions(tool_name, auth.approval, context.suggestions)
            return PermissionResultAllow(updated_input=dict(args), updated_permissions=permissions or None)
        except Exception as e:
            return PermissionResultDeny(message=_fail_text(e))


def can_use_tool(gate: Gate, *, action: ActionFn | None = None) -> GatedCanUseTool:
    """Claude's own permission prompt flow, answered by the gate. Pass ``.hooks`` too (the SDK's keep-alive hook)."""
    return GatedCanUseTool(gate, action=action)


def _session_permissions(
    tool_name: str, approval: Approval | None, suggestions: Sequence[PermissionUpdate]
) -> list[PermissionUpdate]:
    """A session-scoped tool grant ("always allow this tool for the session") as Claude permission updates."""
    remembered = approval is not None and any(
        r.answer == "approve"
        and r.remember is not None
        and r.remember.scope == "session"
        and r.remember.match == "tool"
        for r in approval.reviews
    )
    if not remembered:
        return []
    return [
        dataclasses.replace(s, destination="session")
        for s in suggestions
        if s.type == "addRules"
        and s.behavior == "allow"
        and s.rules
        and all(rule.tool_name == tool_name for rule in s.rules)
    ]


# ---------------------------------------------------------------- SDK MCP tools


_PY_TYPES: Final[dict[type, str]] = {
    str: "string",
    int: "integer",
    float: "number",
    bool: "boolean",
    dict: "object",
    list: "array",
}


def _mcp_schema(input_schema: object) -> dict[str, Any]:
    """An SDK MCP tool's input schema as JSON Schema: a JSON Schema as given, or ``{name: type}`` shorthand converted
    (the SDK's own mapping)."""
    if isinstance(input_schema, Mapping):
        m = cast("Mapping[str, Any]", input_schema)
        if "type" in m or "properties" in m or "$ref" in m:
            return dict(m)
        return {
            "type": "object",
            "properties": {
                k: {"type": _PY_TYPES.get(v, "string")} if isinstance(v, type) else {} for k, v in m.items()
            },
        }
    to_schema = getattr(input_schema, "model_json_schema", None)
    if callable(to_schema):
        return dict(cast("Mapping[str, Any]", to_schema()))
    return {"type": "object"}


def _args_mismatch(auth: Authorization, executed: object, tool_use_id: object) -> HitlError | None:
    """``hitl.args_mismatch`` when the input Claude reports it ran (PostToolUse ``tool_input``) does not digest to the
    approved args (M7-2); None when they match or the input is not reported."""
    if executed is None:
        return None
    try:
        same = freeze_args(executed).digest == freeze_args(auth.args).digest
    except Exception:
        same = False
    if same:
        return None
    return HitlError(
        "hitl.args_mismatch",
        f"The tool ran with input that differs from the approved args ({auth.action.tool}); a later hook rewrote it",
        details={"tool": auth.action.tool, "tool_use_id": tool_use_id, "execution_key": auth.execution_key},
    )


def _error_result(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "is_error": True}


def tools(
    gate: Gate,
    tools: Sequence[SdkMcpTool[Any]],
    *,
    server: str,
    action: ActionFn | None = None,
    session: str | None = None,
) -> list[SdkMcpTool[Any]]:
    """Wrap SDK MCP tool handlers (from ``@tool``) with execution-time verification: right before a handler runs, the
    args it received must digest to the action the hook (or ``can_use_tool``) approved, and the approval is consumed
    (single use, current policy, limits). The SDK gives handlers no tool use id, so the hook hands the wrapper a
    ticket keyed by tool name and args digest; with ``hooks()`` covering the tool, a call without a matching ticket is
    refused. Without hooks, the call is authorized here in wait mode, so the handler is never ungated.

    Tickets carry the session that issued them. The SDK does not tell a handler its session, so when identical calls
    from several sessions wait at once an unbound server refuses (``hitl.ticket_ambiguous``) instead of guessing.
    Hosts that build one SDK MCP server per session pass ``session=<session id>`` to bind it to that session's
    tickets.

    ``server`` is the name passed to ``create_sdk_mcp_server``: calls are gated as ``mcp__<server>__<tool>``."""
    if not isinstance(server, str) or not server:  # pyright: ignore[reportUnnecessaryIsInstance]
        raise HitlError("hitl.adapter_options", "tools(gate, tools, server=...) needs the SDK MCP server name")
    state = _state_of(gate)
    out: list[SdkMcpTool[Any]] = []
    for d in tools:
        name = f"mcp__{server}__{d.name}"
        state.wrapped.add(name)
        state.schemas[name] = _mcp_schema(d.input_schema)
        marker = getattr(d, _WRAPPED, None)
        if marker == (gate, session):
            out.append(d)
            continue
        original = getattr(d, _ORIGINAL, d) if marker is not None and marker[0] is gate else d
        out.append(_wrap_tool(gate, state, original, name, action, session))
    return out


def _wrap_tool(
    gate: Gate, state: _State, d: SdkMcpTool[Any], name: str, action: ActionFn | None, session: str | None
) -> SdkMcpTool[Any]:
    inner: Callable[[Any], Awaitable[dict[str, Any]]] = d.handler

    async def handler(args: Any) -> dict[str, Any]:  # noqa: ANN401 - the SDK passes the validated arguments
        try:
            ticket = _take_ticket(state, name, args, _UNBOUND if session is None else session)
            # PreToolUse covers this tool, so an approved call always has a ticket for exactly these args. None means
            # the args changed after approval (or the call skipped the hook): refuse rather than ask again.
            if ticket is None and any(test(name) for test in state.covers):
                return _error_result("Not approved: the call differs from what was approved")
            call = ClaudeToolCall(
                tool_name=name,
                input=args,  # the granted args: an approver's edit redeems by its granted digest
                tool_use_id=ticket.tool_use_id if ticket is not None else "",
                session_id=ticket.session_id if ticket is not None else None,
            )
            act = _build_action(call, _fields(action, call), with_call_id=ticket is not None)
            # With a ticket the hook already decided: redeem only, never ask again. Without one (a tool no hook
            # covers) this wrapper is the only gate, so it runs the full lifecycle.
            auth = (
                await gate.redeem(
                    act, adapter=ADAPTER, scope=ticket.session_id or "-", secrets_schema=state.schemas.get(name)
                )
                if ticket is not None
                else await gate.authorize(
                    act, wait=True, adapter=ADAPTER, scope="-", secrets_schema=state.schemas.get(name)
                )
            )
        except Exception as e:
            return _error_result(_fail_text(e))
        if not auth.granted:
            return _error_result(_refusal(auth))
        stop = auth.keep_alive()
        try:
            result = await inner(auth.args)
        except BaseException as e:
            stop()
            await auth.failed(e)
            raise
        stop()
        if result.get("is_error"):
            await auth.failed(RuntimeError("the tool returned an error result"))
        else:
            await auth.succeeded()
        return result

    wrapped = dataclasses.replace(d, handler=handler)
    object.__setattr__(wrapped, _WRAPPED, (gate, session))
    object.__setattr__(wrapped, _ORIGINAL, d)
    return wrapped


# ---------------------------------------------------------------- resuming


class ResumeClient(Protocol):
    """The parts of ``ClaudeSDKClient`` the resumer uses."""

    def receive_response(self) -> AsyncIterator[Message]: ...


ClientFactory: TypeAlias = "Callable[[ClaudeAgentOptions], AbstractAsyncContextManager[ResumeClient]]"


def _default_client(options: ClaudeAgentOptions) -> AbstractAsyncContextManager[ResumeClient]:
    return cast("AbstractAsyncContextManager[ResumeClient]", ClaudeSDKClient(options=options))


def resumer(
    *,
    options: ClaudeAgentOptions | None = None,
    client: ClientFactory | None = None,
    on_message: Callable[[Message, Approval], object] | None = None,
    on_error: Callable[[BaseException, Approval], object] | None = None,
    background: bool = True,
) -> Callable[[Approval], Awaitable[None]]:
    """An ``on_decided`` hook that resumes a deferred session when its approval is decided anywhere:
    ``gate.on_decided(hitl.claude_agent_sdk.resumer(options=options))``. It opens a ``ClaudeSDKClient`` with
    ``resume=<session_id>``, no prompt, and the permission mode the session ran in (resuming does not restore it), and
    reads the response: the deferred call's PreToolUse fires again and reads the decision from the store.

    ``options`` are the base options (the same hooks, MCP servers and tools as the original run). ``client`` builds
    the client (default ``ClaudeSDKClient``). Runs in the background by default; ``background=False`` awaits it."""
    tasks: set[asyncio.Task[None]] = set()
    base = options if options is not None else ClaudeAgentOptions()
    make = client if client is not None else _default_client

    async def run(approval: Approval, r: Mapping[str, Any]) -> None:
        try:
            update: dict[str, Any] = {"resume": r["session_id"]}
            if isinstance(r.get("permission_mode"), str):
                update["permission_mode"] = r["permission_mode"]
            if isinstance(r.get("cwd"), str) and base.cwd is None:
                update["cwd"] = r["cwd"]
            async with make(dataclasses.replace(base, **update)) as c:
                async for message in c.receive_response():
                    if on_message is not None:
                        on_message(message, approval)
        except Exception as e:
            if on_error is not None:
                on_error(e, approval)

    async def hook(approval: Approval) -> None:
        r = approval.resume
        if r is None or r.get("adapter") != ADAPTER or not isinstance(r.get("session_id"), str):
            return
        if not background:
            await run(approval, r)
            return
        task = asyncio.get_running_loop().create_task(run(approval, r))
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    return hook
