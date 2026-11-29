"""The Claude Agent SDK behind a gate. hooks() is a PreToolUse hook; tools() wraps your SDK MCP tool handlers so the
args that run are the args that were approved. With no model and no CLI, this example calls the hook callbacks and the
handler exactly as the SDK would, in the order it would."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from claude_agent_sdk import ClaudeAgentOptions, create_sdk_mcp_server, tool

from viewportai import hitl
from viewportai.hitl.testing import FakeClock


class Desk:
    name = "desk"

    def __init__(self) -> None:
        self.requests: list[hitl.ApprovalRequest] = []

    async def deliver(self, request: hitl.ApprovalRequest) -> None:
        self.requests.append(request)


desk = Desk()
refunded: list[dict[str, Any]] = []

# region options
gate = hitl.Gate(
    {
        "approvers": {"finance": {"channel": "desk", "members": ["desk:dana"]}},
        "rules": {
            "refunds": {"allow": "mcp__payments__issue_refund"},
            "large-refunds": {
                "ask": "mcp__payments__issue_refund",
                "when": {"args": {"amount": {"gt": 50}}},
                "approver": "finance",
                "reason": "Refunds over $50 need finance",
            },
        },
    },
    channels=[desk],
    clock=FakeClock("2026-11-25T10:00:00Z"),
)


@tool("issue_refund", "Refund an order", {"order_id": str, "amount": float})
async def issue_refund(args: dict[str, Any]) -> dict[str, Any]:
    refunded.append(args)
    return {"content": [{"type": "text", "text": f"Refunded ${args['amount']:g} on {args['order_id']}"}]}


gated_tools = hitl.claude_agent_sdk.tools(gate, [issue_refund], server="payments")  # verify, consume, then run
payments = create_sdk_mcp_server(name="payments", tools=gated_tools)

options = ClaudeAgentOptions(
    mcp_servers={"payments": payments},
    hooks=hitl.claude_agent_sdk.hooks(gate, only="mcp__payments__*"),  # built-ins stay under Claude's permissions
)
# pass `options` to query(prompt=..., options=options) or ClaudeSDKClient(options) as usual
# endregion


def call(tool_use_id: str, tool_input: dict[str, Any]) -> Any:  # noqa: ANN401 - the SDK's TypedDict
    """The PreToolUse input the SDK sends for one tool call."""
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "session-1",
        "transcript_path": "/work/transcript.jsonl",
        "cwd": "/work",
        "permission_mode": "default",
        "tool_name": "mcp__payments__issue_refund",
        "tool_input": tool_input,
        "tool_use_id": tool_use_id,
    }


async def until(cond: Any) -> None:  # noqa: ANN401
    for _ in range(1000):
        if cond():
            return
        await asyncio.sleep(0)
    raise AssertionError("condition never became true")


async def main() -> None:
    assert options.hooks is not None
    pre_tool_use = options.hooks["PreToolUse"][0].hooks[0]
    handler = gated_tools[0].handler

    # region hook
    data = call("toolu_01", {"order_id": "A-1002", "amount": 900})
    decision = asyncio.create_task(pre_tool_use(data, "toolu_01", {"signal": None}))  # the hook waits

    await until(lambda: len(desk.requests) == 1)  # finance got the request
    request = desk.requests[0]
    await gate.respond(request.approval_id, hitl.approve(by="desk:dana", digest=request.digest))

    out = (await decision)["hookSpecificOutput"]
    print(f"hook decision: {out['permissionDecision']}, input {json.dumps(out['updatedInput'])}")
    # hook decision: allow, input {"amount": 900, "order_id": "A-1002"}
    # endregion
    assert out["permissionDecision"] == "allow"

    # region handler
    # The SDK runs the MCP tool with updatedInput; the wrapper checks it is the approved call and consumes the approval.
    result = await handler(out["updatedInput"])
    print(f"tool ran: {result['content'][0]['text']}")  # tool ran: Refunded $900 on A-1002

    # Args changed between the hook and the handler are refused, and the refund never runs.
    swapped = await handler({"order_id": "A-1002", "amount": 9000})
    print(f"swapped args: {swapped['content'][0]['text']}")
    # swapped args: Not approved: the call differs from what was approved
    # endregion
    assert refunded == [{"order_id": "A-1002", "amount": 900}]
    assert swapped["is_error"] is True
    approval = await gate.get(request.approval_id)
    assert approval is not None
    assert approval.consumed_at, "single use"

    # A small refund is allowed by policy without asking anyone.
    small = await pre_tool_use(call("toolu_02", {"order_id": "A-1001", "amount": 20}), "toolu_02", {"signal": None})
    assert small["hookSpecificOutput"]["permissionDecision"] == "allow"
    assert len(desk.requests) == 1

    # Tools outside `only` are left to Claude: the hook returns no decision for them.
    bash = {**call("toolu_03", {}), "tool_name": "Bash", "tool_input": {"command": "ls"}}
    assert await pre_tool_use(bash, "toolu_03", {"signal": None}) == {}

    print("claude-agent-sdk: ok")


asyncio.run(main())
