"""Pydantic AI behind a gate, with its deferred tools: the run ends with DeferredToolRequests while an approval is
pending; after a human approves, results() builds the DeferredToolResults from the gate's store and the next run
executes the refund once. No key: a FunctionModel scripts the tool call. (Python only; the TypeScript counterpart
for a model-agnostic toolkit is examples/ts/ai-sdk.)"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from pydantic_ai import Agent, DeferredToolRequests
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from viewportai import hitl
from viewportai.hitl.testing import FakeClock

if TYPE_CHECKING:
    from pydantic_ai.messages import ModelMessage


def scripted(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    """First turn: call issue_refund. Afterwards: answer."""
    if len(messages) == 1:
        call = ToolCallPart(tool_name="issue_refund", args={"order_id": "A-1002", "amount": 900}, tool_call_id="call_1")
        return ModelResponse(parts=[call])
    return ModelResponse(parts=[TextPart("Refund sent.")])


class Desk:
    name = "desk"

    def __init__(self) -> None:
        self.requests: list[hitl.ApprovalRequest] = []

    async def deliver(self, request: hitl.ApprovalRequest) -> None:
        self.requests.append(request)


desk = Desk()
refunded: list[dict[str, Any]] = []

# region agent
gate = hitl.Gate(
    {
        "approvers": {"finance": {"channel": "desk", "members": ["desk:dana"]}},
        "rules": {
            "refunds": {"allow": "issue_refund"},
            "large-refunds": {
                "ask": "issue_refund",
                "when": {"args": {"amount": {"gt": 50}}},
                "approver": "finance",
                "reason": "Refunds over $50 need finance",
            },
        },
    },
    channels=[desk],
    clock=FakeClock("2026-11-25T10:00:00Z"),
)


def issue_refund(order_id: str, amount: float) -> str:
    """Refund an order."""
    refunded.append({"order_id": order_id, "amount": amount})
    return f"Refunded ${amount:g} on {order_id}"


# Tool call ids come from the model's client, so approvals are scoped to the conversation (or user) they belong to.
tools = hitl.pydantic_ai.toolset(gate, [issue_refund], scope="conversation-42")
agent = Agent(
    FunctionModel(scripted),
    toolsets=[tools],
    output_type=[str, DeferredToolRequests],  # a pending approval ends the run instead of failing it
)
# endregion


async def main() -> None:
    # region defer
    first = await agent.run("Refund A-1002, it arrived broken")
    assert isinstance(first.output, DeferredToolRequests)  # the run ended: an approval is pending
    # endregion
    assert refunded == []
    assert len(desk.requests) == 1

    # region resume
    # Later, after finance approved (Slack, the CLI, or gate.respond):
    await gate.respond(desk.requests[0].approval_id, hitl.approve(by="desk:dana"))

    decided = await hitl.pydantic_ai.results(gate, first.output, toolset=tools)  # decisions from the gate's store
    done = await agent.run(message_history=first.all_messages(), deferred_tool_results=decided)
    print(f"agent: {done.output}")  # agent: Refund sent.
    # endregion
    assert done.output == "Refund sent."
    assert refunded == [{"order_id": "A-1002", "amount": 900}]
    approval = await gate.get(desk.requests[0].approval_id)
    assert approval is not None
    assert approval.consumed_at, "single use"

    print("pydantic-ai: ok")


asyncio.run(main())
