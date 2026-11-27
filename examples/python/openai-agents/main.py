"""The OpenAI Agents SDK behind a gate, in suspend mode: the run stops at the approval, its RunState is saved as a
string (in your database), and after a human approves, a later process resumes it and the refund runs once. No key:
a scripted Model returns the tool call, then the answer."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any

from agents import Agent, Model, ModelResponse, Usage, function_tool, set_tracing_disabled
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

from viewportai import hitl
from viewportai.hitl.testing import FakeClock

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

set_tracing_disabled(True)


class ScriptedModel(Model):
    """A function call to issue_refund, then a text answer."""

    def __init__(self) -> None:
        self.step = 0

    async def get_response(self, *args: Any, **kwargs: Any) -> ModelResponse:  # noqa: ANN401
        self.step += 1
        output: list[Any]
        if self.step == 1:
            args_json = json.dumps({"order_id": "A-1002", "amount": 900})
            output = [
                ResponseFunctionToolCall(
                    type="function_call", name="issue_refund", arguments=args_json, call_id="call_1", id="fc_1"
                )
            ]
        else:
            text = ResponseOutputText(type="output_text", text="Refund sent.", annotations=[])
            output = [
                ResponseOutputMessage(id="msg_1", type="message", role="assistant", status="completed", content=[text])
            ]
        return ModelResponse(output=output, usage=Usage(), response_id=None)

    def stream_response(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:  # noqa: ANN401
        raise NotImplementedError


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


@function_tool
def issue_refund(order_id: str, amount: float) -> str:
    """Refund an order."""
    refunded.append({"order_id": order_id, "amount": amount})
    return f"Refunded ${amount:g} on {order_id}"


# Call ids come from the model's client, so approvals are scoped to the conversation (or user) they belong to.
SCOPE = "conversation-42"
agent = Agent(name="support", model=ScriptedModel(), tools=hitl.openai_agents.tools(gate, [issue_refund], scope=SCOPE))
# endregion


async def main() -> None:
    # region suspend
    paused = await hitl.openai_agents.run(agent, "Refund A-1002, it arrived broken", gate=gate, wait=False, scope=SCOPE)
    assert isinstance(paused, hitl.openai_agents.Suspended)
    saved = paused.state.to_string()  # persist this with paused.approvals[0].id
    # endregion
    assert [a.status for a in paused.approvals] == ["pending"]
    assert refunded == []

    # region resume
    # Later, after finance approved (Slack, the CLI, or gate.respond), any process resumes the run.
    await gate.respond(desk.requests[0].approval_id, hitl.approve(by="desk:dana"))

    # Re-checks approvals in the store:
    done = await hitl.openai_agents.resume(agent, saved, gate=gate, wait=False, scope=SCOPE)
    assert not isinstance(done, hitl.openai_agents.Suspended)
    print(f"agent: {done.final_output}")  # agent: Refund sent.
    # endregion
    assert done.final_output == "Refund sent."
    assert refunded == [{"order_id": "A-1002", "amount": 900}]

    # The saved state is untrusted input: resuming it again cannot run the refund twice.
    replay = await hitl.openai_agents.resume(agent, saved, gate=gate, wait=False, scope=SCOPE)
    assert not isinstance(replay, hitl.openai_agents.Suspended)
    assert len(refunded) == 1

    print("openai-agents: ok")


asyncio.run(main())
