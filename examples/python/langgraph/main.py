"""A LangChain v1 agent (LangGraph underneath) behind a gate. A scripted model asks for a $900 refund; the gate
interrupts the graph with LangGraph's own interrupt(), a support lead approves on Slack, and the thread resumes from
the checkpointer and runs the refund once. No model key: a fake chat model replays the tool calls."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from langchain.agents import create_agent
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver

from viewportai import hitl
from viewportai.hitl.testing import FakeClock, slack_request

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

POLICY = Path(__file__).parent / "policies" / "support.yaml"
SLACK_SIGNING_SECRET = "slack-signing-secret"


class FakeSlackApi:
    def __init__(self) -> None:
        self.urls: list[str] = []

    async def __call__(self, method: str, url: str, headers: Mapping[str, str], body: str) -> Any:  # noqa: ANN401
        self.urls.append(url)
        return _Ok(json.dumps({"ok": True, "channel": "C0SUPPORT", "ts": "1764064800.000200"}))


class _Ok:
    status = 200
    ok = True

    def __init__(self, text: str) -> None:
        self.text = text

    def json(self) -> Any:  # noqa: ANN401 - JSON
        return json.loads(self.text)


class ScriptedModel(GenericFakeChatModel):
    """A fake chat model: first it calls issue_refund, then it answers. Accepts any tools."""

    def bind_tools(self, tools: Sequence[Any], **kwargs: Any) -> Any:  # noqa: ANN401
        return self


model = ScriptedModel(
    messages=iter(
        [
            AIMessage(
                content="",
                tool_calls=[
                    {"name": "issue_refund", "args": {"order_id": "A-1002", "amount": 900}, "id": "call_1"}
                ],
            ),
            AIMessage(content="Your refund of $900 is on its way."),
        ]
    )
)
slack_api = FakeSlackApi()
refunded: list[dict[str, Any]] = []

# region agent
clock = FakeClock("2026-11-25T10:00:00Z")
gate = hitl.Gate(
    POLICY,
    clock=clock,
    channels=[hitl.slack(token="xox" + "b-your-bot-token", signing_secret=SLACK_SIGNING_SECRET, transport=slack_api)],
)


def issue_refund(order_id: str, amount: float) -> str:
    """Refund an order."""
    refunded.append({"order_id": order_id, "amount": amount})
    return f"Refunded ${amount:g} on {order_id}"


agent = create_agent(
    model,
    [issue_refund],
    middleware=[hitl.langgraph.middleware(gate)],  # one line: every tool call goes through the gate
    checkpointer=InMemorySaver(),  # required: the paused thread lives here
)
# endregion


async def main() -> None:
    # region interrupt
    config: Any = {"configurable": {"thread_id": "support-7"}}
    inputs: Any = {"messages": [{"role": "user", "content": "Refund A-1002, it arrived broken"}]}
    first = await agent.ainvoke(inputs, config, version="v2")

    pending = first.interrupts[0].value
    print(f"interrupted: {pending['name']}, {pending['viewport']['reason']}")
    # interrupted: issue_refund, Refunds over $50 need a support lead
    # endregion
    assert refunded == [], "nothing runs before a human approves"
    assert pending["tool_call_id"] == "call_1"
    assert pending["args"] == {"order_id": "A-1002", "amount": 900}
    assert slack_api.urls[0] == "https://slack.com/api/chat.postMessage"

    # region resume
    # When the approval is decided anywhere (Slack, the CLI, gate.respond), resume the right thread.
    resumed: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
    gate.on_decided(hitl.langgraph.resumer(agent, on_resumed=lambda result, _: resumed.set_result(result)))

    # The lead presses Approve on the Slack card. Slack signs the callback (simulated here by slack_request).
    click = slack_request(
        signing_secret=SLACK_SIGNING_SECRET,
        approval_id=pending["viewport"]["approval_id"],
        digest=pending["viewport"]["action_digest"],
        user_id="ULEAD",
        now=clock.now(),
        approver="support-leads",  # the card was sent for this approver; the click counts only for it
    )
    await gate.webhooks(base_path="/hitl").dispatch(click)

    final = await resumed
    print(f"agent: {final['messages'][-1].content}")  # agent: Your refund of $900 is on its way.
    # endregion
    assert refunded == [{"order_id": "A-1002", "amount": 900}], "the refund ran exactly once"
    tool_message = next(m for m in final["messages"] if isinstance(m, ToolMessage))
    assert tool_message.content == "Refunded $900 on A-1002"
    approval = await gate.get(pending["viewport"]["approval_id"])
    assert approval is not None
    assert approval.decided_by == "slack:ULEAD"
    assert approval.consumed_at

    print("langgraph: ok")


asyncio.run(main())
