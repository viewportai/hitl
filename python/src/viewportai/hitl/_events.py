"""One ``approval`` event per gated action at its terminal outcome, into core's ambient sink (DESIGN 9.2)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from viewportai.core import SinkLike, emit

if TYPE_CHECKING:
    from ._types import Approval, AuthorizationStatus
    from .policy import Decision


def emit_approval(
    *,
    tool: str,
    status: AuthorizationStatus,
    decision: Decision,
    approval: Approval | None,
    call_id: str | None = None,
    tenant: str | None = None,
    tool_call_id: str | None = None,
    wait_ms: float | None = None,
    sink: SinkLike | None = None,
) -> None:
    event: dict[str, Any] = {
        "type": "approval",
        "tool_name": tool,
        "decision": decision.effect,
        "status": status,
        "rules": list(decision.rules),
        "reason": decision.reason,
        "risk": decision.risk,
    }
    if status != "pending":
        event["decided_by"] = (approval.decided_by if approval is not None else None) or "policy"
    if call_id is not None:
        event["call_id"] = call_id
    if tenant is not None:
        event["tenant"] = tenant
    if tool_call_id is not None:
        event["tool_call_id"] = tool_call_id
    if approval is not None:
        event["approval_id"] = approval.id
    if wait_ms is not None:
        event["wait_ms"] = round(wait_ms)
    emit(event, sink=sink)


__all__ = ["emit_approval"]
