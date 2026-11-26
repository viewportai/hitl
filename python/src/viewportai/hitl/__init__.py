"""Viewport HITL: human approval and policy gates before agent side effects.

    from viewportai import hitl

    gate = hitl.Gate("policies/refunds.yaml")

    @gate
    def issue_refund(order_id: str, amount: float) -> str:
        return f"Refunded ${amount} on {order_id}"

Stores, channels and adapters load lazily: ``hitl.sqlite(...)``, ``hitl.postgres(...)``, ``hitl.slack(...)``,
``hitl.webhook(...)``, ``hitl.web(...)``, ``hitl.cli()``, ``hitl.langgraph``, ``hitl.claude_agent_sdk``,
``hitl.openai_agents``, ``hitl.pydantic_ai``, ``hitl.testing``.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from ._authorization import Authorization
from ._conflict import Conflict
from ._digest import action_digest, bound_context, freeze_args, match_digest, short_digest
from ._errors import ActionDenied, ApprovalPending, HitlError, PolicyError
from ._gate import (
    ApproverRef,
    AsyncGatedFunction,
    Gate,
    GatedFunction,
    HookRetry,
    InvariantOptions,
    PolicyInfo,
    PolicyResolver,
    Reviewer,
    SyncGate,
    gated_by,
)
from ._types import (
    TERMINAL,
    Action,
    Actor,
    Approval,
    ApprovalStatus,
    AuthorizationStatus,
    DecisionRecord,
    Delivery,
    Effect,
    Execution,
    Grant,
    GrantSpec,
    Requirement,
    Review,
    ReviewInput,
    is_terminal,
)
from ._webhooks import WebhookApp
from .approval import ApprovalRequest
from .approvers import Approver, ApproverContext, Deferred, approve, auto, chain, deny, escalate, human, quorum
from .channel import Channel, InboundRequest, InboundResponse, RespondResult
from .policy import Decision, Facts, Policy, PolicyInput, lint_policy, run_policy_tests
from .receipts import FileReceipts, ReceiptLog, file_receipts, verify_receipts
from .redact import (
    SECRET_KEY_SUFFIXES,
    SECRET_KEYS,
    derive_redact_key,
    hmac_sha256_hex,
    redact_secrets,
    redaction_marker,
)
from .store import ExecutionStore, HistoryEntry, HistoryStore, HitlStore, MemoryStore, SecretStore, memory

if TYPE_CHECKING:
    from . import claude_agent_sdk as claude_agent_sdk
    from . import langgraph as langgraph
    from . import openai_agents as openai_agents
    from . import pydantic_ai as pydantic_ai
    from . import testing as testing
    from .cli import cli as cli
    from .console import console as console
    from .postgres import postgres as postgres
    from .slack import slack as slack
    from .sqlite import sqlite as sqlite
    from .web import web as web
    from .webhook import webhook as webhook

__version__ = "0.1.0"

_LAZY = frozenset(
    {
        "sqlite",
        "postgres",
        "cli",
        "slack",
        "webhook",
        "console",
        "web",
        "testing",
        "langgraph",
        "claude_agent_sdk",
        "openai_agents",
        "pydantic_ai",
    }
)


def __getattr__(name: str) -> Any:  # noqa: ANN401 - module attribute protocol
    if name in _LAZY:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted([*globals(), *_LAZY])


__all__ = [
    "SECRET_KEYS",
    "SECRET_KEY_SUFFIXES",
    "TERMINAL",
    "Action",
    "ActionDenied",
    "Actor",
    "Approval",
    "ApprovalPending",
    "ApprovalRequest",
    "ApprovalStatus",
    "Approver",
    "ApproverContext",
    "ApproverRef",
    "AsyncGatedFunction",
    "Authorization",
    "AuthorizationStatus",
    "Channel",
    "Conflict",
    "Decision",
    "DecisionRecord",
    "Deferred",
    "Delivery",
    "Effect",
    "Execution",
    "ExecutionStore",
    "Facts",
    "FileReceipts",
    "Gate",
    "GatedFunction",
    "Grant",
    "GrantSpec",
    "HistoryEntry",
    "HistoryStore",
    "HitlError",
    "HitlStore",
    "HookRetry",
    "InboundRequest",
    "InboundResponse",
    "InvariantOptions",
    "MemoryStore",
    "Policy",
    "PolicyError",
    "PolicyInfo",
    "PolicyInput",
    "PolicyResolver",
    "ReceiptLog",
    "Requirement",
    "RespondResult",
    "Review",
    "ReviewInput",
    "Reviewer",
    "SecretStore",
    "SyncGate",
    "WebhookApp",
    "action_digest",
    "approve",
    "auto",
    "bound_context",
    "chain",
    "deny",
    "derive_redact_key",
    "escalate",
    "file_receipts",
    "freeze_args",
    "gated_by",
    "hmac_sha256_hex",
    "human",
    "is_terminal",
    "lint_policy",
    "match_digest",
    "memory",
    "quorum",
    "redact_secrets",
    "redaction_marker",
    "run_policy_tests",
    "short_digest",
    "verify_receipts",
]
