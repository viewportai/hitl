"""Viewport HITL: human approval and policy gates before agent side effects.

    from viewportai import hitl

    gate = hitl.Gate("policies/refunds.yaml")

    @gate
    def issue_refund(order_id: str, amount: float) -> str:
        return f"Refunded ${amount} on {order_id}"

Stores and channels are factory functions at the root, and load lazily: ``hitl.sqlite(...)``, ``hitl.postgres(...)``,
``hitl.slack(...)``, ``hitl.webhook(...)``, ``hitl.web(...)``, ``hitl.console(...)``, ``hitl.terminal()``, with their
classes (``hitl.SqliteStore``, ``hitl.PostgresStore``, ``hitl.SlackChannel``...). Adapters are modules:
``hitl.langgraph``, ``hitl.claude_agent_sdk``, ``hitl.openai_agents``, ``hitl.pydantic_ai``, and ``hitl.testing``.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from ._authorization import Authorization
from ._conflict import Conflict
from ._digest import action_digest, freeze_args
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
    from ._console import ConsoleChannel as ConsoleChannel
    from ._console import console as console
    from ._postgres import PostgresReceipts as PostgresReceipts
    from ._postgres import PostgresStore as PostgresStore
    from ._postgres import postgres as postgres
    from ._slack import SlackChannel as SlackChannel
    from ._slack import slack as slack
    from ._sqlite import SqliteReceipts as SqliteReceipts
    from ._sqlite import SqliteStore as SqliteStore
    from ._sqlite import sqlite as sqlite
    from ._terminal import TerminalChannel as TerminalChannel
    from ._terminal import terminal as terminal
    from ._web import WebChannel as WebChannel
    from ._web import web as web
    from ._webhook import WebhookChannel as WebhookChannel
    from ._webhook import webhook as webhook

__version__ = "0.1.1"

_FACTORIES: dict[str, str] = {
    "sqlite": "_sqlite",
    "SqliteStore": "_sqlite",
    "SqliteReceipts": "_sqlite",
    "postgres": "_postgres",
    "PostgresStore": "_postgres",
    "PostgresReceipts": "_postgres",
    "slack": "_slack",
    "SlackChannel": "_slack",
    "webhook": "_webhook",
    "WebhookChannel": "_webhook",
    "web": "_web",
    "WebChannel": "_web",
    "console": "_console",
    "ConsoleChannel": "_console",
    "terminal": "_terminal",
    "TerminalChannel": "_terminal",
}
"""Store and channel factories and classes, by the private module that defines them. Loaded on first use, so the
optional extras (``psycopg`` for Postgres) are only needed by those who use them."""
_MODULES = frozenset({"testing", "langgraph", "claude_agent_sdk", "openai_agents", "pydantic_ai"})
"""Adapter modules, imported on first use (each needs its framework's extra)."""


def __getattr__(name: str) -> Any:  # noqa: ANN401 - module attribute protocol
    module = _FACTORIES.get(name)
    if module is not None:
        value = getattr(importlib.import_module(f"{__name__}.{module}"), name)
        globals()[name] = value
        return value
    if name in _MODULES:
        return importlib.import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted([*globals(), *_FACTORIES, *_MODULES])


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
    "ConsoleChannel",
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
    "PostgresReceipts",
    "PostgresStore",
    "ReceiptLog",
    "Requirement",
    "RespondResult",
    "Review",
    "ReviewInput",
    "Reviewer",
    "SecretStore",
    "SlackChannel",
    "SqliteReceipts",
    "SqliteStore",
    "SyncGate",
    "TerminalChannel",
    "WebChannel",
    "WebhookApp",
    "WebhookChannel",
    "action_digest",
    "approve",
    "auto",
    "chain",
    "console",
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
    "memory",
    "postgres",
    "quorum",
    "redact_secrets",
    "redaction_marker",
    "run_policy_tests",
    "slack",
    "sqlite",
    "terminal",
    "verify_receipts",
    "web",
    "webhook",
]
