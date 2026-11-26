"""The approval lifecycle (DESIGN 4): pure transitions, grants and channel requests."""

from ._grants import DEFAULT_GRANT_TTL, grant_from, scope_key, scope_keys
from ._lifecycle import (
    EditCheck,
    ReviewContext,
    ReviewOutcome,
    apply_review,
    assign_reviews,
    cancel,
    eligible,
    expire_if_due,
    identity_channel,
    satisfy,
    structurally_eligible,
)
from ._request import ApprovalRequest, approval_request, resolve_to

__all__ = [
    "DEFAULT_GRANT_TTL",
    "ApprovalRequest",
    "EditCheck",
    "ReviewContext",
    "ReviewOutcome",
    "apply_review",
    "approval_request",
    "assign_reviews",
    "cancel",
    "eligible",
    "expire_if_due",
    "grant_from",
    "identity_channel",
    "resolve_to",
    "satisfy",
    "scope_key",
    "scope_keys",
    "structurally_eligible",
]
