"""``Conflict``: what a compare-and-set write returns when it lost."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ._types import Approval


@dataclass(frozen=True, slots=True)
class Conflict:
    """Returned instead of the write when compare-and-set fails. ``current`` is what the store holds now (``None`` for
    receipt heads and missing approvals)."""

    current: Approval | None = None


__all__ = ["Conflict"]
