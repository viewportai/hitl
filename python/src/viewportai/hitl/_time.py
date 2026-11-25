"""RFC 3339 timestamps as epoch milliseconds, parsed the way ``Date.parse`` does for the strings we write."""

from __future__ import annotations

from datetime import UTC, datetime

from viewportai.core import iso_timestamp


def parse_iso(text: str) -> float:
    """Epoch milliseconds for an RFC 3339 timestamp (``2026-11-25T10:37:00.123Z``). Naive means UTC."""
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp() * 1000


__all__ = ["iso_timestamp", "parse_iso"]
