"""Hash-chained receipts (DESIGN 9.1) in canonical JSON v1 (the ``viewport.run_receipt/v1`` rules: no floats, snake_case
keys). Raw args never appear: ``args_digest`` binds them. Pinned by ``spec/conformance/receipts``."""

from __future__ import annotations

from collections.abc import AsyncIterable, Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, TypeAlias

from viewportai.core import ViewportError, canonical_digest

from .._conflict import Conflict
from .._errors import HitlError

if TYPE_CHECKING:
    from ..store import ReceiptStore

Receipt: TypeAlias = dict[str, Any]
"""One sealed entry: its fields plus ``id``, ``seq``, ``at``, ``prev_digest`` and ``entry_digest``."""

ReceiptKind: TypeAlias = Literal[
    "decision", "approval_requested", "approval_response", "approval_decided", "executed", "checkpoint"
]

_CHAIN_KEYS = ("prev_digest", "entry_digest")


@dataclass(frozen=True, slots=True)
class ChainHead:
    """The last entry of a chain."""

    seq: int
    digest: str


def digest_receipt(receipt: Mapping[str, Any]) -> str:
    """``"sha256:" + sha256(canonical_json(entry without digests) + (prev_digest or ""))``."""
    body = {k: v for k, v in receipt.items() if k not in _CHAIN_KEYS}
    prev = receipt.get("prev_digest")
    return canonical_digest(body, prev if isinstance(prev, str) else None)


def seal(entry: Mapping[str, Any], prev: ChainHead | None, receipt_id: str, at: str) -> Receipt:
    """Place an entry after ``prev``: assign id, seq and time, and compute its digest. ``None`` fields are dropped."""
    body: Receipt = {k: v for k, v in entry.items() if v is not None}
    body.update(id=receipt_id, seq=(prev.seq if prev else 0) + 1, at=at, prev_digest=prev.digest if prev else None)
    body["entry_digest"] = digest_receipt(body)
    return body


class ReceiptLog:
    """Appends to a receipt store, retrying on head conflicts (another writer appended first)."""

    def __init__(self, store: ReceiptStore, ids: Callable[[], str], now: Callable[[], str]) -> None:
        self.store = store
        self._ids = ids
        self._now = now

    async def append(self, entry: Mapping[str, Any]) -> Receipt:
        for _ in range(25):
            head = await self.store.head()
            receipt = seal(entry, head, self._ids(), self._now())
            out = await self.store.append(receipt, head.digest if head else None)
            if not isinstance(out, Conflict):
                return out
        raise HitlError("hitl.receipt_contention", "Could not append a receipt after 25 attempts")


@dataclass(frozen=True, slots=True)
class VerifyError:
    seq: int
    reason: str


@dataclass(frozen=True, slots=True)
class VerifyResult:
    """``ok``, how many entries were read, the head, and the first broken entry when not ok."""

    ok: bool
    count: int
    head: ChainHead | None
    error: VerifyError | None = None


async def verify_receipts(
    receipts: AsyncIterable[Mapping[str, Any]] | Iterable[Mapping[str, Any]], *, anchor: str | None = None
) -> VerifyResult:
    """Recompute every digest and check sequence continuity and chain links. ``anchor`` must appear in the chain."""
    prev: ChainHead | None = None
    count = 0
    saw_anchor = anchor is None

    def check(r: Mapping[str, Any]) -> str | None:
        expected_seq = (prev.seq if prev else 0) + 1
        if r.get("seq") != expected_seq:
            return f"expected seq {expected_seq}, found {r.get('seq')}"
        if r.get("prev_digest") != (prev.digest if prev else None):
            return "prev_digest does not link to the previous entry"
        try:
            expected = digest_receipt(r)
        except ViewportError as e:
            return f"not canonical JSON: {e.message}"
        if expected != r.get("entry_digest"):
            return "entry_digest does not match the entry (tampered or corrupted)"
        return None

    async def each() -> AsyncIterable[Mapping[str, Any]]:
        if isinstance(receipts, AsyncIterable):
            async for r in receipts:
                yield r
        else:
            for r in receipts:
                yield r

    async for r in each():
        count += 1
        problem = check(r)
        if problem is not None:
            seq = r.get("seq")
            return VerifyResult(False, count, prev, VerifyError(seq if isinstance(seq, int) else -1, problem))
        prev = ChainHead(int(r["seq"]), str(r["entry_digest"]))
        if anchor is not None and r["entry_digest"] == anchor:
            saw_anchor = True
    if not saw_anchor:
        return VerifyResult(
            False, count, prev, VerifyError(prev.seq if prev else 0, f"anchor {anchor} is not in the chain")
        )
    return VerifyResult(True, count, prev)


__all__ = [
    "ChainHead",
    "Receipt",
    "ReceiptKind",
    "ReceiptLog",
    "VerifyError",
    "VerifyResult",
    "digest_receipt",
    "seal",
    "verify_receipts",
]
