"""Hash-chained receipts (DESIGN 9.1) in canonical JSON v1 (the ``viewport.run_receipt/v1`` rules: no floats, snake_case
keys). Raw args never appear: ``args_digest`` binds them. Pinned by ``spec/conformance/receipts``."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterable, Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal, TypeAlias

from viewportai.core import ViewportError, canonical_digest, iso_timestamp, new_id

from .._conflict import Conflict
from .._errors import HitlError

if TYPE_CHECKING:
    from ..store import ReceiptStore

Receipt: TypeAlias = dict[str, Any]
"""One sealed entry: its fields plus ``id``, ``seq``, ``at``, ``prev_digest`` and ``entry_digest``."""

ReceiptKind: TypeAlias = Literal[
    "decision",
    "approval_requested",
    "approval_response",
    "approval_decided",
    "executed",
    "checkpoint",
    "operator_action",
]

_RESERVED: Final = frozenset({"kind", "id", "seq", "at", "prev_digest", "entry_digest"})


def operator_action_entry(
    *,
    action: str,
    by: str,
    target: str | None = None,
    tenant: str | None = None,
    **fields: Any,  # noqa: ANN401 - any canonical-JSON fields
) -> dict[str, Any]:
    """An ``operator_action`` entry (Console H1): what an operator or control plane did (``answer_undelivered``,
    ``session.stop``), ``by`` whom, optionally on ``target``, on ``tenant``'s chain. Other canonical fields
    (``approval_id``, ``code``) ride along. Raises ``HitlError("hitl.receipt_invalid")`` on a missing action or by, a
    non-string target, an empty tenant or a reserved key."""

    def bad(m: str) -> HitlError:
        return HitlError("hitl.receipt_invalid", f"operator_action: {m}")

    if not isinstance(action, str) or not action:  # pyright: ignore[reportUnnecessaryIsInstance]
        raise bad("action is a non-empty string")
    if not isinstance(by, str) or not by:  # pyright: ignore[reportUnnecessaryIsInstance]
        raise bad("by is a non-empty string")
    if target is not None and not isinstance(target, str):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise bad("target is a string")
    if tenant is not None and (not isinstance(tenant, str) or not tenant):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise bad("tenant is a non-empty string")
    for k in fields:
        if k in _RESERVED:
            raise bad(f"{k} is set by the log")
    entry: dict[str, Any] = {"action": action, "by": by}
    if target is not None:
        entry["target"] = target
    if tenant is not None:
        entry["tenant"] = tenant
    entry.update(fields)
    entry["kind"] = "operator_action"
    return entry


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


def _chain_of(entry: Mapping[str, Any]) -> str | None:
    tenant = entry.get("tenant")
    return tenant if isinstance(tenant, str) else None


async def _real_sleep(ms: float) -> None:
    await asyncio.sleep(ms / 1000)


class ReceiptLog:
    """Appends to a receipt store: compare-and-set on the head of the entry's chain (its ``tenant``, else the
    default chain), retrying on head conflicts (another writer appended first). One logical append keeps one
    receipt id across retries, and after a store error the log checks whether that id already landed (a lost
    acknowledgement) before sealing again, so a retry never duplicates an entry. ``ids`` and ``now`` default to
    fresh ``rcp_`` ids and the wall clock; ``sleep`` (ms) waits between retries (the gate passes its clock's)."""

    def __init__(
        self,
        store: ReceiptStore,
        ids: Callable[[], str] | None = None,
        now: Callable[[], str] | None = None,
        *,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        self.store = store
        self._ids = ids or (lambda: new_id("rcp"))
        self._now = now or (lambda: iso_timestamp(time.time() * 1000))
        self._sleep = sleep or _real_sleep

    async def append(self, entry: Mapping[str, Any], *, attempts: int = 1, backoff_ms: float = 25) -> Receipt:
        """Seal and append ``entry``. ``attempts`` bounds retries when the store raises (head conflicts retry on
        their own), with ``backoff_ms`` doubling between them."""
        rid = self._ids()
        attempts = max(1, int(attempts))
        delay = backoff_ms
        tried: list[int] = []
        attempt = 1
        while True:
            try:
                landed = await self._landed(rid, _chain_of(entry), tried)
                if landed is not None:
                    return landed
                return await self._append_once(entry, rid, tried)
            except Exception as e:
                if isinstance(e, HitlError) and e.code == "hitl.receipt_contention":
                    raise
                # The write may have landed with its acknowledgement lost: that is a success, not a failure.
                try:
                    landed = await self._landed(rid, _chain_of(entry), tried)
                except Exception:
                    landed = None
                if landed is not None:
                    return landed
                if attempt >= attempts:
                    raise
                await self._sleep(delay)
                delay *= 2
                attempt += 1

    async def operator_action(
        self,
        *,
        action: str,
        by: str,
        target: str | None = None,
        tenant: str | None = None,
        attempts: int = 1,
        backoff_ms: float = 25,
        **fields: Any,  # noqa: ANN401 - any canonical-JSON fields
    ) -> Receipt:
        """Record an operator action (Console H1) on the default chain or ``tenant``'s chain."""
        entry = operator_action_entry(action=action, by=by, target=target, tenant=tenant, **fields)
        return await self.append(entry, attempts=attempts, backoff_ms=backoff_ms)

    async def _landed(self, rid: str, chain: str | None, tried: Sequence[int]) -> Receipt | None:
        """The entry with ``rid``, when one of the attempted sequence numbers holds it."""
        for seq in tried:
            # The default chain keeps the one-argument calls, so stores written before tenant chains still work.
            it = self.store.read(seq) if chain is None else self.store.read(seq, chain=chain, limit=1)
            try:
                async for r in it:
                    if r.get("seq") == seq and r.get("id") == rid:
                        return r
                    break
            finally:
                close = getattr(it, "aclose", None)
                if close is not None:
                    await close()
        return None

    async def _append_once(self, entry: Mapping[str, Any], rid: str, tried: list[int]) -> Receipt:
        for _ in range(25):
            chain = _chain_of(entry)
            head = await (self.store.head() if chain is None else self.store.head(chain))
            receipt = seal(entry, head, rid, self._now())
            seq = receipt["seq"]
            if seq not in tried:
                tried.append(seq)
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
    "operator_action_entry",
    "seal",
    "verify_receipts",
]
