"""Append-only JSONL receipts (DESIGN 8). Compare-and-set on the head uses an exclusive lock file (``<path>.lock``,
the same protocol as the TypeScript package), so several processes, in either language, can append to one file."""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .._conflict import Conflict
from .._errors import HitlError
from ._chain import ChainHead, Receipt

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

_STALE_LOCK_S = 10.0


class FileReceipts:
    """``receipts=".viewport/receipts.jsonl"``: a hash chain in a JSONL file."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self._lock = Path(f"{self.path}.lock")
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _acquire(self) -> None:
        for i in range(2001):
            try:
                fd = os.open(self._lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(fd)
                return
            except FileExistsError:
                try:
                    if time.time() - self._lock.stat().st_mtime > _STALE_LOCK_S:
                        self._lock.unlink(missing_ok=True)  # a crashed process left it
                except FileNotFoundError:
                    pass
                if i == 2000:
                    break
                time.sleep(0.005)
        raise HitlError("hitl.receipt_lock", f"Could not lock {self._lock}")

    def _release(self) -> None:
        self._lock.unlink(missing_ok=True)

    def _last(self) -> Receipt | None:
        """Read only the tail of the file, so appends stay O(1) in file size."""
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return None
        if size == 0:
            return None
        with self.path.open("rb") as f:
            chunk = 64 * 1024
            while True:
                n = min(chunk, size)
                f.seek(size - n)
                lines = [ln for ln in f.read(n).decode("utf-8", "replace").split("\n") if ln.strip()]
                if len(lines) >= 2 or n == size:
                    last: Receipt | None = json.loads(lines[-1]) if lines else None
                    return last
                chunk *= 4

    def _append(self, receipt: Receipt, expected_head: str | None) -> Receipt | Conflict:

        self._acquire()
        try:
            last = self._last()
            head = last.get("entry_digest") if last else None
            if head != expected_head:
                return Conflict()
            line = json.dumps(receipt, ensure_ascii=False, separators=(",", ":")) + "\n"
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
            return receipt
        finally:
            self._release()

    async def append(self, receipt: Receipt, expected_head: str | None) -> Receipt | Conflict:
        """Append when the chain head is ``expected_head``; ``Conflict`` means someone appended first."""
        return await asyncio.to_thread(self._append, receipt, expected_head)

    async def head(self) -> ChainHead | None:
        last = await asyncio.to_thread(self._last)
        return ChainHead(int(last["seq"]), str(last["entry_digest"])) if last else None

    async def read(self, from_seq: int = 1) -> AsyncIterator[Receipt]:
        """Entries from ``from_seq`` on, in order."""
        if not self.path.exists():
            return
        text = await asyncio.to_thread(self.path.read_text, "utf-8")
        for line in text.split("\n"):
            if not line.strip():
                continue
            r: dict[str, Any] = json.loads(line)
            if int(r.get("seq", 0)) >= from_seq:
                yield r


def file_receipts(path: str | os.PathLike[str]) -> FileReceipts:
    """``hitl.file_receipts(".viewport/receipts.jsonl")``."""
    return FileReceipts(path)


__all__ = ["FileReceipts", "file_receipts"]
