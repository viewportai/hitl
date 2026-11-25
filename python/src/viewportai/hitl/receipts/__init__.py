"""Receipts (DESIGN 9.1): seal, append, verify."""

from ._chain import (
    ChainHead,
    Receipt,
    ReceiptKind,
    ReceiptLog,
    VerifyError,
    VerifyResult,
    digest_receipt,
    seal,
    verify_receipts,
)
from ._file import FileReceipts, file_receipts

__all__ = [
    "ChainHead",
    "FileReceipts",
    "Receipt",
    "ReceiptKind",
    "ReceiptLog",
    "VerifyError",
    "VerifyResult",
    "digest_receipt",
    "file_receipts",
    "seal",
    "verify_receipts",
]
