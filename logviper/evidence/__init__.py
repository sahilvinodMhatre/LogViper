"""Evidence masking and local protected raw evidence storage."""

from logviper.evidence.masker import mask_value, redact_line, sha256_hash
from logviper.evidence.store import (
    EvidenceStoreError,
    decrypt_evidence_store,
    write_raw_evidence_store,
)

__all__ = [
    "EvidenceStoreError",
    "decrypt_evidence_store",
    "mask_value",
    "redact_line",
    "sha256_hash",
    "write_raw_evidence_store",
]
