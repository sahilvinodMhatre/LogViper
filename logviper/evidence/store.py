"""Local protected raw evidence storage (JSONL with 0600 permissions & optional encryption)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from logviper.models import Finding


class EvidenceStoreError(RuntimeError):
    """Raised when writing or encrypting raw evidence fails."""


def _derive_fernet_key(passphrase: str, salt: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    except ImportError as exc:
        raise EvidenceStoreError(
            "Passphrase encryption requires the optional 'cryptography' package. "
            "Install with: pip install cryptography"
        ) from exc

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def _restrict_permissions(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def write_raw_evidence_store(
    findings: Iterable[Finding],
    output_path: str | Path,
    *,
    passphrase: str | None = None,
) -> Path:
    """Write raw finding evidence locally to JSONL with 0600 permissions.

    If `passphrase` is provided, encrypts the JSONL payload using Fernet + PBKDF2.
    """
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    lines: list[str] = []
    for f in findings:
        ev_entry = f.evidence_lines[0].entry if f.evidence_lines else None
        record = {
            "finding_id": f.id,
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "matched_value": f.matched_value,
            "matched_value_hash": f.matched_value_hash,
            "source_file": ev_entry.source_file if ev_entry else None,
            "line_no": ev_entry.line_no if ev_entry else None,
            "tag": ev_entry.tag if ev_entry else None,
            "raw_line": ev_entry.raw_line if ev_entry else None,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
        }
        lines.append(json.dumps(record, ensure_ascii=False))

    payload_bytes = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")

    if passphrase:
        try:
            from cryptography.fernet import Fernet
        except ImportError as exc:
            raise EvidenceStoreError(
                "Passphrase encryption requires the optional 'cryptography' package."
            ) from exc

        salt = os.urandom(16)
        key = _derive_fernet_key(passphrase, salt)
        token = Fernet(key).encrypt(payload_bytes)
        envelope = {
            "format": "logviper-encrypted-evidence-v1",
            "kdf": "pbkdf2-sha256",
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "ciphertext": token.decode("ascii"),
        }
        target.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    else:
        target.write_bytes(payload_bytes)

    _restrict_permissions(target)
    return target


def decrypt_evidence_store(path: str | Path, passphrase: str) -> list[dict[str, object]]:
    """Decrypt an encrypted LogViper evidence store created with `write_raw_evidence_store`."""
    from cryptography.fernet import Fernet

    envelope = json.loads(Path(path).read_text(encoding="utf-8"))
    salt = base64.b64decode(envelope["salt_b64"])
    key = _derive_fernet_key(passphrase, salt)
    plaintext = Fernet(key).decrypt(envelope["ciphertext"].encode("ascii")).decode("utf-8")
    return [json.loads(line) for line in plaintext.splitlines() if line.strip()]
