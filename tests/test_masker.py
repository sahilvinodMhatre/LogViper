"""Unit tests for evidence masking and SHA-256 hashing."""

from __future__ import annotations

from logviper.evidence.masker import mask_value, redact_line, sha256_hash
from logviper.models import RuleMask


def test_sha256_hash_deterministic() -> None:
    h1 = sha256_hash("supersecret")
    h2 = sha256_hash("supersecret")
    assert len(h1) == 64
    assert h1 == h2


def test_mask_value_policies() -> None:
    assert mask_value("secretvalue", RuleMask(keep_prefix=1, keep_suffix=0)) == "s**********"
    assert mask_value("secretvalue", RuleMask(keep_prefix=2, keep_suffix=2)) == "se*******ue"
    assert mask_value("1234", RuleMask(keep_prefix=0, keep_suffix=0, full_mask=True)) == "****"
    assert mask_value("ab", RuleMask(keep_prefix=2, keep_suffix=2)) == "**"

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig123456"
    masked_jwt = mask_value(jwt)
    assert masked_jwt.startswith("eyJh")
    assert masked_jwt.endswith("456")
    assert "****...****" in masked_jwt


def test_redact_line_replaces_multiple_secrets() -> None:
    line = "POST login user=alice password=MyPassword123 token=tok_987654321"
    redacted = redact_line(
        line,
        [
            ("MyPassword123", RuleMask(keep_prefix=1, keep_suffix=0)),
            ("tok_987654321", RuleMask(keep_prefix=4, keep_suffix=2)),
        ],
    )
    assert "MyPassword123" not in redacted
    assert "tok_987654321" not in redacted
    assert "M************" in redacted
    assert "tok_*******21" in redacted
