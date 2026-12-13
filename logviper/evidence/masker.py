"""Evidence value masking and SHA-256 fingerprinting."""

from __future__ import annotations

import hashlib
import re

from logviper.models import RuleMask

JWT_SHAPE_RE = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$")


def sha256_hash(value: str) -> str:
    """Return lowercase hexadecimal SHA-256 digest for a matched value."""
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def mask_value(value: str, policy: RuleMask | None = None) -> str:
    """Mask a sensitive string according to a RuleMask policy.

    Never returns the complete raw secret for non-empty values.
    """
    if not value:
        return ""

    mask_policy = policy or RuleMask()
    ch = mask_policy.mask_char

    if mask_policy.full_mask:
        return ch * min(max(len(value), 4), 12)

    if JWT_SHAPE_RE.match(value):
        prefix = value[:4]
        suffix = value[-3:] if len(value) > 10 else ""
        return f"{prefix}{ch * 4}...{ch * 4}{suffix}"

    length = len(value)
    keep_pre = mask_policy.keep_prefix
    keep_suf = mask_policy.keep_suffix

    if length <= 2:
        return ch * length
    if keep_pre + keep_suf >= length:
        if length <= 4:
            return value[0] + (ch * (length - 1))
        return value[0] + (ch * (length - 2)) + value[-1]

    masked_len = min(max(length - keep_pre - keep_suf, 4), 12)
    prefix = value[:keep_pre] if keep_pre > 0 else ""
    suffix = value[-keep_suf:] if keep_suf > 0 else ""
    return f"{prefix}{ch * masked_len}{suffix}"


def redact_line(line: str, replacements: list[tuple[str, RuleMask | None]]) -> str:
    """Replace matched sensitive substrings within a log line with masked values."""
    result = line
    # Replace longest secrets first to prevent partial overlap artifacts
    sorted_items = sorted(replacements, key=lambda item: len(item[0]), reverse=True)
    for raw_val, policy in sorted_items:
        if raw_val and raw_val in result:
            result = result.replace(raw_val, mask_value(raw_val, policy))
    return result
