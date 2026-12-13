"""Shannon entropy calculation and high-entropy secret token extraction."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_TOKEN_SPLIT_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_SECRET_CONTEXT_RE = re.compile(
    r"(?i)(?:api_?key|secret|token|credential|private_?key|signing|hmac|auth_?key|salt|seed|webhook|\bkey\b)"
)


@dataclass(frozen=True, slots=True)
class EntropyMatch:
    """High-entropy candidate secret discovered in text."""

    token: str
    entropy: float
    charset: str


def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not data:
        return 0.0
    length = len(data)
    counts: dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def classify_charset(token: str) -> str:
    """Classify the dominant character set of a candidate token."""
    if _HEX_RE.match(token):
        return "hex"
    if _B64_RE.match(token):
        return "base64"
    return "mixed"


def _looks_like_non_secret(token: str) -> bool:
    if _UUID_RE.match(token):
        return True
    if token.isdigit():
        return True
    if len(set(token)) <= 3:
        return True
    # Pure camelCase / snake_case English identifiers or constants rarely represent keys
    if "_" in token and token.replace("_", "").isalpha() and token.islower():
        return True
    # SCREAMING_SNAKE_CASE constants like SHOW_SOFT_INPUT / FLAG_ACTIVITY_NEW_TASK
    if re.fullmatch(r"[A-Z][A-Z0-9_]{5,}", token):
        return True
    # Trailing/suffix event tags like onCompletedEventUser-0_ or Java CamelCase method/class identifiers
    if token.endswith(("_", "-")) and sum(ch.isdigit() for ch in token) <= 2:
        return True
    if (
        sum(ch.isdigit() for ch in token) <= 1
        and "+" not in token
        and "/" not in token
        and "=" not in token
        and re.search(r"[a-z]{3,}[A-Z][a-z]{2,}", token)
    ):
        return True
    return False


def find_high_entropy_tokens(
    text: str,
    *,
    min_length: int = 16,
    threshold: float = 3.8,
    require_secret_context: bool = True,
) -> list[EntropyMatch]:
    """Extract high-entropy tokens from `text` when secret-context heuristics apply."""
    if len(text) < min_length:
        return []
    if require_secret_context and not _SECRET_CONTEXT_RE.search(text):
        return []

    results: list[EntropyMatch] = []
    seen: set[str] = set()
    for m in _TOKEN_SPLIT_RE.finditer(text):
        token = m.group(0)
        if len(token) < min_length or token in seen:
            continue
        if _looks_like_non_secret(token):
            continue
        if require_secret_context:
            win_start = max(0, m.start() - 48)
            win_end = min(len(text), m.end() + 24)
            if not _SECRET_CONTEXT_RE.search(text[win_start:win_end]):
                continue
        charset = classify_charset(token)
        # Hex strings have max entropy 4.0, so allow slightly lower threshold for long hex keys
        effective_threshold = min(threshold, 3.0) if charset == "hex" and len(token) >= 32 else threshold
        ent = shannon_entropy(token)
        if ent >= effective_threshold:
            seen.add(token)
            results.append(EntropyMatch(token=token, entropy=round(ent, 3), charset=charset))
    return results
