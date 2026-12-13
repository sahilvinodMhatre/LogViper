"""Recursive Base64/Hex payload decoder and Basic-Auth helper."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

_B64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/=_-])"
)
_HEX_CANDIDATE_RE = re.compile(r"\b((?:[0-9a-fA-F]{2}){8,})\b")
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")


@dataclass(frozen=True, slots=True)
class DecodedPayload:
    """Decoded text payload extracted from an encoded log segment."""

    encoding: str  # base64 | hex
    depth: int
    source_token: str
    decoded_text: str


def _is_readable_text(raw_bytes: bytes) -> str | None:
    if len(raw_bytes) < 6:
        return None
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    if (printable / len(text)) < 0.9:
        return None
    # Require at least one alphanumeric character so symbol noise is ignored
    if not any(ch.isalnum() for ch in text):
        return None
    return text


def try_decode_base64(token: str) -> str | None:
    """Attempt Base64/Base64URL decoding; return printable UTF-8 text or None."""
    if _JWT_RE.match(token):
        return None
    # Avoid decoding plain hex strings or plain lowercase identifiers as Base64
    if re.fullmatch(r"[0-9a-fA-F]+", token):
        return None
    if token.isalpha() and (token.islower() or token.isupper()):
        return None

    padded = token + "=" * ((4 - len(token) % 4) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = decoder(padded.encode("ascii"))
        except (binascii.Error, ValueError):
            continue
        text = _is_readable_text(raw)
        if text is not None:
            return text
    return None


def try_decode_hex(token: str) -> str | None:
    """Attempt hexadecimal decoding; return printable UTF-8 text or None."""
    if len(token) % 2 != 0 or len(token) < 16:
        return None
    try:
        raw = bytes.fromhex(token)
    except ValueError:
        return None
    return _is_readable_text(raw)


def decode_basic_auth(b64_token: str) -> tuple[str, str] | None:
    """Decode HTTP Basic Base64 credentials into (username, password)."""
    padded = b64_token.strip() + "=" * ((4 - len(b64_token.strip()) % 4) % 4)
    try:
        decoded = base64.b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return None
    if ":" not in decoded:
        return None
    user, pwd = decoded.split(":", 1)
    return user, pwd


def decode_recursive(text: str, max_depth: int = 2) -> list[DecodedPayload]:
    """Recursively decode Base64 and Hex segments up to `max_depth` levels."""
    if max_depth <= 0 or len(text) < 16:
        return []
    if _B64_CANDIDATE_RE.search(text) is None:
        return []

    results: list[DecodedPayload] = []
    seen_texts: set[str] = {text}
    frontier: list[tuple[str, int]] = [(text, 0)]

    while frontier:
        current_text, depth = frontier.pop(0)
        if depth >= max_depth:
            continue

        candidates: list[tuple[str, str, str]] = []
        for m in _HEX_CANDIDATE_RE.finditer(current_text):
            tok = m.group(1)
            decoded = try_decode_hex(tok)
            if decoded is not None:
                candidates.append(("hex", tok, decoded))

        for m in _B64_CANDIDATE_RE.finditer(current_text):
            tok = m.group(1)
            decoded = try_decode_base64(tok)
            if decoded is not None:
                candidates.append(("base64", tok, decoded))

        for encoding, tok, decoded in candidates:
            if decoded in seen_texts:
                continue
            seen_texts.add(decoded)
            next_depth = depth + 1
            results.append(
                DecodedPayload(
                    encoding=encoding,
                    depth=next_depth,
                    source_token=tok,
                    decoded_text=decoded,
                )
            )
            if next_depth < max_depth:
                frontier.append((decoded, next_depth))

    return results
