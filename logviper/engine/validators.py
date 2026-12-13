"""Deterministic format/checksum validators, JWT analyzer, and confidence scoring."""

from __future__ import annotations

import base64
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from logviper.models import LogEntry, LogLevel, Rule

# Verhoeff multiplication, permutation, and inverse tables (Aadhaar checksum)
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+){1,3}(?:-[A-Za-z0-9._-]+)?$")
_PAN_RE = re.compile(r"^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$")
_IBAN_RE = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")

_SENSITIVE_JWT_CLAIMS: frozenset[str] = frozenset(
    {
        "email",
        "role",
        "roles",
        "admin",
        "is_admin",
        "scope",
        "scopes",
        "permissions",
        "phone",
        "phone_number",
        "ssn",
        "password",
        "secret",
    }
)

_HIGH_REPUTATION_TAGS: frozenset[str] = frozenset(
    {
        "okhttp",
        "httplogginginterceptor",
        "retrofit",
        "volley",
        "authmgr",
        "androidruntime",
        "activitymanager",
        "activitytaskmanager",
        "webview",
        "strictmode",
        "selinux",
    }
)
_LOW_REPUTATION_TAGS: frozenset[str] = frozenset({"exampletag", "mock", "storybook"})


@dataclass(slots=True)
class JwtAnalysis:
    """Decoded JWT header/payload inspection without external signature checks."""

    valid_structure: bool
    header: dict[str, Any] = field(default_factory=dict)
    payload: dict[str, Any] = field(default_factory=dict)
    algorithm: str | None = None
    alg_none: bool = False
    expired: bool = False
    never_expires: bool = False
    weak_hs_hint: bool = False
    sensitive_claims: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _digits_only(value: str) -> str:
    return "".join(ch for ch in value if ch.isdigit())


def is_valid_luhn(value: str) -> bool:
    """Validate Luhn checksum on numeric identifiers (cards 13-19 digits, IMEI 15 digits)."""
    digits = _digits_only(value)
    if len(digits) < 13 or len(digits) > 19:
        return False
    if len(set(digits)) == 1:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def detect_card_brand(value: str) -> str | None:
    """Identify payment card network from PAN prefix."""
    digits = _digits_only(value)
    if len(digits) < 13:
        return None
    if digits.startswith("4"):
        return "Visa"
    if re.match(r"^(?:5[1-5]|2(?:2[2-9][1-9]|[3-6][0-9]{2}|7[01][0-9]|720))", digits):
        return "Mastercard"
    if digits.startswith(("34", "37")):
        return "American Express"
    if digits.startswith(("6011", "65")) or re.match(r"^64[4-9]", digits):
        return "Discover"
    if digits.startswith(("60", "6521", "6522")):
        return "RuPay"
    return "Unknown"


def is_valid_verhoeff(value: str) -> bool:
    """Validate Indian Aadhaar number using the Verhoeff checksum algorithm."""
    digits = _digits_only(value)
    if len(digits) != 12:
        return False
    if digits[0] in ("0", "1"):
        return False
    if len(set(digits)) == 1:
        return False

    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def is_valid_iban(value: str) -> bool:
    """Validate IBAN format and ISO-7064 mod-97 checksum."""
    cleaned = re.sub(r"\s+", "", value.strip().upper())
    if not _IBAN_RE.match(cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    remainder = 0
    for ch in numeric:
        remainder = (remainder * 10 + int(ch)) % 97
    return remainder == 1


def is_valid_ssn(value: str) -> bool:
    """Validate US SSN area/group/serial rules."""
    digits = _digits_only(value)
    if len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    if area in ("000", "666") or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    if digits in ("123456789", "987654321"):
        return False
    return True


def is_valid_pan(value: str) -> bool:
    """Validate Indian PAN card identifier format and entity code."""
    return bool(_PAN_RE.match(value.strip().upper()))


def _b64url_decode_json(segment: str) -> dict[str, Any] | None:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def decode_jwt(token: str, *, now_ts: float | None = None) -> JwtAnalysis:
    """Decode JWT header & payload locally and flag security properties."""
    parts = token.strip().split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return JwtAnalysis(valid_structure=False)

    header = _b64url_decode_json(parts[0])
    payload = _b64url_decode_json(parts[1])
    if header is None or payload is None:
        return JwtAnalysis(valid_structure=False)

    alg = str(header.get("alg")) if "alg" in header else None
    alg_lower = (alg or "").lower()
    alg_none = alg_lower == "none"
    weak_hs = alg_lower in ("hs256", "hs384", "hs512")

    notes: list[str] = []
    if alg_none:
        notes.append("alg:none unsigned JWT")
    if weak_hs:
        notes.append(f"{alg} symmetric HMAC (offline secret cracking candidate)")

    now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    expired = False
    never_expires = False
    if "exp" not in payload:
        never_expires = True
        notes.append("missing 'exp' claim (never expires)")
    else:
        try:
            exp_val = float(payload["exp"])
            if exp_val < now:
                expired = True
                notes.append("token is expired")
        except (TypeError, ValueError):
            notes.append("non-numeric 'exp' claim")

    sensitive = sorted(
        str(k) for k in payload.keys() if str(k).lower() in _SENSITIVE_JWT_CLAIMS
    )
    if sensitive:
        notes.append(f"sensitive claims: {', '.join(sensitive)}")

    return JwtAnalysis(
        valid_structure=True,
        header=header,
        payload=payload,
        algorithm=alg,
        alg_none=alg_none,
        expired=expired,
        never_expires=never_expires,
        weak_hs_hint=weak_hs,
        sensitive_claims=sensitive,
        notes=notes,
    )


def is_valid_jwt_structure(value: str) -> bool:
    """Return True if value is a structurally valid 3-part JSON JWT."""
    return decode_jwt(value).valid_structure


def is_valid_crypto_key_length(value: str) -> bool:
    """Check whether a hex or base64 key/IV represents 8, 16, 24, or 32 bytes."""
    cleaned = value.strip()
    if _HEX_RE.match(cleaned) and len(cleaned) % 2 == 0:
        byte_len = len(cleaned) // 2
        return byte_len in (8, 16, 24, 32, 64)
    if _B64_RE.match(cleaned):
        padded = cleaned + "=" * ((4 - len(cleaned) % 4) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True)
            return len(decoded) in (8, 16, 24, 32, 64)
        except Exception:
            return False
    return False


def not_version_string(value: str) -> bool:
    """Reject semantic version strings like '1.2.3' or 'v14.2.0'."""
    return not bool(_VERSION_RE.match(value.strip()))


def not_uuid(value: str) -> bool:
    """Reject canonical UUID strings."""
    return not bool(_UUID_RE.match(value.strip()))


def not_false_email(value: str) -> bool:
    """Reject Android internal event identifiers and package/APEX filenames like `<pkg>@<ver>.apex`."""
    cleaned = value.strip()
    if "@" not in cleaned or "." not in cleaned:
        return False
    local, domain = cleaned.rsplit("@", 1)
    tld = domain.rsplit(".", 1)[-1].lower()
    if tld in {"apex", "apk", "jar", "aar", "dex", "so", "xml", "json", "yaml", "yml", "log", "txt", "png"}:
        return False
    if re.match(r"^\d+\.\w+", domain):
        return False
    # Filter Android jank/system markers such as `0@infosecadventures.allsafe`
    if local.isdigit() and len(local) <= 3 and len(tld) > 4:
        return False
    if len(tld) > 8 and tld not in {"museum", "travel", "aero", "coop", "name", "mobi"}:
        return False
    return True


def classify_ip(ip_str: str) -> str:
    """Classify an IPv4/IPv6 string into loopback, private, link_local, or public."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return "invalid"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_private:
        return "private"
    return "public"


def adjust_confidence(
    base_confidence: int,
    entry: LogEntry,
    rule: Rule,
    matched_value: str,
) -> int:
    """Adjust rule confidence based on validators, context, log level, and tag reputation."""
    score = base_confidence

    if "luhn" in rule.validators and is_valid_luhn(matched_value):
        score += 10
    if "verhoeff" in rule.validators and is_valid_verhoeff(matched_value):
        score += 10
    if "iban_mod97" in rule.validators and is_valid_iban(matched_value):
        score += 10
    if "jwt_valid" in rule.validators and is_valid_jwt_structure(matched_value):
        score += 8

    tag_lower = entry.tag.lower()
    if tag_lower in _HIGH_REPUTATION_TAGS or "okhttp" in tag_lower or "http" in tag_lower:
        if rule.category in ("network", "authentication"):
            score += 5
    elif tag_lower in _LOW_REPUTATION_TAGS:
        score -= 15

    if entry.level in (LogLevel.ERROR, LogLevel.FATAL) and rule.category == "crash":
        score += 5
    elif entry.level == LogLevel.VERBOSE and rule.category not in ("internals", "sdk"):
        score -= 3

    return max(5, min(100, score))


def build_validator_registry() -> dict[str, Callable[[str], bool]]:
    """Return full validator mapping registered into RuleEngine."""
    return {
        "luhn": is_valid_luhn,
        "verhoeff": is_valid_verhoeff,
        "iban_mod97": is_valid_iban,
        "ssn_valid": is_valid_ssn,
        "pan_valid": is_valid_pan,
        "jwt_valid": is_valid_jwt_structure,
        "crypto_key_length": is_valid_crypto_key_length,
        "not_version_string": not_version_string,
        "not_uuid": not_uuid,
        "not_false_email": not_false_email,
    }
