"""Specialized security detectors for complex logcat analysis."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

from logviper.engine.entropy import find_high_entropy_tokens
from logviper.engine.validators import (
    classify_ip,
    decode_jwt,
    detect_card_brand,
    is_valid_luhn,
)
from logviper.enrich.decoder import decode_basic_auth
from logviper.models import LogEntry, Rule

_JWT_RE = re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)\b")
_BASIC_AUTH_RE = re.compile(r"(?i)\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})\b")
_URL_RE = re.compile(r"(https?://[^\s\"'<>()]+)")
_CARD_RE = re.compile(
    r"\b((?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})"
    r"|(?:4[0-9]{3}|5[1-5][0-9]{2}|6011)[-\s][0-9]{4}[-\s][0-9]{4}[-\s][0-9]{4})\b"
)
_STACK_FRAME_RE = re.compile(
    r"\bat\s+([A-Za-z0-9_.$<>]+)\(([^():]+\.(?:java|kt|scala)):(\d+)\)"
)
_SEQ_ID_RE = re.compile(
    r"(?i)\b(order_?id|txn_?id|transaction_?id|invoice_?id|booking_?id)\b[\"']?\s*[:=]\s*[\"']?(\d{4,12})\b"
)

_INTERNAL_HOST_MARKERS: tuple[str, ...] = (
    "localhost",
    "127.0.0.1",
    "10.0.2.2",
    ".internal",
    ".local",
    ".corp",
    ".lan",
    ".intranet",
)
_NONPROD_HOST_MARKERS: tuple[str, ...] = (
    "dev.",
    "dev-",
    "-dev.",
    "stg.",
    "stg-",
    "stage.",
    "staging.",
    "uat.",
    "uat-",
    "qa.",
    "test.",
    "sandbox.",
)
_FRAMEWORK_FRAME_PREFIXES: tuple[str, ...] = (
    "java.",
    "javax.",
    "sun.",
    "dalvik.",
    "libcore.",
    "kotlin.",
    "kotlinx.",
    "android.",
    "androidx.",
    "com.android.internal.",
    "com.android.server.",
)
_CAPTIVE_PORTAL_URLS: frozenset[str] = frozenset(
    {
        "http://connectivitycheck.gstatic.com/generate_204",
        "http://connectivitycheck.android.com/generate_204",
        "http://clients3.google.com/generate_204",
        "http://www.google.com/gen_204",
        "http://play.googleapis.com/generate_204",
    }
)
_CARD_LIST_NOISE_RE = re.compile(r"(?i)\b(?:frequenc(?:y|ies)|channels?|mhz|ghz|dfs|ports?|pids?)\b")
_CARD_CONTEXT_RE = re.compile(r"(?i)\b(?:card|pan|visa|mastercard|amex|discover|cvv|payment)\b")
_THIRD_PARTY_ANALYTICS_DOMAINS: tuple[str, ...] = (
    "firebase",
    "crashlytics",
    "appsflyer",
    "adjust.com",
    "branch.io",
    "mixpanel",
    "segment.io",
    "segment.com",
    "amplitude.com",
    "clevertap",
    "moengage",
    "onesignal",
    "google-analytics",
    "googletagmanager",
    "app-measurement.com",
    "facebook.com",
    "graph.facebook.com",
    "sentry.io",
)


@dataclass(slots=True)
class DetectorHit:
    """Match returned by a Python detector with optional enriched metadata."""

    matched_value: str
    metadata: dict[str, Any] = field(default_factory=dict)
    confidence_delta: int = 0


def detect_jwt_inspector(entry: LogEntry, rule: Rule) -> list[DetectorHit]:
    """Decode JWTs and attach header/payload/risk claim analysis."""
    hits: list[DetectorHit] = []
    for m in _JWT_RE.finditer(entry.message):
        token = m.group(1)
        analysis = decode_jwt(token)
        if not analysis.valid_structure:
            continue
        delta = 5 if (analysis.alg_none or analysis.never_expires or analysis.sensitive_claims) else 0
        hits.append(
            DetectorHit(
                matched_value=token,
                confidence_delta=delta,
                metadata={
                    "jwt_alg": analysis.algorithm,
                    "jwt_alg_none": analysis.alg_none,
                    "jwt_expired": analysis.expired,
                    "jwt_never_expires": analysis.never_expires,
                    "jwt_weak_hs_hint": analysis.weak_hs_hint,
                    "jwt_sensitive_claims": analysis.sensitive_claims,
                    "jwt_notes": analysis.notes,
                },
            )
        )
    return hits


def detect_basic_auth(entry: LogEntry, rule: Rule) -> list[DetectorHit]:
    """Detect HTTP Basic Auth headers and decode the username safely."""
    hits: list[DetectorHit] = []
    for m in _BASIC_AUTH_RE.finditer(entry.message):
        b64 = m.group(1)
        decoded = decode_basic_auth(b64)
        meta: dict[str, Any] = {}
        delta = 0
        if decoded is not None:
            username, _ = decoded
            meta["basic_auth_username"] = username
            delta = 6
        hits.append(DetectorHit(matched_value=b64, metadata=meta, confidence_delta=delta))
    return hits


def classify_url(raw_url: str) -> dict[str, Any]:
    """Classify a URL by scheme, host exposure (RFC1918/internal/staging/3p), and query params."""
    parsed = urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    scheme = parsed.scheme.lower()
    classifications: list[str] = []

    if scheme == "http":
        classifications.append("cleartext")

    if host:
        if any(marker in host for marker in _INTERNAL_HOST_MARKERS):
            classifications.append("internal")
        if any(marker in host for marker in _NONPROD_HOST_MARKERS):
            classifications.append("nonprod")
        if any(dom in host for dom in _THIRD_PARTY_ANALYTICS_DOMAINS):
            classifications.append("third_party_analytics")
        try:
            ip_obj = ipaddress.ip_address(host)
            ip_class = classify_ip(str(ip_obj))
            if ip_class in ("loopback", "private", "link_local"):
                classifications.append(f"ip_{ip_class}")
        except ValueError:
            pass

    query_keys = sorted(parse_qs(parsed.query).keys()) if parsed.query else []
    return {
        "scheme": scheme,
        "host": host,
        "classifications": sorted(set(classifications)),
        "query_keys": query_keys,
    }


def detect_cleartext_or_internal_url(entry: LogEntry, rule: Rule) -> list[DetectorHit]:
    """Detect cleartext http:// or internal/staging/dev URLs."""
    if "://" not in entry.message:
        return []
    hits: list[DetectorHit] = []
    for m in _URL_RE.finditer(entry.message):
        url = m.group(1).rstrip(".,;)]}")
        if url.lower() in _CAPTIVE_PORTAL_URLS:
            continue
        info = classify_url(url)
        classes = set(info["classifications"])
        if classes & {"cleartext", "internal", "nonprod", "ip_loopback", "ip_private", "ip_link_local"}:
            hits.append(DetectorHit(matched_value=url, metadata={"url_info": info}))
    return hits


def detect_high_entropy_secret(entry: LogEntry, rule: Rule) -> list[DetectorHit]:
    """Detect high-entropy tokens appearing near secret-context keywords."""
    threshold = rule.match.entropy_threshold or 3.8
    min_len = rule.where.min_length or 16
    tokens = find_high_entropy_tokens(
        entry.message,
        min_length=min_len,
        threshold=threshold,
        require_secret_context=True,
    )
    return [
        DetectorHit(
            matched_value=item.token,
            metadata={"entropy": item.entropy, "charset": item.charset},
        )
        for item in tokens
    ]


def detect_credit_card_luhn(entry: LogEntry, rule: Rule) -> list[DetectorHit]:
    """Detect Luhn-valid payment card numbers and identify card brand."""
    msg = entry.message
    if len(msg) < 13:
        return []
    # Fast digit pre-check: PANs always have at least 13 decimal digits
    if sum(1 for ch in msg if "0" <= ch <= "9") < 13:
        return []
    has_list_noise = bool(_CARD_LIST_NOISE_RE.search(msg)) and not bool(_CARD_CONTEXT_RE.search(msg))
    if has_list_noise:
        return []
    hits: list[DetectorHit] = []
    for m in _CARD_RE.finditer(msg):
        raw = m.group(1)
        if " " in raw or "-" in raw:
            # Reject space/dash-separated multi-number lists like Wi-Fi channel frequency tables
            before = msg[max(0, m.start() - 8) : m.start()]
            after = msg[m.end() : min(len(msg), m.end() + 8)]
            if re.search(r"\b\d{3,4}[\s-]$", before) or re.match(r"^[\s-]\d{3,4}\b", after):
                continue
            groups = [int(g) for g in re.split(r"[\s-]+", raw) if g.isdigit()]
            if len(groups) == 4 and (groups[1] - groups[0]) == (groups[2] - groups[1]) == (groups[3] - groups[2]):
                continue
        if not is_valid_luhn(raw):
            continue
        brand = detect_card_brand(raw)
        hits.append(
            DetectorHit(
                matched_value=raw,
                metadata={"card_brand": brand},
                confidence_delta=8,
            )
        )
    return hits


def detect_stack_trace_package(entry: LogEntry, rule: Rule) -> list[DetectorHit]:
    """Extract Java/Kotlin stack trace structure and assess ProGuard/R8 obfuscation."""
    frames = _STACK_FRAME_RE.findall(entry.message)
    if not frames:
        return []
    app_frames = [f for f in frames if not f[0].startswith(_FRAMEWORK_FRAME_PREFIXES)]
    if not app_frames:
        return []
    classes = [f[0] for f in app_frames]
    files = sorted({f"{f[1]}:{f[2]}" for f in app_frames})
    # Heuristic: unobfuscated if class/method parts exceed single-letter R8 names
    short_segments = sum(
        1 for cls in classes if any(len(part) <= 2 for part in cls.split(".")[-2:])
    )
    obfuscated = short_segments >= max(1, len(classes) // 2)
    summary = f"{classes[0]} ({files[0]})"
    return [
        DetectorHit(
            matched_value=summary,
            metadata={
                "frame_count": len(frames),
                "sample_files": files[:5],
                "likely_obfuscated": obfuscated,
            },
        )
    ]


class SequentialIdTracker:
    """Detects incrementing/predictable numeric IDs across sequential log entries."""

    def __init__(self) -> None:
        self._last_seen: dict[str, list[int]] = {}

    def check(self, entry: LogEntry, rule: Rule) -> list[DetectorHit]:
        hits: list[DetectorHit] = []
        for m in _SEQ_ID_RE.finditer(entry.message):
            key = m.group(1).lower()
            val = int(m.group(2))
            history = self._last_seen.setdefault(key, [])
            if history and 1 <= (val - history[-1]) <= 5:
                hits.append(
                    DetectorHit(
                        matched_value=f"{key}={val}",
                        metadata={"previous_id": history[-1], "current_id": val},
                        confidence_delta=10,
                    )
                )
            history.append(val)
            if len(history) > 10:
                history.pop(0)
        return hits


def build_detector_registry() -> dict[str, Callable[[LogEntry, Rule], list[DetectorHit]]]:
    """Create a fresh detector registry (isolated per engine instance for stateful detectors)."""
    seq_tracker = SequentialIdTracker()
    return {
        "jwt_inspector": detect_jwt_inspector,
        "basic_auth_decoder": detect_basic_auth,
        "url_classifier": detect_cleartext_or_internal_url,
        "high_entropy_secret": detect_high_entropy_secret,
        "credit_card_luhn": detect_credit_card_luhn,
        "stack_trace_analyzer": detect_stack_trace_package,
        "sequential_id": seq_tracker.check,
    }
