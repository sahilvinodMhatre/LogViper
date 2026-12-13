"""Unit tests for recursive Base64/Hex decoding, detectors, and 136-rule coverage."""

from __future__ import annotations

import base64

from logviper.config import LogViperConfig
from logviper.engine.matcher import RuleEngine
from logviper.engine.rule_loader import load_rules
from logviper.enrich.decoder import decode_basic_auth, decode_recursive
from logviper.models import LogEntry, LogLevel


def test_recursive_base64_and_hex_decoder() -> None:
    inner = "password=NestedSecretValue99"
    b64_once = base64.b64encode(inner.encode("utf-8")).decode("ascii")
    b64_twice = base64.b64encode(b64_once.encode("ascii")).decode("ascii")

    decoded = decode_recursive(f"payload={b64_twice}", max_depth=2)
    assert any(p.depth == 2 and p.decoded_text == inner for p in decoded)

    hex_str = inner.encode("utf-8").hex()
    decoded_hex = decode_recursive(f"hex={hex_str}", max_depth=2)
    assert any(p.encoding == "hex" and p.decoded_text == inner for p in decoded_hex)

    basic = decode_basic_auth(base64.b64encode(b"alice:wonderland").decode("ascii"))
    assert basic == ("alice", "wonderland")


def test_engine_detects_secrets_inside_base64_and_hex() -> None:
    inner = "password=DecodedPassword77"
    b64_payload = base64.b64encode(inner.encode("utf-8")).decode("ascii")

    cfg = LogViperConfig(context_lines=0)
    engine = RuleEngine.from_config(cfg)
    entry = LogEntry(line_no=1, level=LogLevel.DEBUG, tag="Auth", message=f"blob={b64_payload}")
    findings = list(engine.scan([entry]))

    pwd_hits = [f for f in findings if f.rule_id == "LH-AUTH-001"]
    assert len(pwd_hits) == 1
    assert pwd_hits[0].matched_value == "DecodedPassword77"
    assert pwd_hits[0].metadata["decoded_from"]["encoding"] == "base64"
    assert pwd_hits[0].metadata["decoded_from"]["depth"] == 1


def test_all_ten_categories_detect_and_count_exceeds_120() -> None:
    rules = load_rules()
    assert len(rules) >= 120

    cfg = LogViperConfig(context_lines=0)
    engine = RuleEngine.from_config(cfg)

    entries = [
        # 5.1 Auth
        LogEntry(line_no=1, level=LogLevel.DEBUG, tag="Auth", message="Authorization: Basic YWxpY2U6c2VjcmV0"),
        # 5.2 PII (Luhn-valid synthetic Visa 4111...)
        LogEntry(line_no=2, level=LogLevel.INFO, tag="Pay", message="card=4111111111111111"),
        # 5.3 Crypto (AWS synthetic AKIA + PEM)
        LogEntry(line_no=3, level=LogLevel.DEBUG, tag="Cloud", message="key=AKIA1234567890ABCDEF"),
        # 5.4 Network
        LogEntry(line_no=4, level=LogLevel.DEBUG, tag="OkHttp", message="--> GET http://192.168.1.50:8080/api"),
        # 5.5 Internals
        LogEntry(line_no=5, level=LogLevel.WARN, tag="Sec", message="RootBeer: isRooted=true /system/xbin/su"),
        # 5.6 IPC
        LogEntry(line_no=6, level=LogLevel.WARN, tag="ActivityManager", message="Permission Denial: opening provider content://com.app.db/users"),
        # 5.7 Crash
        LogEntry(line_no=7, level=LogLevel.ERROR, tag="AndroidRuntime", message="FATAL EXCEPTION: main"),
        # 5.8 SDK
        LogEntry(line_no=8, level=LogLevel.DEBUG, tag="FCM", message="fcm_token=cXaBcDeFgHiJkLmNoPqR:APA91bFakeTokenStringForTesting1234567890"),
        # 5.9 Business logic (sequential order IDs)
        LogEntry(line_no=9, level=LogLevel.INFO, tag="Orders", message="order_id=100450"),
        LogEntry(line_no=10, level=LogLevel.INFO, tag="Orders", message="order_id=100451"),
        # 5.10 System
        LogEntry(line_no=11, level=LogLevel.WARN, tag="StrictMode", message="StrictMode policy violation: CleartextNetworkViolation"),
    ]

    findings = list(engine.scan(entries))
    categories_hit = {f.category for f in findings}
    expected_categories = {
        "authentication",
        "pii",
        "crypto",
        "network",
        "internals",
        "ipc",
        "crash",
        "sdk",
        "business_logic",
        "system",
    }
    assert expected_categories.issubset(categories_hit)

    # Verify card brand and basic auth metadata
    card_hits = [f for f in findings if f.rule_id == "LH-PII-006"]
    assert card_hits and card_hits[0].metadata["card_brand"] == "Visa"
    basic_hits = [f for f in findings if f.rule_id == "LH-AUTH-006"]
    assert basic_hits and basic_hits[0].metadata["basic_auth_username"] == "alice"

    # Verify false-positive resilience on version strings, UUIDs, and non-Luhn numbers
    fp_entries = [
        LogEntry(line_no=20, level=LogLevel.INFO, tag="App", message="version=192.168.1.1? no, app_version=10.2.3.4"),
        LogEntry(line_no=21, level=LogLevel.INFO, tag="Pay", message="not_a_card=4111111111111112"),
        LogEntry(line_no=22, level=LogLevel.INFO, tag="Net", message="request_id=550e8400-e29b-41d4-a716-446655440000"),
    ]
    fp_hits = list(engine.scan(fp_entries))
    assert not any(f.rule_id == "LH-PII-006" for f in fp_hits)
    assert not any(f.rule_id == "LH-CRYPTO-016" for f in fp_hits)
