"""Unit tests for Phase 4 validators and Shannon entropy engine."""

from __future__ import annotations

from logviper.engine.entropy import find_high_entropy_tokens, shannon_entropy
from logviper.engine.validators import (
    adjust_confidence,
    classify_ip,
    decode_jwt,
    detect_card_brand,
    is_valid_crypto_key_length,
    is_valid_iban,
    is_valid_luhn,
    is_valid_pan,
    is_valid_ssn,
    is_valid_verhoeff,
    not_uuid,
    not_version_string,
)
from logviper.models import LogEntry, LogLevel, Rule, RuleMatch


def test_luhn_and_card_brand() -> None:
    # Standard synthetic test card numbers (never real cards)
    assert is_valid_luhn("4111111111111111") is True
    assert is_valid_luhn("4111111111111112") is False
    assert is_valid_luhn("0000000000000000") is False
    assert detect_card_brand("4111111111111111") == "Visa"
    assert detect_card_brand("5500000000000004") == "Mastercard"


def test_verhoeff_aadhaar_validation() -> None:
    # Construct valid 12-digit Verhoeff number starting with 2..9:
    # Let's verify Verhoeff check digit for 23456789012 -> check digit computed with Verhoeff
    from logviper.engine.validators import _VERHOEFF_D, _VERHOEFF_INV, _VERHOEFF_P

    base = "23456789012"
    c = 0
    for i, ch in enumerate(reversed(base), start=1):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    valid_aadhaar = base + str(_VERHOEFF_INV[c])

    assert is_valid_verhoeff(valid_aadhaar) is True
    bad_aadhaar = base + str((int(valid_aadhaar[-1]) + 1) % 10)
    assert is_valid_verhoeff(bad_aadhaar) is False
    assert is_valid_verhoeff("012345678901") is False


def test_iban_ssn_pan_and_crypto_key_lengths() -> None:
    assert is_valid_iban("GB82WEST12345698765432") is True
    assert is_valid_iban("GB82WEST12345698765431") is False

    assert is_valid_ssn("111-22-3333") is True
    assert is_valid_ssn("000-12-3456") is False
    assert is_valid_ssn("666-12-3456") is False
    assert is_valid_ssn("123-45-6789") is False

    assert is_valid_pan("ABCDE1234F") is False  # 'D' not in [ABCFGHLJPT]
    assert is_valid_pan("ABCPD1234F") is True

    assert is_valid_crypto_key_length("00112233445566778899aabbccddeeff") is True  # 16 bytes hex
    assert is_valid_crypto_key_length("aGVsbG8=") is False  # 5 bytes


def test_jwt_decode_and_claims() -> None:
    import base64
    import json

    def b64u(obj: dict[str, object]) -> str:
        raw = json.dumps(obj).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    tok_none = f"{b64u({'alg': 'none', 'typ': 'JWT'})}.{b64u({'sub': '1', 'role': 'admin'})}."
    res = decode_jwt(tok_none)
    assert res.valid_structure is True
    assert res.alg_none is True
    assert res.never_expires is True
    assert "role" in res.sensitive_claims

    tok_exp = f"{b64u({'alg': 'HS256'})}.{b64u({'exp': 1000})}.sig"
    res2 = decode_jwt(tok_exp, now_ts=2000.0)
    assert res2.expired is True
    assert res2.weak_hs_hint is True


def test_entropy_uuid_version_and_ip_classification() -> None:
    assert shannon_entropy("aaaaaaaaaaaaaaaaaaaa") == 0.0
    hits = find_high_entropy_tokens("api_secret=9fK2mP7xQ4vL8nR1zB6wY3cD", min_length=16, threshold=3.5)
    assert len(hits) == 1

    # UUIDs and plain low-entropy strings must not trigger
    assert find_high_entropy_tokens("secret=550e8400-e29b-41d4-a716-446655440000") == []
    assert not_uuid("550e8400-e29b-41d4-a716-446655440000") is False
    assert not_version_string("1.2.3") is False
    assert classify_ip("192.168.1.10") == "private"
    assert classify_ip("127.0.0.1") == "loopback"
    assert classify_ip("8.8.8.8") == "public"


def test_confidence_adjustment() -> None:
    rule = Rule(
        id="LH-TEST-001",
        title="Test",
        category="network",
        severity="medium",
        confidence=75,
        match=RuleMatch(type="keyword", keywords=["http"]),
    )
    okhttp_entry = LogEntry(line_no=1, level=LogLevel.DEBUG, tag="OkHttp", message="http://dev.local")
    assert adjust_confidence(75, okhttp_entry, rule, "http://dev.local") == 80
