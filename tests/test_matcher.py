"""Unit tests for the RuleEngine, JSON/URL extraction, allowlist, and context windows."""

from __future__ import annotations

from logviper.config import LogViperConfig
from logviper.engine.matcher import (
    KeywordPrefilter,
    RuleEngine,
    extract_json_values,
    extract_url_query_params,
)
from logviper.models import LogEntry, LogLevel
from logviper.scoring.suppress import Allowlist, AllowlistRule


def test_extract_json_values_nested_and_escaped() -> None:
    msg = 'Request payload: {"user": "alice", "auth": {"password": "MySecretPassword!"}}'
    vals = extract_json_values(msg, {"password"})
    assert vals == [("auth.password", "MySecretPassword!")]

    escaped = 'Body: "{\\"password\\":\\"EscapedSecret99\\"}"'
    vals2 = extract_json_values(escaped, {"password"})
    assert any(v == "EscapedSecret99" for _, v in vals2)


def test_extract_url_query_params() -> None:
    msg = "Calling https://api.example.com/v1/login?user=bob&token=tok_abc12345"
    params = extract_url_query_params(msg)
    assert any(k == "token" and v == "tok_abc12345" for _, k, v in params)


def test_prefilter_matches_candidate_rules() -> None:
    pf = KeywordPrefilter({"password": {0, 2}, "eyj": {1}})
    hits = pf.match_rule_indices("sent password=123 with eyjabc")
    assert hits == {0, 1, 2}
    assert pf.match_rule_indices("harmless message") == set()


def test_engine_unmasked_by_default_and_mask_flag() -> None:
    entries = [
        LogEntry(line_no=1, level=LogLevel.INFO, tag="App", message="Starting login flow"),
        LogEntry(
            line_no=2,
            level=LogLevel.DEBUG,
            tag="AuthMgr",
            message='{"username":"alice","password":"CorrectHorseBattery99"}',
        ),
        LogEntry(line_no=3, level=LogLevel.INFO, tag="App", message="Login response received"),
    ]

    # Default config: unmask=True (findings NOT masked by default)
    cfg_default = LogViperConfig(context_lines=1)
    engine_unmasked = RuleEngine.from_config(cfg_default)
    findings = list(engine_unmasked.scan(entries))

    auth_hits = [f for f in findings if f.rule_id == "LH-AUTH-002"]
    assert len(auth_hits) == 1
    hit = auth_hits[0]
    assert hit.matched_value == "CorrectHorseBattery99"
    assert hit.matched_value_masked.startswith("C")
    assert "CorrectHorseBattery99" not in hit.matched_value_masked
    assert len(hit.matched_value_hash) == 64
    assert len(hit.evidence_lines[0].context_before) == 1
    assert len(hit.evidence_lines[0].context_after) == 1
    assert "CorrectHorseBattery99" in hit.evidence_lines[0].entry.message

    # Explicit mask mode (--mask -> unmask=False)
    cfg_masked = LogViperConfig(context_lines=1, unmask=False)
    engine_masked = RuleEngine.from_config(cfg_masked)
    masked_findings = [f for f in engine_masked.scan(entries) if f.rule_id == "LH-AUTH-002"]
    assert len(masked_findings) == 1
    mhit = masked_findings[0]
    assert mhit.matched_value == mhit.matched_value_masked
    assert "CorrectHorseBattery99" not in mhit.matched_value
    assert "CorrectHorseBattery99" not in mhit.evidence_lines[0].entry.message


def test_auth_and_pii_rules_detect_and_avoid_false_positives() -> None:
    cfg = LogViperConfig(context_lines=0)
    engine = RuleEngine.from_config(cfg)

    vuln_entries = [
        LogEntry(line_no=1, level=LogLevel.DEBUG, tag="Auth", message="password=SuperSecret123"),
        LogEntry(
            line_no=2,
            level=LogLevel.DEBUG,
            tag="Http",
            message="Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.sig123456",
        ),
        LogEntry(line_no=3, level=LogLevel.DEBUG, tag="Auth", message="otp=482910 mpin=7391"),
        LogEntry(line_no=4, level=LogLevel.INFO, tag="Profile", message="email=alice@example.org phone=+919876543210"),
        LogEntry(line_no=5, level=LogLevel.INFO, tag="KYC", message="pan=ABCDE1234F ifsc=HDFC0001234"),
        LogEntry(line_no=6, level=LogLevel.INFO, tag="Pay", message="upi=alice@okhdfcbank"),
    ]
    findings = list(engine.scan(vuln_entries))
    rule_ids = {f.rule_id for f in findings}
    assert "LH-AUTH-001" in rule_ids
    assert "LH-AUTH-004" in rule_ids
    assert "LH-AUTH-013" in rule_ids
    assert "LH-AUTH-014" in rule_ids
    assert "LH-PII-001" in rule_ids
    assert "LH-PII-002" in rule_ids
    assert "LH-PII-010" in rule_ids
    assert "LH-PII-012" in rule_ids
    assert "LH-PII-015" in rule_ids

    fp_entries = [
        LogEntry(line_no=10, level=LogLevel.DEBUG, tag="Auth", message="password=<password>"),
        LogEntry(line_no=11, level=LogLevel.DEBUG, tag="Auth", message="password=********"),
        LogEntry(line_no=12, level=LogLevel.DEBUG, tag="Auth", message='{"password":"null"}'),
        LogEntry(
            line_no=13,
            level=LogLevel.DEBUG,
            tag="Auth",
            message="session_id=550e8400-e29b-41d4-a716-446655440000",
        ),
        LogEntry(line_no=14, level=LogLevel.INFO, tag="ExampleTag", message="user=test@example.com"),
    ]
    fp_findings = list(engine.scan(fp_entries))
    assert fp_findings == []


def test_allowlist_suppression() -> None:
    allow = Allowlist(
        [
            AllowlistRule(rule_ids=["LH-AUTH-001"], tags=["NoisyDebug"], reason="Known mock tag"),
        ]
    )
    engine = RuleEngine.from_config(LogViperConfig())
    engine.allowlist = allow

    e1 = LogEntry(line_no=1, level=LogLevel.DEBUG, tag="NoisyDebug", message="password=RealLookingValue")
    e2 = LogEntry(line_no=2, level=LogLevel.DEBUG, tag="RealAuth", message="password=RealLookingValue")
    hits = list(engine.scan([e1, e2]))
    assert len(hits) == 1
    assert hits[0].affected_tags == ["RealAuth"]
