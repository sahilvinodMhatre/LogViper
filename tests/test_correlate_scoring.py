"""Unit tests for Phase 5 flow tagging, timeline, sessions, chains, and scoring."""

from __future__ import annotations

from datetime import datetime, timedelta

from logviper.config import LogViperConfig
from logviper.correlate.chains import correlate_chains, evaluate_sequence_rules
from logviper.correlate.session import reconstruct_sessions
from logviper.correlate.timeline import TimelineBuilder
from logviper.enrich.flow_tagger import FlowTagger, infer_flow_from_text
from logviper.enrich.pid_map import PidPackageMapper
from logviper.models import (
    EvidenceContext,
    Finding,
    LogEntry,
    LogLevel,
    Rule,
    RuleMatch,
    Severity,
)
from logviper.scoring.cvss import build_cvss_vector, compute_cvss31_score, enrich_standards_and_cvss
from logviper.scoring.dedupe import deduplicate_findings
from logviper.scoring.severity import adjust_finding_severity


def test_flow_tagger_infers_and_scopes_by_source_and_pid() -> None:
    assert infer_flow_from_text("Displayed com.bank/.PaymentActivity: +120ms") == "payment"
    assert infer_flow_from_text("Displayed com.bank/.KycActivity") == "kyc"
    assert infer_flow_from_text("User clicked ForgotPassword") == "reset"

    tagger = FlowTagger()
    e1 = LogEntry(line_no=1, source_file="a.log", pid=100, tag="ActivityTaskManager", message="Displayed com.bank/.LoginActivity")
    e2 = LogEntry(line_no=2, source_file="a.log", pid=100, tag="Auth", message="Checking creds")
    e3 = LogEntry(line_no=1, source_file="b.log", pid=200, tag="ActivityTaskManager", message="Displayed com.bank/.PaymentActivity")

    assert tagger.observe(e1) == "login"
    assert tagger.observe(e2) == "login"
    assert tagger.observe(e3) == "payment"
    assert tagger.flow_at(2, 100, source_file="a.log") == "login"
    assert tagger.flow_at(1, 200, source_file="b.log") == "payment"


def test_timeline_bursts_and_noisy_leakers() -> None:
    tb = TimelineBuilder(burst_window_seconds=5, burst_min_lines=5)
    t0 = datetime(2026, 12, 13, 14, 0, 0)
    for i in range(1, 7):
        tb.observe(
            LogEntry(
                line_no=i,
                timestamp=t0 + timedelta(milliseconds=i * 100),
                level=LogLevel.DEBUG,
                tag="SpammyTag",
                message="https://api.example.com/ping" if i == 1 else f"debug {i}",
            ),
            flow="login",
        )
    assert len(tb.bursts) == 1
    assert tb.bursts[0].dominant_tag == "SpammyTag"
    assert any(ev.event_type == "network_call" for ev in tb.events)

    f = Finding(
        id="F1",
        rule_id="LH-AUTH-001",
        title="Password",
        category="authentication",
        severity=Severity.HIGH,
        confidence=85,
        occurrences=2,
        affected_tags=["SpammyTag"],
    )
    leakers = tb.build_noisy_leakers([f])
    assert leakers[0].tag == "SpammyTag"
    assert leakers[0].finding_hits == 2
    assert leakers[0].highest_severity == "high"


def test_session_reconstruction_and_deduplication() -> None:
    t0 = datetime(2026, 12, 13, 14, 0, 0)
    t1 = t0 + timedelta(seconds=45)
    e1 = LogEntry(line_no=10, timestamp=t0, pid=100, tag="Login", message="Bearer tok_abc123456789")
    e2 = LogEntry(line_no=25, timestamp=t1, pid=100, tag="OkHttp", message="Bearer tok_abc123456789")

    f1 = Finding(
        id="1",
        rule_id="LH-AUTH-005",
        title="Bearer",
        category="authentication",
        severity=Severity.HIGH,
        confidence=88,
        matched_value="tok_abc123456789",
        matched_value_masked="tok_****789",
        matched_value_hash="hash_tok",
        evidence_lines=[EvidenceContext(entry=e1)],
        first_seen=t0,
        last_seen=t0,
        affected_tags=["Login"],
        affected_pids=[100],
        flow_context="login",
        tags=["bearer", "token"],
    )
    f2 = f1.model_copy(
        update={
            "id": "2",
            "evidence_lines": [EvidenceContext(entry=e2)],
            "first_seen": t1,
            "last_seen": t1,
            "affected_tags": ["OkHttp"],
            "flow_context": "payment",
        }
    )

    deduped = deduplicate_findings([f1, f2])
    assert len(deduped) == 1
    assert deduped[0].occurrences == 2
    assert deduped[0].affected_tags == ["Login", "OkHttp"]
    assert deduped[0].metadata["line_numbers"] == [10, 25]

    sessions = reconstruct_sessions(deduped)
    assert len(sessions) == 1
    assert sessions[0].duration_seconds == 45.0
    assert sessions[0].occurrences == 2
    assert sessions[0].flows == ["login", "payment"]


def test_cvss31_exact_calculation_and_severity_adjustment() -> None:
    # Known reference CVSS 3.1 score: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H == 9.8
    assert compute_cvss31_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8

    finding = Finding(
        id="F1",
        rule_id="LH-AUTH-001",
        title="Password",
        category="authentication",
        severity=Severity.HIGH,
        confidence=90,
        occurrences=5,
        tags=["credentials"],
    )
    assert adjust_finding_severity(finding) == Severity.CRITICAL
    finding.severity = Severity.CRITICAL
    enrich_standards_and_cvss(finding, attack_vector="physical")
    assert finding.cvss_vector is not None and "AV:P" in finding.cvss_vector
    assert finding.cvss_score is not None and finding.cvss_score > 0.0
    assert finding.cwe and finding.owasp_masvs

    vec_malware, score_malware = build_cvss_vector(finding, attack_vector="local-malware")
    assert "AV:L" in vec_malware
    assert score_malware >= finding.cvss_score


def test_correlation_chains_and_sequence_rules() -> None:
    t0 = datetime(2026, 12, 13, 14, 10, 0)
    mapper = PidPackageMapper(target_package="com.bank.app")
    mapper.seed(100, "com.bank.app")
    mapper.seed(999, "com.other.evil")

    e_login = LogEntry(line_no=1, timestamp=t0, pid=100, tag="Auth", message="POST /auth/token login started")
    e_tok1 = LogEntry(line_no=2, timestamp=t0 + timedelta(seconds=1), pid=100, package="com.bank.app", tag="Auth", message="access_token=SecretTokenABC123")
    e_tok2 = LogEntry(line_no=3, timestamp=t0 + timedelta(seconds=3), pid=100, package="com.bank.app", tag="OkHttp", message="Authorization: Bearer SecretTokenABC123")
    e_otp = LogEntry(line_no=4, timestamp=t0 + timedelta(seconds=4), pid=100, package="com.bank.app", tag="OTP", message="otp=482910")
    e_verify = LogEntry(line_no=5, timestamp=t0 + timedelta(seconds=6), pid=100, package="com.bank.app", tag="Net", message="POST /otp/verify")
    e_pin = LogEntry(line_no=6, timestamp=t0 + timedelta(seconds=7), pid=100, tag="Pinning", message="Certificate pinning failure!")
    e_http = LogEntry(line_no=7, timestamp=t0 + timedelta(seconds=8), pid=100, tag="OkHttp", message="http://api.bank.com/fallback")
    e_key = LogEntry(line_no=8, timestamp=t0 + timedelta(seconds=9), pid=100, tag="Crypto", message="aes_key=00112233445566778899aabbccddeeff")
    e_pt = LogEntry(line_no=9, timestamp=t0 + timedelta(seconds=10), pid=100, tag="Crypto", message="Cipher doFinal plaintext=topsecret")
    e_cross = LogEntry(line_no=10, timestamp=t0 + timedelta(seconds=11), pid=999, package="com.other.evil", tag="Spy", message="Intercepted com.bank.app token=SecretTokenABC123")

    def mk(rid: str, cat: str, sev: Severity, entry: LogEntry, val: str, h: str) -> Finding:
        return Finding(
            id="X",
            rule_id=rid,
            title=rid,
            category=cat,
            severity=sev,
            confidence=85,
            matched_value=val,
            matched_value_masked="***",
            matched_value_hash=h,
            evidence_lines=[EvidenceContext(entry=entry)],
            affected_tags=[entry.tag],
            affected_pids=[entry.pid] if entry.pid else [],
            first_seen=entry.timestamp,
            last_seen=entry.timestamp,
        )

    raw_findings = [
        mk("LH-AUTH-011", "authentication", Severity.HIGH, e_tok1, "SecretTokenABC123", "hash_tok"),
        mk("LH-AUTH-005", "authentication", Severity.HIGH, e_tok2, "SecretTokenABC123", "hash_tok"),
        mk("LH-AUTH-013", "authentication", Severity.CRITICAL, e_otp, "482910", "hash_otp"),
        mk("LH-NET-007", "network", Severity.HIGH, e_pin, "Certificate pinning failure", "hash_pin"),
        mk("LH-NET-001", "network", Severity.MEDIUM, e_http, "http://api.bank.com/fallback", "hash_http"),
        mk("LH-CRYPTO-003", "crypto", Severity.CRITICAL, e_key, "00112233445566778899aabbccddeeff", "hash_key"),
        mk("LH-CRYPTO-005", "crypto", Severity.HIGH, e_pt, "topsecret", "hash_pt"),
        mk("LH-AUTH-005", "authentication", Severity.HIGH, e_cross, "SecretTokenABC123", "hash_tok"),
    ]
    chains = correlate_chains(
        raw_findings,
        entries=[e_login, e_verify],
        mapper=mapper,
        target_package="com.bank.app",
    )
    chain_ids = {c.rule_id for c in chains}
    assert {"LH-CHAIN-001", "LH-CHAIN-002", "LH-CHAIN-003", "LH-CHAIN-005", "LH-CHAIN-006", "LH-CHAIN-007"}.issubset(
        chain_ids
    )

    seq_rule = Rule(
        id="LH-SEQ-TEST",
        title="Custom sequence rule",
        category="authentication",
        severity="high",
        match=RuleMatch(
            type="sequence",
            sequence_steps=[
                {"pattern": "login started", "keywords": ["login"]},
                {"pattern": r"otp=\d+", "keywords": ["otp"]},
            ],
            within_seconds=30.0,
            within_lines=20,
        ),
    )
    seq_hits = evaluate_sequence_rules([seq_rule], [e_login, e_otp])
    assert len(seq_hits) == 1
    assert seq_hits[0].rule_id == "LH-SEQ-TEST"
