"""Unit tests for LogViper Pydantic data models."""

from __future__ import annotations

from datetime import datetime

import pytest
from pydantic import ValidationError

from logviper.models import (
    EvidenceContext,
    Finding,
    LogEntry,
    LogFormat,
    LogLevel,
    Rule,
    RuleMask,
    RuleMatch,
    RuleWhere,
    Severity,
)


def test_log_level_normalization() -> None:
    assert LogLevel.normalize("v") == LogLevel.VERBOSE
    assert LogLevel.normalize("D") == LogLevel.DEBUG
    assert LogLevel.normalize("I") == LogLevel.INFO
    assert LogLevel.normalize("W") == LogLevel.WARN
    assert LogLevel.normalize("E") == LogLevel.ERROR
    assert LogLevel.normalize("F") == LogLevel.FATAL
    assert LogLevel.normalize("A") == LogLevel.FATAL
    assert LogLevel.normalize("S") == LogLevel.VERBOSE
    assert LogLevel.normalize("Z") is None
    assert LogLevel.normalize(None) is None


def test_severity_ranking_and_parsing() -> None:
    assert Severity.parse("HIGH") == Severity.HIGH
    assert Severity.parse("Critical") == Severity.CRITICAL
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank
    assert Severity.MEDIUM.rank > Severity.LOW.rank > Severity.INFO.rank
    assert Severity.HIGH.label == "High"


def test_log_entry_coerces_level() -> None:
    entry = LogEntry(
        line_no=1,
        source_file="sample.log",
        timestamp=datetime(2026, 12, 13, 14, 0, 0),
        pid=1234,
        tid=5678,
        level="A",
        tag="CrashMgr",
        message="Fatal error",
        raw_line="raw",
        log_format=LogFormat.THREADTIME,
    )
    assert entry.level == LogLevel.FATAL
    assert entry.buffer == "main"
    assert entry.is_continuation is False


def test_finding_and_evidence_context() -> None:
    entry = LogEntry(line_no=10, tag="Auth", message="password=secret", raw_line="raw")
    finding = Finding(
        id="F-001",
        rule_id="LH-AUTH-001",
        title="Plaintext password in log",
        category="authentication",
        severity="high",
        confidence=85,
        cwe=["CWE-532"],
        owasp_masvs=["MASVS-STORAGE-2"],
        matched_value_masked="s****",
        matched_value_hash="abc123",
        evidence_lines=[EvidenceContext(entry=entry)],
    )
    assert finding.severity == Severity.HIGH
    assert finding.occurrences == 1
    assert finding.evidence_lines[0].entry.line_no == 10


def test_rule_schema_validation() -> None:
    rule = Rule(
        id="LH-AUTH-001",
        title="Plaintext password in log",
        category="authentication",
        severity="high",
        confidence=80,
        cwe=["CWE-532", "CWE-312"],
        masvs=["MASVS-STORAGE-2"],
        match=RuleMatch(
            type="regex",
            pattern=r"(?i)password\s*=\s*(\S+)",
            capture_group=1,
            flags=["ignorecase"],
        ),
        where=RuleWhere(levels=["D", "I"], tags_exclude=["ExampleTag"], min_length=3),
        validators=["not_placeholder"],
        context_lines=3,
        mask=RuleMask(keep_prefix=1, keep_suffix=0),
    )
    assert rule.where.levels == [LogLevel.DEBUG, LogLevel.INFO]
    assert rule.severity == Severity.HIGH

    with pytest.raises(ValidationError):
        Rule(
            id="LH",
            title="Bad",
            category="auth",
            severity="high",
            confidence=150,
            match=RuleMatch(type="regex", pattern="x"),
        )
