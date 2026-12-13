"""Data models for LogViper using Pydantic v2."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class LogLevel(str, Enum):
    """Standard Android logcat priority levels."""

    VERBOSE = "V"
    DEBUG = "D"
    INFO = "I"
    WARN = "W"
    ERROR = "E"
    FATAL = "F"

    @classmethod
    def normalize(cls, value: str | None) -> LogLevel | None:
        """Normalize raw priority character (including A/Assert and S/Silent) to LogLevel."""
        if not value:
            return None
        upper = value.strip().upper()
        if not upper:
            return None
        char = upper[0]
        if char == "A":
            return cls.FATAL
        if char == "S":
            return cls.VERBOSE
        try:
            return cls(char)
        except ValueError:
            return None


class LogFormat(str, Enum):
    """Supported Android logcat output formats."""

    THREADTIME = "threadtime"
    TIME = "time"
    BRIEF = "brief"
    LONG = "long"
    EPOCH = "epoch"
    PROCESS = "process"
    TAG = "tag"
    ANDROID_STUDIO = "android_studio"
    RAW = "raw"


class Severity(str, Enum):
    """Normalized security finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Numeric rank for ordering and threshold comparisons (higher = more severe)."""
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def label(self) -> str:
        """Title-case display label."""
        return self.value.capitalize()

    @classmethod
    def parse(cls, value: str | Severity) -> Severity:
        """Case-insensitive parser for severity values."""
        if isinstance(value, cls):
            return value
        normalized = str(value).strip().lower()
        return cls(normalized)


class LogEntry(BaseModel):
    """Single parsed Android logcat record."""

    model_config = ConfigDict(use_enum_values=False)

    line_no: int = Field(ge=1, description="1-based line number in the source stream or file.")
    source_file: str = Field(default="<stdin>", description="Source file path, device serial, or <stdin>.")
    timestamp: datetime | None = Field(default=None, description="Parsed timestamp, if available.")
    pid: int | None = Field(default=None, ge=0, description="Process ID.")
    tid: int | None = Field(default=None, ge=0, description="Thread ID.")
    level: LogLevel | None = Field(default=None, description="Log priority level (V/D/I/W/E/F).")
    tag: str = Field(default="", description="Log tag.")
    message: str = Field(default="", description="Log message payload.")
    raw_line: str = Field(default="", description="Original raw line(s) from the source.")
    buffer: str = Field(default="main", description="Logcat buffer name (main, system, crash, events, radio).")
    package: str | None = Field(default=None, description="Resolved Android package name for the PID.")
    is_continuation: bool = Field(
        default=False,
        description="True when this entry continues a prior log message.",
    )
    truncated: bool = Field(
        default=False,
        description="True when the raw line exceeded max_line_bytes and was truncated for analysis.",
    )
    log_format: LogFormat = Field(default=LogFormat.RAW, description="Format that parsed this entry.")

    @field_validator("level", mode="before")
    @classmethod
    def _coerce_level(cls, value: Any) -> LogLevel | None:
        if value is None or isinstance(value, LogLevel):
            return value
        return LogLevel.normalize(str(value))


class EvidenceContext(BaseModel):
    """Matched log entry reference accompanied by surrounding context lines."""

    entry: LogEntry
    context_before: list[LogEntry] = Field(default_factory=list)
    context_after: list[LogEntry] = Field(default_factory=list)


class FindingInstance(BaseModel):
    """Distinct matched instance/value sublisted under a parent Finding rule."""

    value: str = Field(default="", description="Matched value for this specific instance.")
    value_masked: str = Field(default="", description="Masked representation of this instance value.")
    value_hash: str = Field(default="", description="SHA-256 hex digest of the raw matched value.")
    occurrences: int = Field(default=1, ge=1, description="Number of times this exact value occurred.")
    first_seen: datetime | None = Field(default=None, description="Earliest timestamp for this instance.")
    last_seen: datetime | None = Field(default=None, description="Latest timestamp for this instance.")
    timestamps: list[datetime] = Field(
        default_factory=list,
        description="Chronological occurrence timestamps recorded for this instance.",
    )
    affected_tags: list[str] = Field(default_factory=list)
    affected_pids: list[int] = Field(default_factory=list)
    flow_contexts: list[str] = Field(default_factory=list)
    line_numbers: list[int] = Field(default_factory=list)
    evidence_lines: list[EvidenceContext] = Field(default_factory=list)


class Finding(BaseModel):
    """Security finding produced by the detection, validation, and scoring pipeline."""

    model_config = ConfigDict(use_enum_values=False)

    id: str = Field(description="Unique deterministic finding ID.")
    rule_id: str = Field(description="Rule or detector identifier.")
    title: str = Field(description="Short human-readable finding title.")
    category: str = Field(description="Detection category (e.g., authentication, pii, crypto).")
    severity: Severity = Field(description="Assigned severity level.")
    confidence: int = Field(ge=0, le=100, description="Confidence score from 0 to 100.")
    cvss_vector: str | None = Field(default=None, description="Suggested CVSS v3.1 vector string.")
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0, description="Suggested CVSS v3.1 base score.")
    cwe: list[str] = Field(default_factory=list, description="Applicable CWE identifiers.")
    owasp_masvs: list[str] = Field(default_factory=list, description="OWASP MASVS control IDs.")
    owasp_mastg_ref: list[str] = Field(default_factory=list, description="OWASP MASTG test references.")
    matched_value: str = Field(
        default="",
        description="Matched value (raw when unmasked by default; masked when --mask is enabled).",
    )
    matched_value_masked: str = Field(default="", description="Masked representation of the sensitive value.")
    matched_value_hash: str = Field(default="", description="SHA-256 hex digest of the raw matched value.")
    evidence_lines: list[EvidenceContext] = Field(
        default_factory=list,
        description="Matched LogEntry records with surrounding context lines.",
    )
    first_seen: datetime | None = Field(default=None, description="Earliest timestamp observed.")
    last_seen: datetime | None = Field(default=None, description="Latest timestamp observed.")
    occurrences: int = Field(default=1, ge=1, description="Number of deduplicated occurrences.")
    occurrence_timestamps: list[datetime] = Field(
        default_factory=list,
        description="Chronological timestamps across all occurrences of this finding.",
    )
    instances: list[FindingInstance] = Field(
        default_factory=list,
        description="Distinct sublisted instances grouped under this finding rule.",
    )
    affected_tags: list[str] = Field(default_factory=list, description="Distinct tags where this finding occurred.")
    affected_pids: list[int] = Field(default_factory=list, description="Distinct PIDs where this finding occurred.")
    flow_context: str | None = Field(default=None, description="Inferred application flow (e.g., login, payment).")
    description: str = Field(default="", description="Detailed technical description.")
    impact: str = Field(default="", description="Security and business impact.")
    remediation: str = Field(default="", description="Actionable remediation guidance.")
    attack_scenario: str = Field(default="", description="Realistic attack scenario for pentest reporting.")
    references: list[str] = Field(default_factory=list, description="External reference URLs or standards.")
    tags: list[str] = Field(default_factory=list, description="Classification tags.")
    false_positive_flag: bool = Field(default=False, description="True if suppressed or flagged as false positive.")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional structured metadata.")

    @field_validator("severity", mode="before")
    @classmethod
    def _coerce_severity(cls, value: Any) -> Severity:
        return Severity.parse(value)


class RuleMatch(BaseModel):
    """Matching specification for a YAML security rule."""

    type: Literal[
        "regex",
        "keyword",
        "multi",
        "detector",
        "json_path",
        "entropy",
        "sequence",
    ]
    pattern: str | None = None
    patterns: list[str] = Field(default_factory=list)
    keywords: list[str] = Field(default_factory=list)
    capture_group: int = Field(default=0, ge=0)
    flags: list[str] = Field(default_factory=list)
    detector: str | None = None
    json_keys: list[str] = Field(default_factory=list)
    entropy_threshold: float | None = Field(default=None, ge=0.0, le=8.0)
    sequence_steps: list[dict[str, Any]] = Field(default_factory=list)
    within_seconds: float | None = Field(default=None, gt=0)
    within_lines: int | None = Field(default=None, gt=0)


class RuleWhere(BaseModel):
    """Pre-match filters narrowing where a rule applies."""

    levels: list[LogLevel] = Field(default_factory=list)
    tags_include: list[str] = Field(default_factory=list)
    tags_exclude: list[str] = Field(default_factory=list)
    min_length: int | None = Field(default=None, ge=0)
    max_length: int | None = Field(default=None, ge=1)
    buffers: list[str] = Field(default_factory=list)
    packages_include: list[str] = Field(default_factory=list)
    packages_exclude: list[str] = Field(default_factory=list)

    @field_validator("levels", mode="before")
    @classmethod
    def _coerce_levels(cls, value: Any) -> list[LogLevel]:
        if not value:
            return []
        result: list[LogLevel] = []
        for item in value:
            lvl = item if isinstance(item, LogLevel) else LogLevel.normalize(str(item))
            if lvl is not None:
                result.append(lvl)
        return result


class RuleMask(BaseModel):
    """Masking policy for matched secret values."""

    keep_prefix: int = Field(default=2, ge=0)
    keep_suffix: int = Field(default=2, ge=0)
    mask_char: str = Field(default="*", min_length=1, max_length=1)
    full_mask: bool = Field(default=False)


class Rule(BaseModel):
    """YAML-defined security detection rule."""

    model_config = ConfigDict(use_enum_values=False)

    id: str = Field(min_length=3, description="Unique rule identifier (e.g., LH-AUTH-001).")
    title: str = Field(min_length=3)
    category: str = Field(min_length=2)
    severity: Severity
    confidence: int = Field(default=75, ge=0, le=100)
    cwe: list[str] = Field(default_factory=list)
    masvs: list[str] = Field(default_factory=list)
    mastg_ref: list[str] = Field(default_factory=list)
    match: RuleMatch
    where: RuleWhere = Field(default_factory=RuleWhere)
    validators: list[str] = Field(default_factory=list)
    context_lines: int | None = Field(default=None, ge=0, le=50)
    mask: RuleMask = Field(default_factory=RuleMask)
    description: str = Field(default="")
    impact: str = Field(default="")
    remediation: str = Field(default="")
    references: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    attack_scenario: str = Field(default="")
    enabled: bool = Field(default=True)

    @field_validator("severity", mode="before")
    @classmethod
    def _coerce_severity(cls, value: Any) -> Severity:
        return Severity.parse(value)
