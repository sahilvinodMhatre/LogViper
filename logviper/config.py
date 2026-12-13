"""Configuration management for LogViper."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

from logviper.models import Severity


class ReportBranding(BaseModel):
    """Engagement and client metadata rendered into reports."""

    client_name: str = "Client Assessment"
    engagement_name: str = "Android Mobile Security Assessment"
    tester_name: str = "Security Assessor"
    assessment_date: str | None = None
    tool_name: str = "LogViper"


class DetectionThresholds(BaseModel):
    """Configurable numeric thresholds for detectors and anomaly scoring."""

    entropy_min_length: int = Field(default=16, ge=4)
    entropy_threshold: float = Field(default=3.8, ge=0.0, le=8.0)
    burst_window_seconds: int = Field(default=5, ge=1)
    burst_min_lines: int = Field(default=200, ge=10)
    max_decode_depth: int = Field(default=2, ge=0, le=5)


class LogViperConfig(BaseModel):
    """Top-level configuration schema for LogViper."""

    max_line_bytes: int = Field(default=65536, ge=256, description="Max bytes analyzed per log line.")
    context_lines: int = Field(default=3, ge=0, le=50, description="Context lines before and after a finding.")
    min_severity: Severity = Field(default=Severity.LOW)
    only_categories: list[str] = Field(default_factory=list)
    exclude_categories: list[str] = Field(default_factory=list)
    default_year: int | None = Field(default=None, ge=2000, le=2100)
    country_packs: list[str] = Field(default_factory=lambda: ["global", "in", "us", "eu"])
    attack_vector: Literal["physical", "local-malware", "bugreport", "mdm"] = "physical"
    adb_path: str | None = None
    unmask: bool = True
    evidence_file: str = "evidence_raw.jsonl"
    output_dir: str = "./report"
    output_formats: list[str] = Field(default_factory=lambda: ["console", "html", "json"])
    rules_dirs: list[str] = Field(default_factory=list)
    plugins_dirs: list[str] = Field(default_factory=list)
    allowlist_path: str | None = None
    sessions_dir: str = ".logviper_sessions"
    workers: int = Field(default=1, ge=1, le=64)
    include_all_processes: bool = False
    branding: ReportBranding = Field(default_factory=ReportBranding)
    thresholds: DetectionThresholds = Field(default_factory=DetectionThresholds)

    @field_validator("min_severity", mode="before")
    @classmethod
    def _coerce_min_severity(cls, value: Any) -> Severity:
        return Severity.parse(value)

    @field_validator("only_categories", "exclude_categories", "country_packs", "output_formats", mode="before")
    @classmethod
    def _coerce_str_list(cls, value: Any) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return [str(item).strip() for item in value if str(item).strip()]


def _default_config_candidates() -> list[Path]:
    """Return ordered candidate locations for logviper.yaml."""
    return [
        Path.cwd() / "logviper.yaml",
        Path.home() / ".config" / "logviper" / "logviper.yaml",
    ]


def load_config(
    config_path: str | Path | None = None,
    overrides: dict[str, Any] | None = None,
) -> LogViperConfig:
    """Load LogViper configuration from YAML and apply optional CLI overrides.

    Args:
        config_path: Explicit YAML config path. When omitted, standard candidate
            paths are checked before falling back to defaults.
        overrides: Key-value overrides (typically from CLI flags) merged on top
            of the loaded configuration. None values are ignored.

    Returns:
        Validated LogViperConfig instance.

    Raises:
        FileNotFoundError: If an explicit config_path does not exist.
        ValueError: If the YAML file is malformed or fails schema validation.
    """
    raw_data: dict[str, Any] = {}
    chosen_path: Path | None = None

    if config_path is not None:
        chosen_path = Path(config_path)
        if not chosen_path.is_file():
            raise FileNotFoundError(f"Configuration file not found: {chosen_path}")
    else:
        for candidate in _default_config_candidates():
            if candidate.is_file():
                chosen_path = candidate
                break

    if chosen_path is not None:
        text = chosen_path.read_text(encoding="utf-8", errors="replace")
        loaded = yaml.safe_load(text)
        if loaded is not None:
            if not isinstance(loaded, dict):
                raise ValueError(f"Configuration file must be a YAML mapping: {chosen_path}")
            raw_data.update(loaded)

    if overrides:
        for key, value in overrides.items():
            if value is not None:
                raw_data[key] = value

    return LogViperConfig.model_validate(raw_data)
