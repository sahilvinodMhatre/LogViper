"""Configuration management for LogViper."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

from logviper.models import Severity


def default_config_dir(platform: str | None = None) -> Path:
    """Return the OS-standard fixed configuration directory for LogViper."""
    plat = platform or sys.platform
    if plat == "win32":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "LogViper"
    if plat == "darwin":
        return Path.home() / "Library" / "Application Support" / "LogViper"
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "logviper"


def default_data_dir(platform: str | None = None) -> Path:
    """Return the OS-standard fixed data directory for LogViper logs and reports."""
    plat = platform or sys.platform
    if plat == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "LogViper"
    if plat == "darwin":
        return Path.home() / "Library" / "Application Support" / "LogViper"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "logviper"


def default_reports_dir(platform: str | None = None) -> Path:
    """Return the fixed OS default directory for generated reports."""
    return default_data_dir(platform) / "reports"


def default_sessions_dir(platform: str | None = None) -> Path:
    """Return the fixed OS default directory for saved sessions and raw captured logs."""
    return default_data_dir(platform) / "sessions"


def default_cache_dir(platform: str | None = None) -> Path:
    """Return the fixed OS default directory for internal caches (e.g., app label cache)."""
    return default_data_dir(platform) / "cache"


def default_user_config_path(platform: str | None = None) -> Path:
    """Return the OS-standard user configuration file path."""
    return default_config_dir(platform) / "logviper.yaml"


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
    output_dir: str = Field(default_factory=lambda: str(default_reports_dir()))
    output_formats: list[str] = Field(default_factory=lambda: ["console", "html", "json"])
    rules_dirs: list[str] = Field(default_factory=list)
    plugins_dirs: list[str] = Field(default_factory=list)
    allowlist_path: str | None = None
    sessions_dir: str = Field(default_factory=lambda: str(default_sessions_dir()))
    workers: int = Field(default=1, ge=1, le=64)
    include_all_processes: bool = False
    branding: ReportBranding = Field(default_factory=ReportBranding)
    thresholds: DetectionThresholds = Field(default_factory=DetectionThresholds)

    @field_validator("output_dir", mode="before")
    @classmethod
    def _coerce_output_dir(cls, value: Any) -> str:
        if value is None or (isinstance(value, str) and not value.strip()):
            return str(default_reports_dir())
        return str(Path(str(value).strip()).expanduser())

    @field_validator("sessions_dir", mode="before")
    @classmethod
    def _coerce_sessions_dir(cls, value: Any) -> str:
        if value is None or (isinstance(value, str) and not value.strip()):
            return str(default_sessions_dir())
        return str(Path(str(value).strip()).expanduser())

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
    """Return ordered candidate locations for logviper.yaml (global first, CWD last)."""
    candidates: list[Path] = []
    legacy = Path.home() / ".config" / "logviper" / "logviper.yaml"
    user_cfg = default_user_config_path()
    if legacy != user_cfg:
        candidates.append(legacy)
    candidates.append(user_cfg)
    candidates.append(Path.cwd() / "logviper.yaml")
    return candidates


def has_user_paths_config(config_path: Path | None = None) -> bool:
    """Return True if the persistent user configuration file already exists."""
    target = config_path or default_user_config_path()
    return target.is_file()


def save_user_paths_config(
    output_dir: str | Path,
    sessions_dir: str | Path,
    config_path: Path | None = None,
) -> Path:
    """Persist user-chosen or default reports/sessions directories to the OS config file."""
    target = config_path or default_user_config_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    data: dict[str, Any] = {}
    if target.is_file():
        try:
            loaded = yaml.safe_load(target.read_text(encoding="utf-8", errors="replace"))
            if isinstance(loaded, dict):
                data.update(loaded)
        except Exception:
            pass
    data["output_dir"] = str(Path(output_dir).expanduser().resolve())
    data["sessions_dir"] = str(Path(sessions_dir).expanduser().resolve())
    target.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return target


def _load_yaml_mapping(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    loaded = yaml.safe_load(text)
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Configuration file must be a YAML mapping: {path}")
    return loaded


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

    if config_path is not None:
        chosen_path = Path(config_path)
        if not chosen_path.is_file():
            raise FileNotFoundError(f"Configuration file not found: {chosen_path}")
        raw_data.update(_load_yaml_mapping(chosen_path))
    else:
        seen_paths: set[Path] = set()
        for candidate in _default_config_candidates():
            if not candidate.is_file():
                continue
            resolved = candidate.resolve()
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            loaded = _load_yaml_mapping(candidate)
            for key, value in loaded.items():
                if key in ("output_dir", "sessions_dir") and value is None:
                    continue
                raw_data[key] = value

    if overrides:
        for key, value in overrides.items():
            if value is not None:
                raw_data[key] = value

    return LogViperConfig.model_validate(raw_data)
