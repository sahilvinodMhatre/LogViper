"""Unit tests for LogViper configuration loader."""

from __future__ import annotations

from pathlib import Path

import pytest

from logviper.config import LogViperConfig, load_config
from logviper.models import Severity


def test_default_config_values() -> None:
    cfg = LogViperConfig()
    assert cfg.max_line_bytes == 65536
    assert cfg.context_lines == 3
    assert cfg.min_severity == Severity.LOW
    assert cfg.unmask is True
    assert cfg.thresholds.max_decode_depth == 2


def test_load_config_from_yaml_and_overrides(tmp_path: Path) -> None:
    cfg_file = tmp_path / "custom.yaml"
    cfg_file.write_text(
        """
max_line_bytes: 16384
min_severity: high
only_categories: auth, crypto
attack_vector: bugreport
branding:
  client_name: "Acme Bank"
  tester_name: "Alice"
""",
        encoding="utf-8",
    )

    cfg = load_config(
        cfg_file,
        overrides={"min_severity": "medium", "context_lines": 5, "unmask": None},
    )
    assert cfg.max_line_bytes == 16384
    assert cfg.min_severity == Severity.MEDIUM
    assert cfg.only_categories == ["auth", "crypto"]
    assert cfg.attack_vector == "bugreport"
    assert cfg.context_lines == 5
    assert cfg.unmask is True
    assert cfg.branding.client_name == "Acme Bank"


def test_load_config_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "does_not_exist.yaml")


def test_load_config_non_mapping_raises(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.yaml"
    bad_file.write_text("- item1\n- item2\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(bad_file)
