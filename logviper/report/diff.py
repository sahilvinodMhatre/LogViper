"""Report comparison (diff) mode for retest and closure verification."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class DiffResult:
    """Comparison summary between a baseline and retest JSON report."""

    old_report: str
    new_report: str
    new_findings: list[dict[str, Any]] = field(default_factory=list)
    fixed_findings: list[dict[str, Any]] = field(default_factory=list)
    unchanged_findings: list[dict[str, Any]] = field(default_factory=list)


def _finding_key(item: dict[str, Any]) -> tuple[str, str]:
    rule_id = str(item.get("rule_id") or "")
    val_hash = str(item.get("matched_value_hash") or item.get("title") or "")
    return (rule_id, val_hash)


def _load_findings(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise FileNotFoundError(f"Report JSON file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError(f"Invalid LogViper JSON report format: {path}")
    return [item for item in data["findings"] if isinstance(item, dict)]


def diff_reports(old_path: str | Path, new_path: str | Path) -> DiffResult:
    """Compare two LogViper JSON reports and classify new, fixed, and unchanged findings."""
    old_p = Path(old_path)
    new_p = Path(new_path)
    old_list = _load_findings(old_p)
    new_list = _load_findings(new_p)

    old_map = {_finding_key(item): item for item in old_list}
    new_map = {_finding_key(item): item for item in new_list}

    new_items = [new_map[k] for k in new_map if k not in old_map]
    fixed_items = [old_map[k] for k in old_map if k not in new_map]
    unchanged_items = [new_map[k] for k in new_map if k in old_map]

    return DiffResult(
        old_report=str(old_p),
        new_report=str(new_p),
        new_findings=new_items,
        fixed_findings=fixed_items,
        unchanged_findings=unchanged_items,
    )
