"""Allowlist and finding suppression engine."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from logviper.models import LogEntry


class AllowlistRule(BaseModel):
    """Single suppression entry loaded from allowlist.yaml."""

    rule_ids: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    packages: list[str] = Field(default_factory=list)
    regex: str | None = None
    hashes: list[str] = Field(default_factory=list)
    reason: str = ""


class Allowlist:
    """Evaluates whether a candidate match should be suppressed."""

    def __init__(self, entries: list[AllowlistRule] | None = None) -> None:
        self.entries: list[AllowlistRule] = entries or []
        self._compiled_regexes: list[re.Pattern[str] | None] = [
            re.compile(item.regex) if item.regex else None for item in self.entries
        ]

    @classmethod
    def from_yaml(cls, path: str | Path) -> Allowlist:
        """Load allowlist rules from a YAML file."""
        file_path = Path(path)
        if not file_path.is_file():
            raise FileNotFoundError(f"Allowlist file not found: {file_path}")
        raw = yaml.safe_load(file_path.read_text(encoding="utf-8", errors="replace"))
        if raw is None:
            return cls([])
        if isinstance(raw, dict):
            raw_list = raw.get("suppressions") or raw.get("allowlist") or []
        elif isinstance(raw, list):
            raw_list = raw
        else:
            raise ValueError(f"Allowlist YAML must be a list or mapping: {file_path}")

        parsed: list[AllowlistRule] = [
            AllowlistRule.model_validate(item) for item in raw_list if isinstance(item, dict)
        ]
        return cls(parsed)

    def is_suppressed(
        self,
        rule_id: str,
        entry: LogEntry,
        matched_value: str,
        matched_hash: str,
    ) -> tuple[bool, str]:
        """Return (suppressed, reason) if any allowlist rule matches."""
        for rule, compiled_re in zip(self.entries, self._compiled_regexes):
            if rule.rule_ids and not any(
                fnmatch.fnmatchcase(rule_id, pat) for pat in rule.rule_ids
            ):
                continue
            if rule.tags and not any(
                fnmatch.fnmatchcase(entry.tag, pat) for pat in rule.tags
            ):
                continue
            if rule.packages:
                pkg = entry.package or ""
                if not any(fnmatch.fnmatchcase(pkg, pat) for pat in rule.packages):
                    continue
            if rule.hashes and matched_hash not in rule.hashes:
                continue
            if compiled_re is not None:
                if not (
                    compiled_re.search(matched_value)
                    or compiled_re.search(entry.message)
                ):
                    continue
            return True, rule.reason or "Matched allowlist suppression"
        return False, ""


def load_default_allowlist(path: str | Path | None = None) -> Allowlist:
    """Load explicit allowlist or built-in rules/allowlist.yaml if present."""
    if path is not None:
        return Allowlist.from_yaml(path)
    builtin = Path(__file__).resolve().parent.parent / "rules" / "allowlist.yaml"
    if builtin.is_file():
        return Allowlist.from_yaml(builtin)
    return Allowlist([])
