"""YAML rule loading, flag compilation, and rule linting (including ReDoS checks)."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import yaml
from pydantic import ValidationError

from logviper.models import Rule

BUILTIN_RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

_FLAG_MAP: dict[str, int] = {
    "ignorecase": re.IGNORECASE,
    "i": re.IGNORECASE,
    "multiline": re.MULTILINE,
    "m": re.MULTILINE,
    "dotall": re.DOTALL,
    "s": re.DOTALL,
    "ascii": re.ASCII,
    "a": re.ASCII,
}

# Static ReDoS heuristics: nested quantifiers or quantified alternation over overlapping tokens
_NESTED_QUANTIFIER_RE = re.compile(
    r"(?<!\\)\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]"
)
_QUANTIFIED_WILDCARD_DUP_RE = re.compile(r"\.\*\.\*")
_REDOS_PROBES: tuple[str, ...] = (
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!",
    "password=" + ("a" * 28) + "!",
    "0123456789012345678901234567!",
    "user_" + ("ab" * 16) + "_!",
)


@dataclass(slots=True)
class LintIssue:
    """Single validation or security-lint issue discovered in a rule file."""

    file_path: str
    rule_id: str | None
    level: str  # error | warning
    message: str


@dataclass(slots=True)
class RuleLintResult:
    """Summary of rule linting across one or more YAML files."""

    total_files: int = 0
    total_rules: int = 0
    issues: list[LintIssue] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.issues if item.level == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.issues if item.level == "warning")

    @property
    def is_clean(self) -> bool:
        return self.error_count == 0


def compile_regex_flags(flags: Iterable[str]) -> int:
    """Convert rule YAML flag names into `re` bitmask flags."""
    bitmask = 0
    for name in flags:
        key = name.strip().lower()
        if key not in _FLAG_MAP:
            raise ValueError(f"Unsupported regex flag: {name!r}")
        bitmask |= _FLAG_MAP[key]
    return bitmask


def check_pattern_redos(pattern: str, flags: int = 0) -> str | None:
    """Return a warning/error description if `pattern` looks susceptible to ReDoS."""
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return f"Potential ReDoS nested quantifier detected in pattern: {pattern!r}"
    if _QUANTIFIED_WILDCARD_DUP_RE.search(pattern):
        return f"Ambiguous repeated '.*.*' wildcard detected in pattern: {pattern!r}"

    compiled = re.compile(pattern, flags)
    for probe in _REDOS_PROBES:
        start = time.perf_counter()
        compiled.search(probe)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if elapsed_ms > 25.0:
            return f"Slow regex probe ({elapsed_ms:.1f} ms) on pathological input for {pattern!r}"
    return None


def _discover_rule_files(rules_dirs: list[Path]) -> list[Path]:
    files: list[Path] = []
    for directory in rules_dirs:
        if not directory.is_dir():
            continue
        for candidate in sorted(directory.glob("*.y*ml")):
            if candidate.name.lower() == "allowlist.yaml":
                continue
            if candidate.is_file():
                files.append(candidate)
    return files


def _extract_raw_rules(data: object, file_path: Path) -> list[dict[str, object]]:
    if data is None:
        return []
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict) and isinstance(data.get("rules"), list):
        return [item for item in data["rules"] if isinstance(item, dict)]
    raise ValueError(f"Rule file must contain a YAML list or {{rules: [...]}}: {file_path}")


def load_rules(
    extra_dirs: list[str | Path] | None = None,
    *,
    include_builtin: bool = True,
    only_categories: list[str] | None = None,
    exclude_categories: list[str] | None = None,
    include_disabled: bool = False,
) -> list[Rule]:
    """Load and validate rules from built-in and custom YAML directories."""
    dirs: list[Path] = []
    if include_builtin and BUILTIN_RULES_DIR.is_dir():
        dirs.append(BUILTIN_RULES_DIR)
    if extra_dirs:
        dirs.extend(Path(d) for d in extra_dirs)

    only_set = {c.strip().lower() for c in (only_categories or []) if c.strip()}
    exclude_set = {c.strip().lower() for c in (exclude_categories or []) if c.strip()}

    loaded_rules: list[Rule] = []
    seen_ids: set[str] = set()

    for file_path in _discover_rule_files(dirs):
        text = file_path.read_text(encoding="utf-8", errors="replace")
        raw_yaml = yaml.safe_load(text)
        raw_items = _extract_raw_rules(raw_yaml, file_path)
        for item in raw_items:
            rule = Rule.model_validate(item)
            if rule.id in seen_ids:
                raise ValueError(f"Duplicate rule ID {rule.id!r} found in {file_path}")
            seen_ids.add(rule.id)

            if not include_disabled and not rule.enabled:
                continue
            cat = rule.category.lower()
            if only_set and cat not in only_set and not any(cat.startswith(o) for o in only_set):
                continue
            if exclude_set and (cat in exclude_set or any(cat.startswith(e) for e in exclude_set)):
                continue

            loaded_rules.append(rule)

    return loaded_rules


def lint_rules(
    extra_dirs: list[str | Path] | None = None,
    *,
    include_builtin: bool = True,
) -> RuleLintResult:
    """Validate all YAML rule files for schema, regex validity, capture groups, and ReDoS."""
    dirs: list[Path] = []
    if include_builtin and BUILTIN_RULES_DIR.is_dir():
        dirs.append(BUILTIN_RULES_DIR)
    if extra_dirs:
        dirs.extend(Path(d) for d in extra_dirs)

    result = RuleLintResult()
    seen_ids: dict[str, Path] = {}

    for file_path in _discover_rule_files(dirs):
        result.total_files += 1
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
            raw_yaml = yaml.safe_load(text)
            raw_items = _extract_raw_rules(raw_yaml, file_path)
        except Exception as exc:
            result.issues.append(LintIssue(str(file_path), None, "error", f"YAML parse error: {exc}"))
            continue

        for item in raw_items:
            raw_id = str(item.get("id")) if isinstance(item, dict) and "id" in item else None
            try:
                rule = Rule.model_validate(item)
            except ValidationError as exc:
                result.issues.append(
                    LintIssue(str(file_path), raw_id, "error", f"Schema validation failed: {exc}")
                )
                continue

            result.total_rules += 1
            if rule.id in seen_ids:
                result.issues.append(
                    LintIssue(
                        str(file_path),
                        rule.id,
                        "error",
                        f"Duplicate rule ID (already defined in {seen_ids[rule.id]})",
                    )
                )
            else:
                seen_ids[rule.id] = file_path

            _lint_rule_match(rule, file_path, result)

    return result


def _lint_rule_match(rule: Rule, file_path: Path, result: RuleLintResult) -> None:
    try:
        flags = compile_regex_flags(rule.match.flags)
    except ValueError as exc:
        result.issues.append(LintIssue(str(file_path), rule.id, "error", str(exc)))
        return

    mtype = rule.match.type
    patterns_to_check: list[str] = []

    if mtype == "regex":
        if not rule.match.pattern:
            result.issues.append(
                LintIssue(str(file_path), rule.id, "error", "regex rule requires 'match.pattern'")
            )
            return
        patterns_to_check.append(rule.match.pattern)
    elif mtype == "multi":
        if not rule.match.patterns and not rule.match.keywords:
            result.issues.append(
                LintIssue(
                    str(file_path),
                    rule.id,
                    "error",
                    "multi rule requires 'match.patterns' or 'match.keywords'",
                )
            )
            return
        patterns_to_check.extend(rule.match.patterns)
    elif mtype == "keyword":
        if not rule.match.keywords:
            result.issues.append(
                LintIssue(str(file_path), rule.id, "error", "keyword rule requires 'match.keywords'")
            )
            return
    elif mtype == "json_path":
        if not rule.match.json_keys:
            result.issues.append(
                LintIssue(
                    str(file_path),
                    rule.id,
                    "error",
                    "json_path rule requires 'match.json_keys'",
                )
            )
            return
    elif mtype == "detector":
        if not rule.match.detector:
            result.issues.append(
                LintIssue(
                    str(file_path),
                    rule.id,
                    "error",
                    "detector rule requires 'match.detector'",
                )
            )
            return

    for idx, pat in enumerate(patterns_to_check):
        try:
            compiled = re.compile(pat, flags)
        except re.error as exc:
            result.issues.append(
                LintIssue(str(file_path), rule.id, "error", f"Invalid regex {pat!r}: {exc}")
            )
            continue

        if idx == 0 and mtype == "regex" and rule.match.capture_group > compiled.groups:
            result.issues.append(
                LintIssue(
                    str(file_path),
                    rule.id,
                    "error",
                    f"capture_group={rule.match.capture_group} exceeds regex group count ({compiled.groups})",
                )
            )

        redos_msg = check_pattern_redos(pat, flags)
        if redos_msg:
            result.issues.append(LintIssue(str(file_path), rule.id, "error", redos_msg))


def generate_rule_skeleton(rule_id: str) -> str:
    """Return a ready-to-edit YAML rule template for `logviper rules new`."""
    return f"""- id: {rule_id}
  title: Custom security finding title
  category: custom
  severity: medium
  confidence: 75
  cwe: [CWE-532]
  masvs: [MASVS-STORAGE-2]
  mastg_ref: [MASTG-TEST-0006]
  match:
    type: regex
    pattern: '(?i)\\bcustom_secret\\s*[:=]\\s*([^\\s,;"'']+)'
    capture_group: 1
    keywords: [custom_secret]
  where:
    levels: [V, D, I, W, E, F]
    tags_exclude: []
    min_length: 4
  validators: [not_placeholder, not_masked]
  context_lines: 3
  mask:
    keep_prefix: 2
    keep_suffix: 2
  description: Describe what sensitive information this rule detects in logcat output.
  impact: Explain the security impact if an attacker or local app reads this log entry.
  remediation: Remove sensitive logging in release builds via ProGuard/R8 or Timber release trees.
  attack_scenario: Local malware with logcat access or USB debugging via adb bugreport.
  references:
    - https://mas.owasp.org/MASTG/
  tags: [custom]
"""
