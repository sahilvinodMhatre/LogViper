"""Unit tests for YAML rule loader and ReDoS rule linter."""

from __future__ import annotations

from pathlib import Path

import yaml

from logviper.engine.rule_loader import (
    generate_rule_skeleton,
    lint_rules,
    load_rules,
)
from logviper.models import Rule


def test_builtin_rules_load_and_lint_cleanly() -> None:
    rules = load_rules()
    assert len(rules) >= 40

    categories = {r.category for r in rules}
    assert "authentication" in categories
    assert "pii" in categories

    lint_res = lint_rules()
    assert lint_res.total_rules >= 40
    assert lint_res.is_clean, f"Lint errors: {lint_res.issues}"


def test_category_filtering() -> None:
    auth_only = load_rules(only_categories=["authentication"])
    assert len(auth_only) >= 20
    assert all(r.category == "authentication" for r in auth_only)

    no_pii = load_rules(exclude_categories=["pii"])
    assert all(r.category != "pii" for r in no_pii)


def test_lint_catches_redos_bad_regex_and_duplicates(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad_rules.yaml"
    bad_yaml.write_text(
        """
- id: TEST-REDOS-001
  title: Catastrophic backtracking rule
  category: test
  severity: high
  match:
    type: regex
    pattern: '(a+)+b'
    capture_group: 1
- id: TEST-GROUP-002
  title: Invalid capture group
  category: test
  severity: low
  match:
    type: regex
    pattern: 'token=\\w+'
    capture_group: 2
- id: TEST-DUP-003
  title: First duplicate
  category: test
  severity: low
  match:
    type: keyword
    keywords: [foo]
- id: TEST-DUP-003
  title: Second duplicate
  category: test
  severity: low
  match:
    type: keyword
    keywords: [bar]
""",
        encoding="utf-8",
    )

    res = lint_rules(extra_dirs=[tmp_path], include_builtin=False)
    assert not res.is_clean
    assert res.error_count == 3
    msgs = " | ".join(issue.message for issue in res.issues)
    assert "ReDoS" in msgs
    assert "capture_group=2" in msgs
    assert "Duplicate rule ID" in msgs


def test_generate_rule_skeleton_is_valid_yaml() -> None:
    skel = generate_rule_skeleton("LH-CUSTOM-007")
    loaded = yaml.safe_load(skel)
    assert isinstance(loaded, list)
    rule = Rule.model_validate(loaded[0])
    assert rule.id == "LH-CUSTOM-007"
