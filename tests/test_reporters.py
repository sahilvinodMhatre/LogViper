"""Unit and integration tests for Phase 6 reporters, evidence store, diff, and redact."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from logviper.cli import create_console, main
from logviper.config import LogViperConfig
from logviper.evidence.store import write_raw_evidence_store
from logviper.parsing.parser import LogcatParser
from logviper.pipeline import AnalysisPipeline
from logviper.report.csv_out import write_csv_report
from logviper.report.diff import diff_reports
from logviper.report.html import write_html_report
from logviper.report.json_out import build_json_report_dict, write_json_report
from logviper.report.markdown import write_markdown_report
from logviper.report.redact import redact_log_file
from logviper.report.sarif import write_sarif_report


def _sample_result():
    lines = [
        "12-13 15:10:00.100  1000  1001 I ActivityTaskManager: Displayed com.demo/.LoginActivity: +50ms",
        '12-13 15:10:01.000  1000  1001 D AuthMgr : {"password":"<script>alert(1)</script>Secret9"}',
        "12-13 15:10:02.000  1000  1001 D OkHttp  : Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig999",
    ]
    entries = list(LogcatParser(source_file="sample.log", default_year=2026).parse_lines(lines))
    cfg = LogViperConfig(context_lines=1)
    result = AnalysisPipeline(config=cfg, target_package="com.demo").run(entries)
    return result, cfg


def test_json_csv_sarif_markdown_and_html_reporters(tmp_path: Path) -> None:
    result, cfg = _sample_result()

    # Deterministic JSON & report_hash
    d1 = build_json_report_dict(result, cfg, target_package="com.demo")
    d2 = build_json_report_dict(result, cfg, target_package="com.demo")
    assert d1["report_hash"] == d2["report_hash"]
    assert d1["masked"] is False
    assert len(d1["remediation_pack"]) >= 5

    json_path = write_json_report(result, cfg, tmp_path / "report.json", target_package="com.demo")
    loaded_json = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(loaded_json["findings"]) == len(result.findings)

    # CSV
    csv_path = write_csv_report(result, tmp_path / "report.csv")
    with csv_path.open("r", encoding="utf-8") as fh:
        rows = list(csv.reader(fh))
    assert rows[0][0] == "id"
    assert len(rows) == 1 + len(result.findings)

    # SARIF 2.1.0
    sarif_path = write_sarif_report(result, tmp_path / "report.sarif")
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "LogViper"
    assert len(sarif["runs"][0]["results"]) == len(result.findings)

    # Markdown
    md_path = write_markdown_report(result, cfg, tmp_path / "report.md", target_package="com.demo")
    md_text = md_path.read_text(encoding="utf-8")
    assert "## Executive Summary" in md_text
    assert "## Remediation Pack" in md_text
    assert "#### Steps to Reproduce" in md_text
    assert "-assumenosideeffects" in md_text

    # HTML (self-contained, dark mode, XSS escaped)
    html_path = write_html_report(result, cfg, tmp_path / "report.html", target_package="com.demo")
    html_text = html_path.read_text(encoding="utf-8")
    assert 'data-theme="dark"' in html_text
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "Executive Summary" in html_text
    assert "Remediation Pack" in html_text


def test_evidence_store_and_diff_and_redact(tmp_path: Path) -> None:
    result_old, cfg = _sample_result()
    old_json = write_json_report(result_old, cfg, tmp_path / "old.json")

    # New run fixes the password leak and adds an OTP leak
    new_lines = [
        "12-13 15:20:00.100  1000  1001 D OkHttp  : Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig999",
        "12-13 15:20:01.000  1000  1001 D OtpMgr  : otp=918273",
    ]
    new_entries = list(LogcatParser(source_file="new.log", default_year=2026).parse_lines(new_lines))
    result_new = AnalysisPipeline(config=cfg).run(new_entries)
    new_json = write_json_report(result_new, cfg, tmp_path / "new.json")

    diff = diff_reports(old_json, new_json)
    assert any(item["rule_id"] == "LH-AUTH-013" for item in diff.new_findings)
    assert any(item["rule_id"] == "LH-AUTH-002" for item in diff.fixed_findings)
    assert any(item["rule_id"] == "LH-AUTH-004" for item in diff.unchanged_findings)

    # Evidence store JSONL
    ev_path = write_raw_evidence_store(result_old.findings, tmp_path / "evidence_raw.jsonl")
    assert ev_path.is_file()
    assert len(ev_path.read_text(encoding="utf-8").splitlines()) == len(result_old.findings)

    # Log redactor
    raw_log = tmp_path / "raw.log"
    raw_log.write_text(
        "12-13 15:00:00.100  100  100 D Auth : password=TopSecretValue99\n"
        "12-13 15:00:01.100  100  100 I Info : harmless log message\n",
        encoding="utf-8",
    )
    sanitized_log = tmp_path / "sanitized.log"
    stats = redact_log_file(raw_log, sanitized_log)
    assert stats.total_lines == 2
    assert stats.redacted_lines == 1
    out_text = sanitized_log.read_text(encoding="utf-8")
    assert "TopSecretValue99" not in out_text
    assert "harmless log message" in out_text


def test_cli_full_report_export_diff_and_redact(tmp_path: Path) -> None:
    log_a = tmp_path / "a.log"
    log_a.write_text(
        "12-13 15:00:00.100  100  100 D Auth : password=OldSecretPass1\n",
        encoding="utf-8",
    )
    out_dir_a = tmp_path / "out_a"
    con = create_console(force_terminal=False, width=120)
    rc = main(
        [
            "analyze",
            str(log_a),
            "--out",
            str(out_dir_a),
            "--formats",
            "console,html,md,json,sarif,csv",
            "--evidence-store",
            "--no-banner",
        ],
        out_console=con,
    )
    assert rc == 0
    for fname in ("report.html", "report.md", "report.json", "report.sarif", "report.csv", "evidence_raw.jsonl"):
        assert (out_dir_a / fname).is_file()

    log_b = tmp_path / "b.log"
    log_b.write_text("12-13 15:00:00.100  100  100 D Otp : otp=776655\n", encoding="utf-8")
    out_dir_b = tmp_path / "out_b"
    assert main(["analyze", str(log_b), "--out", str(out_dir_b), "--formats", "json", "--no-banner"], out_console=con) == 0

    diff_out = tmp_path / "diff.json"
    assert main(["diff", str(out_dir_a / "report.json"), str(out_dir_b / "report.json"), "--out", str(diff_out), "--no-banner"], out_console=con) == 0
    assert diff_out.is_file()

    redacted = tmp_path / "redacted.log"
    assert main(["redact", str(log_a), "--out", str(redacted), "--no-banner"], out_console=con) == 0
    assert "OldSecretPass1" not in redacted.read_text(encoding="utf-8")
