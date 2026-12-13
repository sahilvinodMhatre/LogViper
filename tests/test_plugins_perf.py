"""Unit and acceptance tests for Plugin API, multiprocessing, and Section 15 criteria."""

from __future__ import annotations

import json
import time
from pathlib import Path

from generate_sample_logs import (
    generate_benchmark_lines,
    generate_false_positive_lines,
    generate_vulnerable_lines,
)
from logviper.cli import create_console, main
from logviper.config import LogViperConfig
from logviper.engine.plugin_api import PluginManager
from logviper.models import Severity
from logviper.parsing.parser import LogcatParser
from logviper.pipeline import AnalysisPipeline


def test_plugin_api_hooks_and_custom_validator(tmp_path: Path) -> None:
    plugin_dir = tmp_path / "plugins"
    plugin_dir.mkdir()
    (plugin_dir / "custom_hook.py").write_text(
        """
from logviper.models import Severity

def register(engine):
    def on_entry(entry):
        if "SKIP_ME" in entry.message:
            return None
        return entry

    def on_finding(finding):
        if "EscalateTag" in finding.affected_tags:
            finding.severity = Severity.CRITICAL
        return finding

    def post_analysis(findings):
        for f in findings:
            f.metadata["plugin_processed"] = True
        return findings

    engine.register_on_entry(on_entry)
    engine.register_on_finding(on_finding)
    engine.register_post_analysis(post_analysis)
    engine.register_validator("min_len_10", lambda v: len(v) >= 10)
""",
        encoding="utf-8",
    )

    log_file = tmp_path / "plug.log"
    log_file.write_text(
        "12-13 15:00:00.100  100  100 I SkipTag    : SKIP_ME password=IgnoredPass123\n"
        "12-13 15:00:01.100  100  100 I EscalateTag: email=alice@example.org\n",
        encoding="utf-8",
    )

    cfg = LogViperConfig(plugins_dirs=[str(plugin_dir)], context_lines=0)
    pm = PluginManager(cfg.plugins_dirs)
    assert len(pm.registry.loaded_plugins) == 1

    entries = list(LogcatParser(default_year=2026).parse_lines(log_file.read_text().splitlines()))
    result = AnalysisPipeline(config=cfg, plugin_manager=pm).run(entries)

    assert len(result.findings) == 1
    assert result.findings[0].severity == Severity.CRITICAL
    assert result.findings[0].metadata["plugin_processed"] is True


def test_multiprocessing_batch_matches_single_worker(tmp_path: Path) -> None:
    batch_dir = tmp_path / "batch"
    batch_dir.mkdir()
    (batch_dir / "log1.log").write_text(
        "12-13 15:00:00.100  100  100 D AuthMgr : password=BatchSecretAlpha1\n",
        encoding="utf-8",
    )
    (batch_dir / "log2.log").write_text(
        "12-13 15:00:01.100  200  200 D OtpMgr  : otp=918273\n",
        encoding="utf-8",
    )

    files = sorted(batch_dir.glob("*.log"))
    res_single, _ = AnalysisPipeline(config=LogViperConfig()).run_files_parallel(files, workers=1)
    res_multi, _ = AnalysisPipeline(config=LogViperConfig()).run_files_parallel(files, workers=2)

    assert len(res_single.findings) == len(res_multi.findings)
    assert {f.rule_id for f in res_single.findings} == {f.rule_id for f in res_multi.findings}


def test_acceptance_criteria_sample_vuln_false_positives_and_yaml_extensibility(
    tmp_path: Path,
) -> None:
    vuln_log = tmp_path / "sample_vuln.log"
    vuln_log.write_text("\n".join(generate_vulnerable_lines()) + "\n", encoding="utf-8")

    out_dir = tmp_path / "out_vuln"
    con = create_console(force_terminal=False, width=120)
    rc = main(
        [
            "analyze",
            str(vuln_log),
            "--package",
            "com.acme.fintech",
            "--out",
            str(out_dir),
            "--formats",
            "console,json,html,md,sarif,csv",
            "--no-banner",
        ],
        out_console=con,
    )
    assert rc == 0

    report_json = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    cats = {f["category"] for f in report_json["findings"]}
    expected = {
        "authentication",
        "pii",
        "crypto",
        "network",
        "internals",
        "ipc",
        "crash",
        "sdk",
        "business_logic",
        "system",
        "correlation_chain",
    }
    assert expected.issubset(cats), f"Missing categories: {expected - cats}"

    # False positive set produces zero findings
    fp_log = tmp_path / "sample_fp.log"
    fp_log.write_text("\n".join(generate_false_positive_lines()) + "\n", encoding="utf-8")
    fp_out = tmp_path / "out_fp"
    assert (
        main(
            ["analyze", str(fp_log), "--out", str(fp_out), "--formats", "json", "--no-banner"],
            out_console=con,
        )
        == 0
    )
    fp_json = json.loads((fp_out / "report.json").read_text(encoding="utf-8"))
    assert fp_json["findings"] == []

    # Custom YAML-only rule detected without code changes
    custom_rules = tmp_path / "my_rules"
    custom_rules.mkdir()
    (custom_rules / "custom.yaml").write_text(
        """
- id: LH-YAMLONLY-001
  title: Custom YAML token detected
  category: custom
  severity: high
  match:
    type: regex
    pattern: 'VIPER_CUSTOM=([A-Za-z0-9_]{6,})'
    capture_group: 1
    keywords: [VIPER_CUSTOM]
""",
        encoding="utf-8",
    )
    custom_log = tmp_path / "custom.log"
    custom_log.write_text("12-13 15:00:00.100  100  100 I Demo : VIPER_CUSTOM=AlphaBeta99\n", encoding="utf-8")
    custom_out = tmp_path / "out_custom"
    assert (
        main(
            [
                "analyze",
                str(custom_log),
                "--rules",
                str(custom_rules),
                "--out",
                str(custom_out),
                "--formats",
                "json",
                "--no-banner",
            ],
            out_console=con,
        )
        == 0
    )
    cust_json = json.loads((custom_out / "report.json").read_text(encoding="utf-8"))
    assert any(f["rule_id"] == "LH-YAMLONLY-001" for f in cust_json["findings"])


def test_streaming_throughput_benchmark_sanity() -> None:
    lines = generate_benchmark_lines(20_000)
    t0 = time.perf_counter()
    entries = list(LogcatParser(log_format="threadtime", default_year=2026).parse_lines(lines))
    res = AnalysisPipeline(config=LogViperConfig(context_lines=0)).run(entries)
    elapsed = time.perf_counter() - t0
    assert len(entries) == 20_000
    assert res.telemetry.total_entries == 20_000
    assert elapsed < 5.0
