"""LogViper CLI entry point and modern terminal UI."""

from __future__ import annotations

import argparse
import json
import signal
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Sequence

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

from logviper import __version__
from logviper.config import (
    LogViperConfig,
    default_reports_dir,
    default_sessions_dir,
    default_user_config_path,
    has_user_paths_config,
    load_config,
    save_user_paths_config,
)
from logviper.engine.rule_loader import (
    generate_rule_skeleton,
    lint_rules,
    load_rules,
)
from logviper.enrich.pid_map import PidPackageMapper
from logviper.evidence.store import EvidenceStoreError, write_raw_evidence_store
from logviper.models import LogEntry, LogFormat, LogLevel, Severity
from logviper.pipeline import AnalysisPipeline, AnalysisResult
from logviper.report.common import build_executive_summary
from logviper.report.csv_out import write_csv_report
from logviper.report.diff import diff_reports
from logviper.report.html import write_html_report
from logviper.report.json_out import write_json_report
from logviper.report.markdown import write_markdown_report
from logviper.report.redact import redact_log_file
from logviper.report.sarif import write_sarif_report
from logviper.sources.adb_live import (
    AdbError,
    AdbLiveSource,
    app_name_from_package,
    discover_adb,
    get_device_timestamp,
    launch_app,
    list_devices,
    list_installed_packages,
    resolve_package_names,
    resolve_package_pids,
)

_orig_list_installed_packages = list_installed_packages
_orig_resolve_package_names = resolve_package_names
from logviper.session_store import (
    SavedSession,
    SessionLogWriter,
    delete_all_sessions,
    delete_session,
    list_saved_sessions,
    load_session,
    merge_result_into_session,
    sanitize_session_id,
    save_session,
    session_log_path,
)
from logviper.sources.bugreport import BugreportSource
from logviper.sources.file_source import (
    DirectoryLogSource,
    FileLogSource,
    StdinLogSource,
)
from logviper.updater import cleanup_stale_windows_exe_backup, perform_update

VIPER_THEME = Theme(
    {
        "brand": "bold bright_cyan",
        "accent": "bold bright_green",
        "muted": "dim white",
        "critical": "bold bright_red",
        "high": "bold red",
        "medium": "bold yellow",
        "low": "bold cyan",
        "info": "bold blue",
        "lvl.V": "dim white",
        "lvl.D": "cyan",
        "lvl.I": "bright_green",
        "lvl.W": "yellow",
        "lvl.E": "bold red",
        "lvl.F": "bold bright_red",
    }
)


def create_console(**kwargs: object) -> Console:
    """Create a Rich Console configured with the LogViper theme."""
    return Console(theme=VIPER_THEME, **kwargs)  # type: ignore[arg-type]


console = create_console()

BANNER_ART = (
    "[brand]╦  ╔═╗╔═╗╦  ╦╦╔═╗╔═╗╦═╗[/brand]\n"
    "[brand]║  ║ ║║ ╦╚╗╔╝║╠═╝║╣ ╠╦╝[/brand]  [accent]v{version}[/accent]\n"
    "[brand]╩═╝╚═╝╚═╝ ╚╝ ╩╩  ╚═╝╩╚═[/brand]  [muted]Android Logcat Security Analyzer[/muted]"
)


def render_banner(out_console: Console | None = None) -> None:
    """Print the styled LogViper header panel."""
    target = out_console or console
    target.print(
        Panel.fit(
            BANNER_ART.format(version=__version__),
            border_style="bright_cyan",
            padding=(0, 2),
        )
    )


def _split_csv(value: str | None) -> list[str] | None:
    if value is None:
        return None
    return [part.strip() for part in value.split(",") if part.strip()]


def _add_shared_flags(target: argparse.ArgumentParser, *, suppress_defaults: bool = False) -> None:
    default_val = argparse.SUPPRESS if suppress_defaults else None
    bool_default = argparse.SUPPRESS if suppress_defaults else False
    target.add_argument(
        "--config",
        dest="config_path",
        default=default_val,
        help="Path to logviper.yaml configuration file.",
    )
    target.add_argument(
        "--verbose",
        action="store_true",
        default=bool_default,
        help="Enable verbose diagnostic output.",
    )
    target.add_argument(
        "--dry-run",
        action="store_true",
        default=bool_default,
        help="Validate configuration and inputs without generating reports.",
    )
    target.add_argument(
        "--no-banner",
        action="store_true",
        default=bool_default,
        help="Suppress the startup banner.",
    )


def _add_report_flags(target: argparse.ArgumentParser) -> None:
    target.add_argument(
        "--out",
        dest="output_dir",
        default=None,
        help="Output directory for generated reports.",
    )
    target.add_argument(
        "--formats",
        dest="output_formats",
        default=None,
        help="Comma-separated output formats (console,html,md,json,sarif,csv).",
    )
    mask_group = target.add_mutually_exclusive_group()
    mask_group.add_argument(
        "--mask",
        dest="unmask",
        action="store_false",
        default=None,
        help="Mask sensitive matched values in reports.",
    )
    mask_group.add_argument(
        "--unmask",
        dest="unmask",
        action="store_true",
        default=None,
        help="Include raw unmasked matched values in reports (default).",
    )
    target.add_argument(
        "--evidence-store",
        action="store_true",
        help="Write local 0600 raw evidence JSONL file alongside reports.",
    )
    target.add_argument(
        "--evidence-passphrase",
        default=None,
        help="Optional passphrase to encrypt the local raw evidence store.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the root LogViper CLI argument parser."""
    root = argparse.ArgumentParser(
        prog="logviper",
        description="LogViper: Advanced Android Logcat Security Analyzer (passive assessment tool)",
    )
    root.add_argument(
        "--version",
        action="version",
        version=f"logviper {__version__}",
    )
    _add_shared_flags(root, suppress_defaults=False)

    subparsers = root.add_subparsers(dest="command", metavar="COMMAND")
    shared_parent = argparse.ArgumentParser(add_help=False)
    _add_shared_flags(shared_parent, suppress_defaults=True)

    # analyze
    analyze_p = subparsers.add_parser(
        "analyze",
        parents=[shared_parent],
        help="Analyze a logcat file, directory of logs, or stdin ('-').",
    )
    analyze_p.add_argument(
        "target",
        help="Input log file path, directory path, or '-' for stdin.",
    )
    analyze_p.add_argument(
        "--format",
        dest="log_format",
        default="auto",
        choices=["auto", *[f.value for f in LogFormat]],
        help="Logcat format (default: auto).",
    )
    analyze_p.add_argument(
        "--package",
        default=None,
        help="Target Android package name (e.g., com.example.app).",
    )
    analyze_p.add_argument(
        "--min-severity",
        default=None,
        choices=[s.value for s in Severity],
        help="Minimum finding severity to report.",
    )
    analyze_p.add_argument(
        "--only",
        default=None,
        help="Comma-separated list of rule categories to include.",
    )
    analyze_p.add_argument(
        "--exclude",
        default=None,
        help="Comma-separated list of rule categories to exclude.",
    )
    _add_report_flags(analyze_p)
    analyze_p.add_argument(
        "--context",
        dest="context_lines",
        type=int,
        default=None,
        help="Number of context lines before and after each match.",
    )
    analyze_p.add_argument(
        "--rules",
        dest="rules_dir",
        default=None,
        help="Additional custom YAML rules directory.",
    )
    analyze_p.add_argument(
        "--plugins",
        dest="plugins_dir",
        default=None,
        help="Additional Python plugins directory.",
    )
    analyze_p.add_argument(
        "--workers",
        type=int,
        default=None,
        help="Worker process count for directory batch mode (default: 1).",
    )
    analyze_p.add_argument(
        "--allowlist",
        dest="allowlist_path",
        default=None,
        help="Path to allowlist.yaml suppression file.",
    )
    analyze_p.add_argument(
        "--attack-vector",
        default=None,
        choices=["physical", "local-malware", "bugreport", "mdm"],
        help="Attack vector profile for CVSS scoring.",
    )
    analyze_p.add_argument(
        "--adb-path",
        default=None,
        help="Explicit path to adb executable.",
    )
    analyze_p.add_argument(
        "--all-processes",
        dest="include_all_processes",
        action="store_true",
        default=None,
        help="Scan all OS/other-app processes even when --package is specified.",
    )
    analyze_p.add_argument(
        "--preview",
        type=int,
        default=0,
        help="Number of parsed sample entries to preview in console output (default: 0).",
    )

    # live
    live_p = subparsers.add_parser(
        "live",
        parents=[shared_parent],
        help="Stream and analyze live `adb logcat` output.",
    )
    live_p.add_argument("-s", "--serial", default=None, help="Target adb device serial.")
    live_p.add_argument(
        "--package",
        default=None,
        help="Target Android package name (if omitted, lists installed apps to pick from).",
    )
    live_p.add_argument(
        "--buffers",
        default="main,system,crash,events",
        help="Comma-separated logcat buffers (default: main,system,crash,events; pass 'all' to include kernel/radio).",
    )
    live_p.add_argument(
        "--duration",
        type=int,
        default=None,
        help="Optional capture duration in seconds (default: unlimited; stop with Ctrl+C; 0 = unlimited).",
    )
    live_p.add_argument("--adb-path", default=None, help="Explicit path to adb executable.")
    live_p.add_argument(
        "--strict-package",
        action="store_true",
        help="Only stream entries mapped to the target package.",
    )
    live_p.add_argument(
        "--all-processes",
        dest="include_all_processes",
        action="store_true",
        default=None,
        help="Include findings from unrelated OS daemons and third-party apps.",
    )
    live_p.add_argument("--rules", dest="rules_dir", default=None, help="Extra YAML rules directory.")
    live_p.add_argument("--allowlist", dest="allowlist_path", default=None, help="Allowlist YAML path.")
    live_p.add_argument("--preview", type=int, default=0, help="Preview parsed entries count.")
    live_p.add_argument(
        "--session",
        default=None,
        help="Save into or resume a named persistent assessment session.",
    )
    live_p.add_argument(
        "--no-session",
        action="store_true",
        help="Run a one-off live scan without prompting for or saving a session.",
    )
    live_p.add_argument(
        "--sessions-dir",
        default=None,
        help="Directory for persisted assessment sessions and captured logs (defaults to OS data dir).",
    )
    live_p.add_argument(
        "--spawn",
        dest="spawn",
        action="store_true",
        default=None,
        help="Automatically launch the target app on device if it is not running.",
    )
    live_p.add_argument(
        "--no-spawn",
        dest="spawn",
        action="store_false",
        help="Do not prompt or launch the target app if it is not running.",
    )
    live_p.add_argument(
        "--fresh",
        action="store_true",
        help="Start a fresh session/report without merging previously saved findings.",
    )
    live_p.add_argument(
        "--tail",
        type=int,
        default=1,
        help="Recent buffered lines to read before streaming live (default: 1; 0 = full ring buffer).",
    )
    _add_report_flags(live_p)

    # bugreport
    bug_p = subparsers.add_parser(
        "bugreport",
        parents=[shared_parent],
        help="Extract and analyze an Android `adb bugreport` zip archive.",
    )
    bug_p.add_argument("archive", help="Path to bugreport .zip or .txt file.")
    bug_p.add_argument("--package", default=None, help="Target Android package name.")
    bug_p.add_argument("--rules", dest="rules_dir", default=None, help="Extra YAML rules directory.")
    bug_p.add_argument("--allowlist", dest="allowlist_path", default=None, help="Allowlist YAML path.")
    bug_p.add_argument("--preview", type=int, default=0, help="Preview parsed entries count.")
    _add_report_flags(bug_p)

    # rules
    rules_p = subparsers.add_parser(
        "rules",
        parents=[shared_parent],
        help="Manage and validate YAML security detection rules.",
    )
    rules_p.add_argument("--rules", dest="rules_dir", default=None, help="Extra YAML rules directory.")
    rules_sub = rules_p.add_subparsers(dest="rules_action", metavar="ACTION")
    rules_list_p = rules_sub.add_parser("list", parents=[shared_parent], help="List available detection rules.")
    rules_list_p.add_argument("--only", default=None, help="Filter by category.")
    rules_list_p.add_argument("--rules", dest="rules_dir", default=None, help="Extra YAML rules directory.")

    rules_lint_p = rules_sub.add_parser(
        "lint",
        parents=[shared_parent],
        help="Validate rules and check for ReDoS patterns.",
    )
    rules_lint_p.add_argument("--rules", dest="rules_dir", default=None, help="Extra YAML rules directory.")

    rules_test_p = rules_sub.add_parser(
        "test",
        parents=[shared_parent],
        help="Test rules against a sample log.",
    )
    rules_test_p.add_argument("sample", help="Sample log file to test.")
    rules_test_p.add_argument("--rules", dest="rules_dir", default=None, help="Extra YAML rules directory.")

    rules_new_p = rules_sub.add_parser(
        "new",
        parents=[shared_parent],
        help="Generate a new YAML rule skeleton.",
    )
    rules_new_p.add_argument("rule_id", help="Rule identifier (e.g., LH-CUSTOM-001).")
    rules_new_p.add_argument("--out", dest="out_file", default=None, help="Write skeleton to file.")

    # diff
    diff_p = subparsers.add_parser(
        "diff",
        parents=[shared_parent],
        help="Compare two LogViper JSON reports for retest/closure verification.",
    )
    diff_p.add_argument("old_report", help="Baseline JSON report.")
    diff_p.add_argument("new_report", help="New JSON report.")
    diff_p.add_argument("--out", dest="diff_out", default=None, help="Optional JSON diff output path.")

    # redact
    redact_p = subparsers.add_parser(
        "redact",
        parents=[shared_parent],
        help="Generate a sanitized copy of a log file safe for sharing.",
    )
    redact_p.add_argument("log_file", help="Input log file to sanitize.")
    redact_p.add_argument("--out", required=True, help="Output path for sanitized log.")

    # sessions
    sess_p = subparsers.add_parser(
        "sessions",
        parents=[shared_parent],
        help="List or delete saved persistent assessment sessions.",
    )
    sess_p.add_argument(
        "--sessions-dir",
        default=None,
        help="Directory for persisted assessment sessions (defaults to OS data dir).",
    )
    sess_sub = sess_p.add_subparsers(dest="sessions_action", metavar="ACTION")

    sess_list_p = sess_sub.add_parser(
        "list",
        parents=[shared_parent],
        help="List saved assessment sessions.",
    )
    sess_list_p.add_argument(
        "--sessions-dir",
        default=None,
        help="Directory for persisted assessment sessions (defaults to OS data dir).",
    )

    sess_del_p = sess_sub.add_parser(
        "delete",
        parents=[shared_parent],
        help="Delete one or all saved assessment sessions.",
    )
    sess_del_p.add_argument(
        "session_target",
        nargs="?",
        default=None,
        help="Session name or ID to delete (omit when using --all).",
    )
    sess_del_p.add_argument(
        "--all",
        dest="delete_all",
        action="store_true",
        help="Delete all saved sessions.",
    )
    sess_del_p.add_argument(
        "--with-reports",
        action="store_true",
        help="Also delete each session's dedicated report folder if present.",
    )
    sess_del_p.add_argument(
        "--sessions-dir",
        default=None,
        help="Directory for persisted assessment sessions (defaults to OS data dir).",
    )

    # update
    update_p = subparsers.add_parser(
        "update",
        parents=[shared_parent],
        help="Update LogViper to the latest version from GitHub or local git checkout.",
    )
    update_p.add_argument(
        "--check",
        action="store_true",
        help="Check if a newer commit is available without installing.",
    )
    update_p.add_argument(
        "--repo",
        dest="repo_url",
        default=None,
        help="Custom Git repository URL to update from.",
    )
    update_p.add_argument(
        "--extras",
        default=None,
        help="Optional extras to install (e.g., all, fast, crypto).",
    )
    update_p.add_argument(
        "--reinstall",
        action="store_true",
        help="Force reinstall even if the commit hash matches.",
    )
    update_p.add_argument(
        "--force",
        action="store_true",
        help="Proceed even if a local git checkout has uncommitted changes.",
    )

    return root


def _level_style(lvl: str) -> str:
    return {
        "V": "dim white",
        "D": "cyan",
        "I": "bright_green",
        "W": "yellow",
        "E": "bold red",
        "F": "bold bright_red",
    }.get(lvl, "dim white")


def _severity_style(sev: Severity) -> str:
    return {
        Severity.CRITICAL: "bold bright_red",
        Severity.HIGH: "bold red",
        Severity.MEDIUM: "bold yellow",
        Severity.LOW: "bold cyan",
        Severity.INFO: "bold blue",
    }[sev]


def _render_analysis_output(
    result: AnalysisResult,
    cfg: LogViperConfig,
    detected_formats: dict[str, str],
    target_package: str | None,
    preview_count: int,
    out_console: Console,
    extra_rows: list[tuple[str, str]] | None = None,
) -> None:
    telemetry = result.telemetry
    findings = result.findings

    out_console.print(
        Panel(
            build_executive_summary(result, cfg),
            title="Executive Summary",
            border_style="bright_cyan",
        )
    )

    meta_table = Table(
        title="Ingestion & Security Scan Telemetry",
        border_style="bright_cyan",
        header_style="bold bright_cyan",
        show_lines=False,
    )
    meta_table.add_column("Metric", style="bold white")
    meta_table.add_column("Value", style="bright_green")

    fmt_summary = ", ".join(f"{src}: {fmt}" for src, fmt in detected_formats.items())
    meta_table.add_row("Sources Parsed", str(len(detected_formats)))
    meta_table.add_row("Detected Formats", fmt_summary or "none")
    meta_table.add_row("Total Entries", str(telemetry.total_entries))
    meta_table.add_row("Multiline / Stack Entries", str(telemetry.multiline_count))
    meta_table.add_row("Truncated (>max bytes)", str(telemetry.truncated_count))
    meta_table.add_row("Resolved PID Mappings", str(len(result.pid_mappings)))
    if target_package:
        meta_table.add_row(
            f"Ownership ({target_package})",
            f"target={telemetry.ownership_counts['target']}, "
            f"other={telemetry.ownership_counts['other']}, "
            f"unknown={telemetry.ownership_counts['unknown']}",
        )
    meta_table.add_row(
        "Buffers",
        ", ".join(f"{buf}={cnt}" for buf, cnt in telemetry.buffer_counts.most_common()) or "none",
    )
    meta_table.add_row(
        "Findings (Unique / Raw)",
        f"{len(findings)} unique ({result.raw_finding_count} raw hits)",
    )
    meta_table.add_row("Correlation Chains", str(len(result.chain_findings)))
    meta_table.add_row("Reconstructed Sessions", str(len(result.sessions)))
    meta_table.add_row("Timeline Events", str(len(result.timeline_events)))
    if extra_rows:
        for label, val in extra_rows:
            meta_table.add_row(label, val)
    out_console.print(meta_table)

    sev_counts: Counter[Severity] = Counter(f.severity for f in findings)
    if findings:
        sev_summary = Table(
            title="Findings by Severity",
            border_style="bright_magenta",
            header_style="bold bright_magenta",
        )
        sev_summary.add_column("Severity")
        sev_summary.add_column("Unique", justify="right")
        for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
            if sev_counts[sev]:
                sev_summary.add_row(Text(sev.label.upper(), style=_severity_style(sev)), str(sev_counts[sev]))
        out_console.print(sev_summary)

        findings_table = Table(
            title=f"Detected Security Findings ({len(findings)})",
            border_style="red",
            header_style="bold white",
        )
        findings_table.add_column("ID", style="dim white")
        findings_table.add_column("Severity", justify="center")
        findings_table.add_column("CVSS", justify="right", style="magenta")
        findings_table.add_column("Rule", style="cyan")
        findings_table.add_column("Title", style="white")
        findings_table.add_column("Flow", style="bright_blue")
        findings_table.add_column("Hits", justify="right", style="dim white")
        findings_table.add_column("Matched Value", style="yellow")

        for f in findings:
            val_display = f.matched_value or f.matched_value_masked
            if len(val_display) > 42:
                val_display = val_display[:39] + "..."
            cvss_str = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "-"
            hits_disp = (
                f"{f.occurrences} ({len(f.instances)} inst)"
                if len(f.instances) > 1
                else str(f.occurrences)
            )
            findings_table.add_row(
                f.id,
                Text(f.severity.label.upper(), style=_severity_style(f.severity)),
                cvss_str,
                f.rule_id,
                f.title,
                f.flow_context or "-",
                hits_disp,
                val_display,
            )
        out_console.print(findings_table)
    else:
        out_console.print(
            Panel(
                "[accent]No security findings matched the active ruleset.[/accent]",
                border_style="green",
            )
        )

    if result.sessions:
        sess_table = Table(
            title=f"Reconstructed Token & Session Lifetimes ({len(result.sessions)})",
            border_style="cyan",
            header_style="bold cyan",
        )
        sess_table.add_column("Type", style="bright_cyan")
        sess_table.add_column("Token", style="yellow")
        sess_table.add_column("Hits", justify="right")
        sess_table.add_column("Duration (s)", justify="right")
        sess_table.add_column("Flows", style="bright_blue")
        sess_table.add_column("Exposed Tags", style="bright_green")
        for s in result.sessions[:10]:
            tok = s.token_display if len(s.token_display) <= 32 else s.token_display[:29] + "..."
            dur = f"{s.duration_seconds:.1f}" if s.duration_seconds is not None else "-"
            sess_table.add_row(
                s.token_type,
                tok,
                str(s.occurrences),
                dur,
                ", ".join(s.flows) or "-",
                ", ".join(s.exposed_tags) or "-",
            )
        out_console.print(sess_table)

    if result.noisy_leakers:
        noise_table = Table(
            title="Noisiest Tags & Sensitive Leakers",
            border_style="green",
            header_style="bold bright_green",
        )
        noise_table.add_column("Tag", style="white")
        noise_table.add_column("Lines", justify="right", style="cyan")
        noise_table.add_column("V/D Lines", justify="right", style="dim white")
        noise_table.add_column("Finding Hits", justify="right", style="yellow")
        noise_table.add_column("Max Severity", justify="center")
        for stat in result.noisy_leakers[:10]:
            noise_table.add_row(
                stat.tag,
                str(stat.total_lines),
                str(stat.debug_verbose_lines),
                str(stat.finding_hits),
                (stat.highest_severity or "-").upper(),
            )
        out_console.print(noise_table)

    if result.debug_bursts:
        burst_table = Table(
            title=f"Debug Logging Burst Anomalies ({len(result.debug_bursts)})",
            border_style="yellow",
            header_style="bold yellow",
        )
        burst_table.add_column("Lines", style="dim white")
        burst_table.add_column("Count", justify="right")
        burst_table.add_column("Dominant Tag", style="cyan")
        for b in result.debug_bursts[:5]:
            burst_table.add_row(f"{b.start_line}-{b.end_line}", str(b.line_count), b.dominant_tag)
        out_console.print(burst_table)

    if preview_count > 0 and telemetry.preview_entries:
        preview_table = Table(
            title=f"Parsed Entry Preview (first {len(telemetry.preview_entries)})",
            border_style="bright_black",
            header_style="bold white",
        )
        preview_table.add_column("Line", justify="right", style="dim white")
        preview_table.add_column("Timestamp", style="cyan")
        preview_table.add_column("PID/TID", style="dim white")
        preview_table.add_column("Package", style="magenta")
        preview_table.add_column("Lvl", justify="center")
        preview_table.add_column("Tag", style="bright_green")
        preview_table.add_column("Message", style="white")

        for entry in telemetry.preview_entries:
            ts = entry.timestamp.strftime("%m-%d %H:%M:%S.%f")[:-3] if entry.timestamp else "-"
            pid_tid = f"{entry.pid or '-'}/{entry.tid or '-'}"
            lvl = entry.level.value if entry.level else "-"
            msg_snippet = entry.message.replace("\n", " ⏎ ")
            if len(msg_snippet) > 80:
                msg_snippet = msg_snippet[:77] + "..."
            preview_table.add_row(
                str(entry.line_no),
                ts,
                pid_tid,
                entry.package or "-",
                Text(lvl, style=_level_style(lvl)),
                entry.tag or "-",
                msg_snippet,
            )
        out_console.print(preview_table)


def _export_reports(
    result: AnalysisResult,
    cfg: LogViperConfig,
    target_package: str | None,
    out_console: Console,
    *,
    write_evidence_store: bool = False,
    evidence_passphrase: str | None = None,
) -> list[Path]:
    formats = [fmt.lower() for fmt in cfg.output_formats]
    out_dir = Path(cfg.output_dir).resolve()
    written: list[Path] = []

    for fmt in formats:
        if fmt == "console":
            continue
        if fmt == "html":
            written.append(write_html_report(result, cfg, out_dir / "report.html", target_package=target_package))
        elif fmt in ("md", "markdown"):
            written.append(write_markdown_report(result, cfg, out_dir / "report.md", target_package=target_package))
        elif fmt == "json":
            written.append(write_json_report(result, cfg, out_dir / "report.json", target_package=target_package))
        elif fmt == "sarif":
            written.append(write_sarif_report(result, out_dir / "report.sarif"))
        elif fmt == "csv":
            written.append(write_csv_report(result, out_dir / "report.csv"))

    if write_evidence_store:
        out_console.print(
            Panel(
                "[high]SECURITY WARNING:[/high] Writing unmasked raw evidence locally with restricted 0600 permissions.",
                border_style="yellow",
            )
        )
        ev_path = write_raw_evidence_store(
            result.findings,
            out_dir / cfg.evidence_file,
            passphrase=evidence_passphrase,
        )
        written.append(ev_path)

    if written:
        art_table = Table(
            title="Generated Output Artifacts",
            border_style="bright_green",
            header_style="bold bright_green",
        )
        art_table.add_column("Format", style="cyan")
        art_table.add_column("Path", style="white")
        for p in written:
            art_table.add_row(p.suffix.lstrip(".") or p.name, str(p))
        out_console.print(art_table)

    return written


def _handle_analyze(args: argparse.Namespace, cfg: LogViperConfig, out_console: Console) -> int:
    target: str = args.target
    detected_formats: dict[str, str] = {}
    mapper = PidPackageMapper(target_package=args.package)
    pipeline = AnalysisPipeline(config=cfg, target_package=args.package, mapper=mapper)

    if target == "-":
        stdin_src = StdinLogSource(
            log_format=args.log_format,
            default_year=cfg.default_year,
            max_line_bytes=cfg.max_line_bytes,
        )
        result = pipeline.run(stdin_src.read_entries(), preview_limit=args.preview)
        detected_formats["<stdin>"] = stdin_src.detected_format
    else:
        path = Path(target)
        if path.is_dir():
            dir_src = DirectoryLogSource(
                directory=path,
                log_format=args.log_format,
                default_year=cfg.default_year,
                max_line_bytes=cfg.max_line_bytes,
            )
            files = dir_src.discover_files()
            result, detected_formats = pipeline.run_files_parallel(
                files,
                log_format=args.log_format,
                workers=cfg.workers,
                preview_limit=args.preview,
            )
        elif path.is_file():
            file_src = FileLogSource(
                path=path,
                log_format=args.log_format,
                default_year=cfg.default_year,
                max_line_bytes=cfg.max_line_bytes,
            )
            result = pipeline.run(file_src.read_entries(), preview_limit=args.preview)
            detected_formats[path.name] = file_src.detected_format
        else:
            raise FileNotFoundError(f"Input path does not exist: {target}")

    if args.dry_run:
        out_console.print(
            Panel(
                f"[accent]Dry-run complete.[/accent] Validated config, loaded "
                f"[bold]{len(pipeline.engine.compiled_rules)}[/bold] rules, scanned "
                f"[bold]{result.telemetry.total_entries}[/bold] log entries.",
                border_style="green",
            )
        )
        return 0

    if "console" in [f.lower() for f in cfg.output_formats]:
        _render_analysis_output(
            result,
            cfg,
            detected_formats,
            args.package,
            args.preview,
            out_console,
        )

    _export_reports(
        result,
        cfg,
        args.package,
        out_console,
        write_evidence_store=bool(getattr(args, "evidence_store", False)),
        evidence_passphrase=getattr(args, "evidence_passphrase", None),
    )
    return 0


def _handle_bugreport(args: argparse.Namespace, cfg: LogViperConfig, out_console: Console) -> int:
    source = BugreportSource(
        path=args.archive,
        default_year=cfg.default_year,
        max_line_bytes=cfg.max_line_bytes,
    )
    mapper = PidPackageMapper(target_package=args.package)
    pipeline = AnalysisPipeline(config=cfg, target_package=args.package, mapper=mapper)
    result = pipeline.run(source.read_entries(), preview_limit=args.preview)

    if args.dry_run:
        out_console.print(
            Panel(
                f"[accent]Dry-run complete.[/accent] Extracted [bold]{result.telemetry.total_entries}[/bold] "
                f"entries from bugreport ({len(source.metadata.sections_found)} sections).",
                border_style="green",
            )
        )
        return 0

    extra_rows = [
        ("Build Fingerprint", source.metadata.build_fingerprint or "unknown"),
        ("Sections Extracted", str(len(source.metadata.sections_found))),
        ("ANR Trace Files", str(len(source.metadata.anr_files))),
        ("Tombstone Files", str(len(source.metadata.tombstone_files))),
    ]
    if "console" in [f.lower() for f in cfg.output_formats]:
        _render_analysis_output(
            result,
            cfg,
            {Path(args.archive).name: "bugreport"},
            args.package,
            args.preview,
            out_console,
            extra_rows=extra_rows,
        )
    _export_reports(
        result,
        cfg,
        args.package,
        out_console,
        write_evidence_store=bool(getattr(args, "evidence_store", False)),
        evidence_passphrase=getattr(args, "evidence_passphrase", None),
    )
    return 0


def _select_device_interactively(adb_bin: str, out_console: Console) -> str:
    """Resolve an online adb device serial, prompting if multiple devices are connected."""
    devices = list_devices(adb_bin)
    online = [d for d in devices if d.state == "device"]
    if not online:
        if devices:
            states = ", ".join(f"{d.serial}({d.state})" for d in devices)
            raise AdbError(f"Found adb device(s), but none are online/authorized: {states}")
        raise AdbError(
            "No adb devices detected. Connect a device or start an emulator with USB debugging enabled."
        )
    if len(online) == 1:
        dev = online[0]
        label = f"{dev.serial} ({dev.model})" if dev.model else dev.serial
        out_console.print(f"[accent]Using connected device:[/accent] [bold]{label}[/bold]")
        return dev.serial

    tbl = Table(
        title="Connected Android Devices",
        border_style="bright_cyan",
        header_style="bold bright_cyan",
    )
    tbl.add_column("#", justify="right", style="bold yellow")
    tbl.add_column("Serial", style="bright_cyan")
    tbl.add_column("Model", style="white")
    tbl.add_column("Device", style="dim white")
    for idx, dev in enumerate(online, start=1):
        tbl.add_row(str(idx), dev.serial, dev.model or "-", dev.device or "-")
    out_console.print(tbl)

    while True:
        raw = out_console.input(
            "[bold bright_cyan]Select device # or serial [1]: [/bold bright_cyan]"
        ).strip()
        if not raw:
            return online[0].serial
        if raw.isdigit():
            idx = int(raw)
            if 1 <= idx <= len(online):
                return online[idx - 1].serial
        for dev in online:
            if raw == dev.serial:
                return dev.serial
        out_console.print(f"[high]Invalid selection '{raw}'. Enter 1-{len(online)} or a serial.[/high]")


def _render_package_table(
    packages: list[str],
    out_console: Console,
    title: str,
    app_names: dict[str, str] | None = None,
) -> None:
    tbl = Table(
        title=title,
        border_style="bright_cyan",
        header_style="bold bright_cyan",
    )
    tbl.add_column("#", justify="right", style="bold yellow")
    tbl.add_column("App Name", style="bright_cyan")
    tbl.add_column("Package", style="white")
    for idx, pkg in enumerate(packages, start=1):
        name = (app_names or {}).get(pkg) or app_name_from_package(pkg)
        tbl.add_row(str(idx), name, pkg)
    out_console.print(tbl)


def _select_package_interactively(
    adb_bin: str,
    serial: str | None,
    out_console: Console,
) -> str | None:
    """Query installed packages on the device and let the user choose one interactively."""

    def _resolve_names(pkgs: list[str]) -> dict[str, str]:
        if (
            list_installed_packages is _orig_list_installed_packages
            or resolve_package_names is not _orig_resolve_package_names
        ):
            return resolve_package_names(adb_bin, pkgs, serial=serial)
        return {pkg: app_name_from_package(pkg) for pkg in pkgs}

    third_party_mode = True
    base_packages = list_installed_packages(adb_bin, serial=serial, third_party_only=True)
    if not base_packages:
        third_party_mode = False
        base_packages = list_installed_packages(adb_bin, serial=serial, third_party_only=False)
        out_console.print(
            "[medium]No third-party packages found; listing all installed packages.[/medium]"
        )

    if not base_packages:
        raise AdbError("No installed packages returned by `adb shell pm list packages`.")

    app_names = _resolve_names(base_packages)
    shown = list(base_packages)
    scope_label = "User-Installed Apps (-3)" if third_party_mode else "All Installed Packages"
    _render_package_table(shown, out_console, f"{scope_label} ({len(shown)})", app_names)

    while True:
        hint = " (or Enter to confirm #1)" if len(shown) == 1 else ""
        prompt = (
            f"[bold bright_cyan]Enter #, app/package name, filter keyword, "
            f"{'\"all\" for system apps, ' if third_party_mode else '\"3p\" for user apps, '}"
            f"or \"q\" to quit{hint}: [/bold bright_cyan]"
        )
        try:
            choice = out_console.input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            out_console.print("\n[yellow]Package selection cancelled.[/yellow]")
            return None

        if not choice:
            if len(shown) == 1:
                return shown[0]
            out_console.print("[medium]Enter a number, filter keyword, or package name.[/medium]")
            continue

        low = choice.lower()
        if low in {"q", "quit", "exit"}:
            return None
        if low == "all":
            third_party_mode = False
            base_packages = list_installed_packages(adb_bin, serial=serial, third_party_only=False)
            app_names = _resolve_names(base_packages)
            shown = list(base_packages)
            _render_package_table(shown, out_console, f"All Installed Packages ({len(shown)})", app_names)
            continue
        if low in {"3p", "user"}:
            third_party_mode = True
            base_packages = list_installed_packages(adb_bin, serial=serial, third_party_only=True)
            app_names = _resolve_names(base_packages)
            shown = list(base_packages)
            _render_package_table(shown, out_console, f"User-Installed Apps (-3) ({len(shown)})", app_names)
            continue
        if low in {"*", "reset", "clear"}:
            shown = list(base_packages)
            scope = "User-Installed Apps (-3)" if third_party_mode else "All Installed Packages"
            _render_package_table(shown, out_console, f"{scope} ({len(shown)})", app_names)
            continue

        if choice.isdigit():
            idx = int(choice)
            if 1 <= idx <= len(shown):
                return shown[idx - 1]
            out_console.print(f"[high]Number out of range (1-{len(shown)}).[/high]")
            continue

        if choice in base_packages or ("." in choice and " " not in choice and not choice.startswith("/")):
            return choice

        needle = choice.lstrip("/").lower()
        filtered = [
            pkg
            for pkg in base_packages
            if needle in pkg.lower() or needle in app_names.get(pkg, "").lower()
        ]
        if not filtered:
            out_console.print(
                f"[medium]No packages matching '{choice}'. Try another keyword or type 'all' for system apps.[/medium]"
            )
            continue
        shown = filtered
        _render_package_table(
            shown,
            out_console,
            f"Filtered Packages matching '{needle}' ({len(shown)})",
            app_names,
        )


def _is_interactive_tty(out_console: Console | None) -> bool:
    return (out_console is None or out_console is console) and sys.stdin.isatty()


def _render_sessions_table(saved: list[SavedSession], out_console: Console) -> None:
    tbl = Table(
        title=f"Saved Assessment Sessions ({len(saved)})",
        border_style="bright_cyan",
        header_style="bold bright_cyan",
    )
    tbl.add_column("#", justify="right", style="bold yellow")
    tbl.add_column("Session", style="bright_cyan")
    tbl.add_column("Package", style="white")
    tbl.add_column("Findings (Hits)", justify="right")
    tbl.add_column("Runs", justify="right")
    tbl.add_column("Updated", style="dim white")
    for idx, s in enumerate(saved, start=1):
        occ = sum(f.occurrences for f in s.findings)
        tbl.add_row(
            str(idx),
            s.name,
            s.target_package or "-",
            f"{len(s.findings)} ({occ})",
            str(len(s.runs)),
            s.updated_at.strftime("%Y-%m-%d %H:%M"),
        )
    out_console.print(tbl)


def _delete_session_interactive_choice(
    target_token: str,
    saved: list[SavedSession],
    cfg: LogViperConfig,
    out_console: Console,
) -> bool:
    """Resolve and delete one or all sessions from an interactive prompt token."""
    token = target_token.strip()
    if not token:
        return False

    if token.lower() == "all":
        try:
            confirm = out_console.input(
                f"[bold red]Delete ALL {len(saved)} saved session(s)? [y/N]: [/bold red]"
            ).strip().lower()
        except (EOFError, KeyboardInterrupt):
            return False
        if confirm not in {"y", "yes"}:
            out_console.print("[dim white]Delete cancelled.[/dim white]")
            return False
        removed = delete_all_sessions(cfg.sessions_dir, delete_reports=True)
        out_console.print(f"[accent]Deleted {len(removed)} session(s).[/accent]")
        return True

    target_id: str | None = None
    if token.isdigit():
        idx = int(token)
        if 1 <= idx <= len(saved):
            target_id = saved[idx - 1].session_id
        else:
            out_console.print(f"[high]Number out of range (1-{len(saved)}).[/high]")
            return False
    else:
        target_id = token

    deleted = delete_session(target_id, cfg.sessions_dir, delete_reports=True)
    if deleted is None:
        out_console.print(f"[medium]Session '{token}' not found.[/medium]")
        return False
    out_console.print(f"[accent]Deleted session '[bold]{deleted.name}[/bold]'.[/accent]")
    return True


def _select_session_interactively(
    cfg: LogViperConfig,
    out_console: Console,
) -> tuple[SavedSession | None, str | None, bool]:
    """Prompt the user to save to a new session, resume, or delete a stored session."""
    while True:
        saved = list_saved_sessions(cfg.sessions_dir)
        if saved:
            _render_sessions_table(saved, out_console)
            prompt = (
                f"[bold bright_cyan]Session — [N]ew session, [1-{len(saved)}] resume, "
                "[D]elete session, or [S]kip [N]: [/bold bright_cyan]"
            )
        else:
            prompt = (
                "[bold bright_cyan]Save findings in a persistent session? [Y/n] "
                "(or enter session name): [/bold bright_cyan]"
            )

        try:
            choice = out_console.input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            return None, None, False

        low = choice.lower()
        if saved and (low in {"d", "del", "delete"} or low.startswith(("d ", "del ", "delete "))):
            parts = choice.split(maxsplit=1)
            target_arg = parts[1].strip() if len(parts) > 1 else ""
            if not target_arg:
                try:
                    target_arg = out_console.input(
                        f"[bold bright_cyan]Enter session # or name to delete (1-{len(saved)}, 'all', or Enter to cancel): [/bold bright_cyan]"
                    ).strip()
                except (EOFError, KeyboardInterrupt):
                    continue
            if target_arg:
                _delete_session_interactive_choice(target_arg, saved, cfg, out_console)
            continue

        if low in {"s", "skip", "n", "no"} and (not saved or low in {"s", "skip"}):
            return None, None, False

        if saved and choice.isdigit():
            idx = int(choice)
            if 1 <= idx <= len(saved):
                chosen = saved[idx - 1]
                out_console.print(f"[accent]Resuming stored session:[/accent] [bold]{chosen.name}[/bold]")
                return chosen, chosen.name, True
            out_console.print("[medium]Selection out of range; starting a new session.[/medium]")

        default_name = datetime.now().strftime("session_%Y%m%d_%H%M%S")
        if saved and low in {"", "n", "new"}:
            try:
                entered = out_console.input(
                    f"[bold bright_cyan]New session name [{default_name}]: [/bold bright_cyan]"
                ).strip()
            except (EOFError, KeyboardInterrupt):
                return None, None, False
            return None, (entered or default_name), True

        if not saved and low in {"", "y", "yes"}:
            try:
                entered = out_console.input(
                    f"[bold bright_cyan]Session name [{default_name}]: [/bold bright_cyan]"
                ).strip()
            except (EOFError, KeyboardInterrupt):
                return None, None, False
            return None, (entered or default_name), True

        # User entered a custom session name directly
        existing = load_session(choice, cfg.sessions_dir)
        if existing is not None:
            out_console.print(f"[accent]Resuming stored session:[/accent] [bold]{existing.name}[/bold]")
            return existing, existing.name, True
        return None, choice, True


def _load_report_findings_if_same_package(
    report_dir: str | Path,
    target_package: str | None,
) -> list[Any]:
    """Load findings from an existing report.json if its target_package matches."""
    from logviper.models import Finding as FindingModel

    rpath = Path(report_dir) / "report.json"
    if not rpath.is_file():
        return []
    try:
        data = json.loads(rpath.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    prev_pkg = data.get("target_package")
    if target_package and prev_pkg and str(prev_pkg).lower() != target_package.lower():
        return []
    loaded: list[FindingModel] = []
    for raw in data.get("findings") or []:
        if isinstance(raw, dict):
            try:
                loaded.append(FindingModel.model_validate(raw))
            except Exception:
                continue
    return loaded


def _handle_live(args: argparse.Namespace, cfg: LogViperConfig, out_console: Console) -> int:
    serial = args.serial
    package = args.package
    interactive_mode = _is_interactive_tty(out_console)
    fresh = bool(getattr(args, "fresh", False))
    no_session = bool(getattr(args, "no_session", False))
    explicit_session = getattr(args, "session", None)
    spawn_opt = getattr(args, "spawn", None)

    active_session: SavedSession | None = None
    session_name: str | None = None
    use_session = not no_session

    duration_val = None if args.duration is None or args.duration <= 0 else args.duration

    if args.dry_run:
        adb_bin = discover_adb(cfg.adb_path)
        preview_source = AdbLiveSource(
            package=package,
            serial=serial,
            buffers=args.buffers,
            duration=duration_val,
            adb_path=cfg.adb_path,
            default_year=cfg.default_year,
            max_line_bytes=cfg.max_line_bytes,
            strict_package=args.strict_package,
        )
        pkg_note = package or "<interactive selection at runtime>"
        out_console.print(
            Panel(
                f"[accent]Dry-run complete.[/accent] Found adb at [bold]{adb_bin}[/bold] "
                f"(package={pkg_note}). Command: {' '.join(preview_source.build_logcat_command(adb_bin))}",
                border_style="green",
            )
        )
        return 0

    if use_session:
        if explicit_session:
            session_name = str(explicit_session)
            if not fresh:
                active_session = load_session(session_name, cfg.sessions_dir)
                if active_session is not None:
                    out_console.print(
                        f"[accent]Resuming stored session:[/accent] [bold]{active_session.name}[/bold] "
                        f"({len(active_session.findings)} prior finding(s))"
                    )
        elif interactive_mode:
            active_session, session_name, use_session = _select_session_interactively(cfg, out_console)
            if fresh:
                active_session = None

    if active_session is not None:
        if package is None and active_session.target_package:
            if interactive_mode:
                try:
                    keep = out_console.input(
                        f"[bold bright_cyan]Use stored package '{active_session.target_package}'? [Y/n]: [/bold bright_cyan]"
                    ).strip().lower()
                except (EOFError, KeyboardInterrupt):
                    keep = "y"
                if keep in {"", "y", "yes"}:
                    package = active_session.target_package
            else:
                package = active_session.target_package
        if serial is None and active_session.serial:
            serial = active_session.serial
        if getattr(args, "output_dir", None) is None and active_session.output_dir:
            cfg = cfg.model_copy(update={"output_dir": active_session.output_dir})

    adb_bin: str | None = None
    if serial is None or package is None:
        adb_bin = discover_adb(cfg.adb_path)
        if serial is None:
            serial = _select_device_interactively(adb_bin, out_console)
        if package is None:
            package = _select_package_interactively(adb_bin, serial, out_console)
            if not package:
                return 0

    # Check if the target app is running and optionally prompt to spawn it
    if (interactive_mode or spawn_opt is True) and spawn_opt is not False:
        if adb_bin is None:
            adb_bin = discover_adb(cfg.adb_path)
        running_pids = resolve_package_pids(adb_bin, package, serial=serial)
        if running_pids:
            pid_list = ", ".join(str(p) for p in sorted(running_pids))
            out_console.print(f"[accent]Target app '{package}' is running[/accent] (PID: {pid_list}).")
        else:
            should_spawn = False
            if spawn_opt is True:
                should_spawn = True
            else:
                try:
                    ans = out_console.input(
                        f"[bold yellow]Target app '{package}' is not running. Spawn/launch it now? [Y/n]: [/bold yellow]"
                    ).strip().lower()
                    should_spawn = ans in {"", "y", "yes"}
                except (EOFError, KeyboardInterrupt):
                    should_spawn = False

            if should_spawn:
                out_console.print(f"[bright_cyan]Launching {package} on device...[/bright_cyan]")
                launched, new_pids = launch_app(adb_bin, package, serial=serial)
                if new_pids:
                    out_console.print(
                        f"[accent]Spawned '{package}'[/accent] (PID: {', '.join(str(p) for p in sorted(new_pids))})."
                    )
                elif launched:
                    out_console.print(f"[accent]Launch intent dispatched for '{package}'.[/accent]")
                else:
                    out_console.print(
                        f"[medium]Could not confirm launch of '{package}'; listening for logs anyway.[/medium]"
                    )

    if use_session and active_session is None:
        if not session_name:
            session_name = datetime.now().strftime("session_%Y%m%d_%H%M%S")
        sess_slug = sanitize_session_id(session_name)
        explicit_out = getattr(args, "output_dir", None)
        resolved_out = Path(cfg.output_dir).resolve()
        other_owns_dir = any(
            Path(s.output_dir).resolve() == resolved_out and s.session_id != sess_slug
            for s in list_saved_sessions(cfg.sessions_dir)
        )
        if explicit_out is None or other_owns_dir:
            session_out_dir = Path(cfg.output_dir) / sess_slug
            cfg = cfg.model_copy(update={"output_dir": str(session_out_dir)})

        # If a matching report exists in output_dir and not --fresh,
        # seed cumulative findings so every new run keeps adding cleanly without losing prior findings.
        if not fresh:
            prior_report_findings = _load_report_findings_if_same_package(cfg.output_dir, package)
            if prior_report_findings:
                active_session = SavedSession(
                    session_id=sess_slug,
                    name=session_name,
                    target_package=package,
                    serial=serial,
                    output_dir=cfg.output_dir,
                    findings=prior_report_findings,
                )

    tail_val = getattr(args, "tail", 1)
    source = AdbLiveSource(
        package=package,
        serial=serial,
        buffers=args.buffers,
        duration=duration_val,
        adb_path=cfg.adb_path,
        default_year=cfg.default_year,
        max_line_bytes=cfg.max_line_bytes,
        strict_package=args.strict_package,
        tail_lines=None if tail_val is not None and tail_val <= 0 else tail_val,
    )
    mapper = PidPackageMapper(target_package=package)
    pipeline = AnalysisPipeline(config=cfg, target_package=package, mapper=mapper)
    run_started_at = datetime.now(timezone.utc)
    crash_after: datetime | None = None
    if adb_bin is not None:
        dev_now = get_device_timestamp(adb_bin, serial=serial)
        if dev_now is not None:
            crash_after = dev_now - timedelta(seconds=3)

    session_log_writer: SessionLogWriter | None = None
    session_log_file_str: str | None = None
    prior_stored_lines = 0
    if use_session and session_name:
        sess_slug = active_session.session_id if active_session else sanitize_session_id(session_name)
        log_path = session_log_path(cfg.sessions_dir, sess_slug)
        session_log_writer = SessionLogWriter(log_path, fresh=fresh)
        session_log_file_str = str(log_path)
        if not fresh and active_session is not None:
            prior_stored_lines = active_session.stored_log_lines

    crash_checkpoint_count = active_session.crash_checkpoints if active_session is not None else 0

    def _total_stored_log_lines() -> int:
        return prior_stored_lines + (session_log_writer.lines_written if session_log_writer else 0)

    def _print_live_finding(finding: object) -> None:
        from logviper.models import Finding as FindingModel

        if not isinstance(finding, FindingModel):
            return
        ev = finding.evidence_lines[0].entry if finding.evidence_lines else None
        sev_style = _severity_style(finding.severity)
        val_disp = finding.matched_value if cfg.unmask else finding.matched_value_masked
        if len(val_disp) > 120:
            val_disp = val_disp[:117] + "..."
        out_console.print(
            f"[{sev_style}][{finding.severity.label.upper()}][/{sev_style}] "
            f"[cyan]{finding.rule_id}[/cyan] {finding.title} "
            f"(line={ev.line_no if ev else '-'}, tag={ev.tag if ev and ev.tag else '-'}): "
            f"[yellow]{val_disp}[/yellow]"
        )

    def _on_crash_checkpoint(snapshot: AnalysisResult) -> None:
        nonlocal crash_checkpoint_count
        out_console.print(
            "\n[bold red][CRASH AUTO-SAVE][/bold red] Target app crash detected — "
            "saving safety checkpoint to session and report..."
        )
        try:
            if session_log_writer is not None:
                session_log_writer.flush()
            if use_session and session_name:
                sess_copy = active_session.model_copy(deep=True) if active_session else None
                if sess_copy is not None:
                    sess_copy.crash_checkpoints = crash_checkpoint_count
                updated_snap, combined_snap = merge_result_into_session(
                    sess_copy,
                    snapshot,
                    session_name=session_name,
                    target_package=package,
                    serial=serial,
                    output_dir=cfg.output_dir,
                    config=cfg,
                    trigger="crash_checkpoint",
                    started_at=run_started_at,
                    record_run=False,
                    log_file=session_log_file_str,
                    stored_log_lines=_total_stored_log_lines(),
                )
                if sess_copy is None:
                    updated_snap.crash_checkpoints = crash_checkpoint_count + 1
                crash_checkpoint_count = updated_snap.crash_checkpoints
                save_session(updated_snap, cfg.sessions_dir)
                export_res = combined_snap
            else:
                crash_checkpoint_count += 1
                export_res = snapshot

            _export_reports(
                export_res,
                cfg,
                package,
                out_console,
                write_evidence_store=bool(getattr(args, "evidence_store", False)),
                evidence_passphrase=getattr(args, "evidence_passphrase", None),
            )
            out_console.print(
                "[accent]Crash checkpoint saved — continuing live logcat monitoring "
                "(press Ctrl+C to stop and finalize)...[/accent]"
            )
        except Exception as exc:
            out_console.print(
                f"[medium]Warning: crash checkpoint save failed ({exc}); continuing live capture...[/medium]"
            )

    duration_label = f"{duration_val}s" if duration_val is not None else "unlimited"
    out_console.print(
        Panel(
            f"Streaming live logcat for [brand]{package}[/brand] "
            f"(serial={serial or 'default'}, buffers={args.buffers}, duration={duration_label}"
            f"{f', session={session_name}' if use_session and session_name else ''}). "
            "Press [bold]Ctrl+C[/bold] anytime to finalize the report.",
            border_style="bright_cyan",
        )
    )

    prev_sigint = signal.getsignal(signal.SIGINT)
    sig_state = {"stopping": False}

    def _handle_sigint(signum: int, frame: object) -> None:
        if not sig_state["stopping"]:
            sig_state["stopping"] = True
            out_console.print("\n[yellow]Stopping live capture and finalizing report...[/yellow]")
            source.stop()
        else:
            out_console.print("[dim yellow]Finalizing report, please wait...[/dim yellow]")

    signal.signal(signal.SIGINT, _handle_sigint)
    try:
        try:
            result = pipeline.run(
                source.read_entries(mapper=mapper),
                preview_limit=args.preview,
                on_finding=_print_live_finding,
                on_crash=_on_crash_checkpoint,
                crash_after=crash_after,
                on_entry=session_log_writer.write_entry if session_log_writer is not None else None,
            )
        finally:
            source.stop()
            if session_log_writer is not None:
                session_log_writer.close()

        if not sig_state["stopping"]:
            stop_reason = getattr(source, "stop_reason", None)
            if stop_reason == "duration_reached":
                out_console.print(
                    f"\n[yellow]Capture duration limit ({duration_val}s) reached; finalizing report...[/yellow]"
                )
            elif stop_reason == "max_reconnects":
                out_console.print(
                    "\n[yellow]Lost connection to adb logcat after repeated reconnect attempts; finalizing report...[/yellow]"
                )
            elif stop_reason == "eof":
                out_console.print(
                    "\n[yellow]adb logcat stream ended (EOF); finalizing report...[/yellow]"
                )

        if use_session and session_name:
            run_trigger = "manual_stop" if sig_state["stopping"] else "completed"
            if active_session is not None:
                active_session.crash_checkpoints = max(
                    active_session.crash_checkpoints, crash_checkpoint_count
                )
            updated_session, combined_result = merge_result_into_session(
                active_session,
                result,
                session_name=session_name,
                target_package=package,
                serial=serial,
                output_dir=cfg.output_dir,
                config=cfg,
                trigger=run_trigger,
                started_at=run_started_at,
                record_run=True,
                log_file=session_log_file_str,
                stored_log_lines=_total_stored_log_lines(),
            )
            if updated_session.crash_checkpoints < crash_checkpoint_count:
                updated_session.crash_checkpoints = crash_checkpoint_count
            sess_path = save_session(updated_session, cfg.sessions_dir)
            result = combined_result
            out_console.print(
                f"[accent]Saved session '[bold]{updated_session.name}[/bold]' "
                f"(run #{len(updated_session.runs)}, {len(result.findings)} unique finding(s) / "
                f"{sum(f.occurrences for f in result.findings)} total hits, "
                f"{updated_session.stored_log_lines} log line(s))[/accent] -> {sess_path.resolve()}"
            )

        if "console" in [f.lower() for f in cfg.output_formats]:
            _render_analysis_output(
                result,
                cfg,
                {f"adb://{serial or 'default'}": "threadtime"},
                package,
                args.preview,
                out_console,
            )
        _export_reports(
            result,
            cfg,
            package,
            out_console,
            write_evidence_store=bool(getattr(args, "evidence_store", False)),
            evidence_passphrase=getattr(args, "evidence_passphrase", None),
        )
    finally:
        signal.signal(signal.SIGINT, prev_sigint)
    return 0


def _handle_rules(args: argparse.Namespace, cfg: LogViperConfig, out_console: Console) -> int:
    action = getattr(args, "rules_action", None)
    extra_dirs = list(cfg.rules_dirs)
    if getattr(args, "rules_dir", None):
        extra_dirs.append(args.rules_dir)

    if action == "list" or action is None:
        only = _split_csv(getattr(args, "only", None))
        rules = load_rules(extra_dirs=extra_dirs, only_categories=only)
        tbl = Table(
            title=f"LogViper Detection Rules ({len(rules)})",
            border_style="bright_cyan",
            header_style="bold bright_cyan",
        )
        tbl.add_column("ID", style="cyan")
        tbl.add_column("Severity", justify="center")
        tbl.add_column("Category", style="bright_green")
        tbl.add_column("Type", style="dim white")
        tbl.add_column("Title", style="white")
        for r in rules:
            tbl.add_row(
                r.id,
                Text(r.severity.label.upper(), style=_severity_style(r.severity)),
                r.category,
                r.match.type,
                r.title,
            )
        out_console.print(tbl)
        return 0

    if action == "lint":
        res = lint_rules(extra_dirs=extra_dirs)
        if res.issues:
            issue_tbl = Table(
                title="Rule Lint Issues",
                border_style="red",
                header_style="bold red",
            )
            issue_tbl.add_column("Level")
            issue_tbl.add_column("Rule ID")
            issue_tbl.add_column("File")
            issue_tbl.add_column("Message")
            for issue in res.issues:
                issue_tbl.add_row(issue.level.upper(), issue.rule_id or "-", issue.file_path, issue.message)
            out_console.print(issue_tbl)

        border = "green" if res.is_clean else "red"
        status_text = "[accent]PASS[/accent]" if res.is_clean else "[critical]FAIL[/critical]"
        out_console.print(
            Panel(
                f"{status_text} Checked {res.total_rules} rule(s) across {res.total_files} file(s): "
                f"{res.error_count} error(s), {res.warning_count} warning(s).",
                border_style=border,
            )
        )
        return 0 if res.is_clean else 1

    if action == "test":
        sample_path = Path(args.sample)
        src = FileLogSource(sample_path, default_year=cfg.default_year, max_line_bytes=cfg.max_line_bytes)
        mapper = PidPackageMapper()
        rules = load_rules(extra_dirs=extra_dirs)
        pipeline = AnalysisPipeline(config=cfg, rules=rules, mapper=mapper)
        result = pipeline.run(src.read_entries())
        _render_analysis_output(
            result,
            cfg,
            {sample_path.name: src.detected_format},
            None,
            0,
            out_console,
        )
        return 0

    if action == "new":
        skeleton = generate_rule_skeleton(args.rule_id)
        if getattr(args, "out_file", None):
            out_path = Path(args.out_file)
            out_path.write_text(skeleton, encoding="utf-8")
            out_console.print(f"[accent]Wrote rule skeleton to[/accent] {out_path}")
        else:
            out_console.print(skeleton)
        return 0

    return 0


def _handle_diff(args: argparse.Namespace, out_console: Console) -> int:
    diff = diff_reports(args.old_report, args.new_report)
    summary = Table(
        title="LogViper Retest Diff Summary",
        border_style="bright_cyan",
        header_style="bold bright_cyan",
    )
    summary.add_column("Status", style="bold white")
    summary.add_column("Count", justify="right")
    summary.add_row("[high]New Findings[/high]", str(len(diff.new_findings)))
    summary.add_row("[accent]Fixed Findings[/accent]", str(len(diff.fixed_findings)))
    summary.add_row("[dim white]Unchanged Findings[/dim white]", str(len(diff.unchanged_findings)))
    out_console.print(summary)

    for label, style, items in (
        ("New Findings", "red", diff.new_findings),
        ("Fixed Findings", "green", diff.fixed_findings),
    ):
        if not items:
            continue
        tbl = Table(title=label, border_style=style, header_style=f"bold {style}")
        tbl.add_column("Rule", style="cyan")
        tbl.add_column("Severity")
        tbl.add_column("Title", style="white")
        for item in items:
            tbl.add_row(
                str(item.get("rule_id", "")),
                str(item.get("severity", "")).upper(),
                str(item.get("title", "")),
            )
        out_console.print(tbl)

    if args.diff_out:
        out_p = Path(args.diff_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(
            json.dumps(
                {
                    "old_report": diff.old_report,
                    "new_report": diff.new_report,
                    "new_findings": diff.new_findings,
                    "fixed_findings": diff.fixed_findings,
                    "unchanged_findings": diff.unchanged_findings,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        out_console.print(f"[accent]Wrote diff JSON to[/accent] {out_p}")
    return 0


def _handle_redact(args: argparse.Namespace, cfg: LogViperConfig, out_console: Console) -> int:
    stats = redact_log_file(args.log_file, args.out, config=cfg)
    tbl = Table(
        title="Log Redaction Summary",
        border_style="bright_green",
        header_style="bold bright_green",
    )
    tbl.add_column("Metric", style="bold white")
    tbl.add_column("Value", style="bright_cyan")
    tbl.add_row("Input Log", stats.input_path)
    tbl.add_row("Sanitized Output", stats.output_path)
    tbl.add_row("Total Lines", str(stats.total_lines))
    tbl.add_row("Redacted Lines", str(stats.redacted_lines))
    tbl.add_row("Values Masked", str(stats.values_masked))
    out_console.print(tbl)
    return 0


def _handle_sessions(args: argparse.Namespace, cfg: LogViperConfig, out_console: Console) -> int:
    action = getattr(args, "sessions_action", None) or "list"
    if action == "list":
        saved = list_saved_sessions(cfg.sessions_dir)
        if not saved:
            out_console.print(f"[muted]No saved sessions found in {Path(cfg.sessions_dir).resolve()}.[/muted]")
            return 0
        _render_sessions_table(saved, out_console)
        return 0

    if action == "delete":
        with_reports = bool(getattr(args, "with_reports", False))
        if getattr(args, "delete_all", False):
            removed = delete_all_sessions(cfg.sessions_dir, delete_reports=with_reports)
            out_console.print(
                f"[accent]Deleted {len(removed)} session(s) from {Path(cfg.sessions_dir).resolve()}.[/accent]"
            )
            return 0
        target = getattr(args, "session_target", None)
        if not target:
            raise ValueError("Specify a session name/ID or pass --all to delete all sessions.")
        deleted = delete_session(str(target), cfg.sessions_dir, delete_reports=with_reports)
        if deleted is None:
            raise FileNotFoundError(f"Saved session not found: {target}")
        out_console.print(f"[accent]Deleted session '[bold]{deleted.name}[/bold]'.[/accent]")
        return 0

    return 0


def _handle_update(args: argparse.Namespace, out_console: Console) -> int:
    try:
        res = perform_update(
            check_only=bool(getattr(args, "check", False)),
            dry_run=bool(getattr(args, "dry_run", False)),
            repo_url=getattr(args, "repo_url", None),
            extras=getattr(args, "extras", None),
            reinstall=bool(getattr(args, "reinstall", False)),
            force=bool(getattr(args, "force", False)),
        )
    except RuntimeError as exc:
        out_console.print(f"[critical]Update failed:[/critical] {exc}")
        return 2

    tbl = Table(
        title="LogViper Update",
        border_style="bright_cyan",
        header_style="bold bright_cyan",
    )
    tbl.add_column("Field", style="bold white")
    tbl.add_column("Value", style="bright_green")
    tbl.add_row("Install Mode", res.install_info.mode)
    tbl.add_row("Version", res.install_info.version)
    if res.old_commit:
        tbl.add_row("Current Commit", res.old_commit)
    if res.remote_commit:
        tbl.add_row("Remote Commit", res.remote_commit)
    if res.new_commit and res.new_commit != res.old_commit:
        tbl.add_row("Updated Commit", res.new_commit)
    tbl.add_row("Source", res.install_info.repo_url)
    if res.commands_run:
        tbl.add_row("Commands", "\n".join(" ".join(c) for c in res.commands_run))
    tbl.add_row("Status", res.message or ("Updated" if res.updated else "Up to date"))
    out_console.print(tbl)
    return 0


def _maybe_prompt_first_run_paths(
    args: argparse.Namespace,
    cfg: LogViperConfig,
    out_console: Console,
) -> LogViperConfig:
    """On first interactive run, show OS default paths and let the user customize them."""
    if not _is_interactive_tty(out_console):
        return cfg
    if getattr(args, "dry_run", False) or getattr(args, "config_path", None) is not None:
        return cfg
    if has_user_paths_config():
        return cfg

    cmd = getattr(args, "command", None)
    if cmd not in (None, "live", "analyze", "bugreport"):
        return cfg
    explicit_out = getattr(args, "output_dir", None)
    explicit_sessions = getattr(args, "sessions_dir", None)
    if cmd == "live" and explicit_out is not None and explicit_sessions is not None:
        return cfg
    if cmd in ("analyze", "bugreport") and explicit_out is not None:
        return cfg

    default_rep = str(default_reports_dir())
    default_sess = str(default_sessions_dir())
    user_cfg = default_user_config_path()

    out_console.print(
        Panel(
            f"[bold]First-run storage setup[/bold]\n"
            f"Reports directory:       [bright_cyan]{default_rep}[/bright_cyan]\n"
            f"Logs & sessions dir:     [bright_cyan]{default_sess}[/bright_cyan]\n"
            f"Saved preferences file:  [dim]{user_cfg}[/dim]",
            title="Storage Paths",
            border_style="bright_cyan",
        )
    )

    try:
        ans = out_console.input(
            "[bold bright_cyan]Change default directory for reports and logs/sessions? [y/N]: [/bold bright_cyan]"
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return cfg

    chosen_out = default_rep
    chosen_sess = default_sess
    if ans in {"y", "yes"}:
        try:
            rep_in = out_console.input(
                f"[bold bright_cyan]Reports directory [{default_rep}]: [/bold bright_cyan]"
            ).strip()
            sess_in = out_console.input(
                f"[bold bright_cyan]Logs & sessions directory [{default_sess}]: [/bold bright_cyan]"
            ).strip()
        except (EOFError, KeyboardInterrupt):
            return cfg
        if rep_in:
            chosen_out = str(Path(rep_in).expanduser().resolve())
        if sess_in:
            chosen_sess = str(Path(sess_in).expanduser().resolve())

    saved_path = save_user_paths_config(chosen_out, chosen_sess)
    out_console.print(f"[accent]Storage paths saved to[/accent] {saved_path}")

    updates: dict[str, object] = {}
    if explicit_out is None:
        updates["output_dir"] = chosen_out
    if explicit_sessions is None:
        updates["sessions_dir"] = chosen_sess
    return cfg.model_copy(update=updates) if updates else cfg


def main(argv: Sequence[str] | None = None, out_console: Console | None = None) -> int:
    """CLI main entry point."""
    cleanup_stale_windows_exe_backup()
    active_console = out_console or console
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not args.no_banner:
        render_banner(active_console)

    if not args.command:
        if _is_interactive_tty(out_console):
            cfg = load_config(args.config_path)
            cfg = _maybe_prompt_first_run_paths(args, cfg, active_console)
            try:
                ans = active_console.input(
                    "[bold bright_cyan]Start live device capture and choose an installed app? [Y/n]: [/bold bright_cyan]"
                ).strip().lower()
            except (EOFError, KeyboardInterrupt):
                return 0
            if ans in {"", "y", "yes"}:
                live_args = argparse.Namespace(
                    command="live",
                    serial=None,
                    package=None,
                    buffers="main,system,crash,events",
                    duration=None,
                    adb_path=None,
                    strict_package=False,
                    include_all_processes=None,
                    rules_dir=None,
                    allowlist_path=None,
                    preview=0,
                    output_dir=None,
                    output_formats=None,
                    unmask=None,
                    evidence_store=False,
                    evidence_passphrase=None,
                    session=None,
                    no_session=False,
                    sessions_dir=None,
                    spawn=None,
                    fresh=False,
                    tail=1,
                    dry_run=args.dry_run,
                )
                try:
                    return _handle_live(live_args, cfg, active_console)
                except (AdbError, FileNotFoundError, ValueError, EvidenceStoreError) as exc:
                    active_console.print(f"[critical]Input error:[/critical] {exc}")
                    return 2
        parser.print_help()
        return 0

    overrides: dict[str, object] = {}
    if args.command == "analyze":
        overrides = {
            "min_severity": args.min_severity,
            "only_categories": _split_csv(args.only),
            "exclude_categories": _split_csv(args.exclude),
            "output_dir": args.output_dir,
            "output_formats": _split_csv(args.output_formats),
            "unmask": args.unmask,
            "context_lines": args.context_lines,
            "allowlist_path": args.allowlist_path,
            "attack_vector": args.attack_vector,
            "adb_path": args.adb_path,
            "workers": args.workers,
            "include_all_processes": args.include_all_processes,
        }
        if args.rules_dir:
            overrides["rules_dirs"] = [args.rules_dir]
        if args.plugins_dir:
            overrides["plugins_dirs"] = [args.plugins_dir]
    elif args.command == "live":
        overrides = {
            "output_dir": args.output_dir,
            "output_formats": _split_csv(args.output_formats),
            "unmask": args.unmask,
            "adb_path": args.adb_path,
            "include_all_processes": getattr(args, "include_all_processes", None),
            "sessions_dir": getattr(args, "sessions_dir", None),
        }
        if args.rules_dir:
            overrides["rules_dirs"] = [args.rules_dir]
        if args.allowlist_path:
            overrides["allowlist_path"] = args.allowlist_path
    elif args.command == "bugreport":
        overrides = {
            "output_dir": args.output_dir,
            "output_formats": _split_csv(args.output_formats),
            "unmask": args.unmask,
        }
        if args.rules_dir:
            overrides["rules_dirs"] = [args.rules_dir]
        if args.allowlist_path:
            overrides["allowlist_path"] = args.allowlist_path
    elif args.command == "sessions":
        overrides = {
            "sessions_dir": getattr(args, "sessions_dir", None),
        }

    try:
        cfg = load_config(args.config_path, overrides=overrides)
    except (FileNotFoundError, ValueError) as exc:
        active_console.print(f"[critical]Configuration error:[/critical] {exc}")
        return 2

    if args.verbose:
        active_console.print(
            f"[dim white]Loaded config: max_line_bytes={cfg.max_line_bytes}, "
            f"min_severity={cfg.min_severity.value}, unmask={cfg.unmask}, "
            f"attack_vector={cfg.attack_vector}[/dim white]"
        )

    if args.command in ("analyze", "bugreport", "live"):
        cfg = _maybe_prompt_first_run_paths(args, cfg, active_console)

    try:
        if args.command == "analyze":
            return _handle_analyze(args, cfg, active_console)
        if args.command == "bugreport":
            return _handle_bugreport(args, cfg, active_console)
        if args.command == "live":
            return _handle_live(args, cfg, active_console)
        if args.command == "rules":
            return _handle_rules(args, cfg, active_console)
        if args.command == "diff":
            return _handle_diff(args, active_console)
        if args.command == "redact":
            return _handle_redact(args, cfg, active_console)
        if args.command == "sessions":
            return _handle_sessions(args, cfg, active_console)
        if args.command == "update":
            return _handle_update(args, active_console)
    except (FileNotFoundError, NotADirectoryError, AdbError) as exc:
        active_console.print(f"[critical]Input error:[/critical] {exc}")
        return 2
    except (ValueError, EvidenceStoreError) as exc:
        active_console.print(f"[critical]Execution error:[/critical] {exc}")
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
