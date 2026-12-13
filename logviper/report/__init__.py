"""Report formatters (console, JSON, CSV, SARIF, Markdown, HTML, diff, redact)."""

from logviper.report.common import (
    REMEDIATION_PACK,
    RemediationSnippet,
    build_executive_summary,
    build_steps_to_reproduce,
    compute_report_hash,
)
from logviper.report.csv_out import write_csv_report
from logviper.report.diff import DiffResult, diff_reports
from logviper.report.html import render_html_report, write_html_report
from logviper.report.json_out import build_json_report_dict, write_json_report
from logviper.report.markdown import render_markdown_report, write_markdown_report
from logviper.report.redact import RedactionStats, redact_log_file
from logviper.report.sarif import build_sarif_dict, write_sarif_report

__all__ = [
    "DiffResult",
    "REMEDIATION_PACK",
    "RedactionStats",
    "RemediationSnippet",
    "build_executive_summary",
    "build_json_report_dict",
    "build_sarif_dict",
    "build_steps_to_reproduce",
    "compute_report_hash",
    "diff_reports",
    "redact_log_file",
    "render_html_report",
    "render_markdown_report",
    "write_csv_report",
    "write_html_report",
    "write_json_report",
    "write_markdown_report",
    "write_sarif_report",
]
