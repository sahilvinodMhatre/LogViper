"""CSV report exporter for pipeline and spreadsheet ingestion."""

from __future__ import annotations

import csv
from pathlib import Path

from logviper.pipeline import AnalysisResult

CSV_HEADERS: tuple[str, ...] = (
    "id",
    "rule_id",
    "title",
    "category",
    "severity",
    "cvss_score",
    "cvss_vector",
    "confidence",
    "occurrences",
    "flow_context",
    "cwe",
    "owasp_masvs",
    "owasp_mastg_ref",
    "affected_tags",
    "affected_pids",
    "first_seen",
    "last_seen",
    "line_numbers",
    "matched_value",
    "matched_value_hash",
)


def write_csv_report(result: AnalysisResult, output_path: str | Path) -> Path:
    """Export findings to a flat RFC-4180 CSV file."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    with target.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_HEADERS)
        for f in result.findings:
            line_nums = f.metadata.get("line_numbers") or [
                ev.entry.line_no for ev in f.evidence_lines
            ]
            writer.writerow(
                [
                    f.id,
                    f.rule_id,
                    f.title,
                    f.category,
                    f.severity.value,
                    f"{f.cvss_score:.1f}" if f.cvss_score is not None else "",
                    f.cvss_vector or "",
                    f.confidence,
                    f.occurrences,
                    f.flow_context or "",
                    ";".join(f.cwe),
                    ";".join(f.owasp_masvs),
                    ";".join(f.owasp_mastg_ref),
                    ";".join(f.affected_tags),
                    ";".join(str(p) for p in f.affected_pids),
                    f.first_seen.isoformat() if f.first_seen else "",
                    f.last_seen.isoformat() if f.last_seen else "",
                    ";".join(str(n) for n in line_nums),
                    f.matched_value or f.matched_value_masked,
                    f.matched_value_hash,
                ]
            )
    return target
