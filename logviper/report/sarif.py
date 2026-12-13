"""SARIF 2.1.0 report exporter for CI/CD and security scanning platforms."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from logviper import __version__
from logviper.models import Severity
from logviper.pipeline import AnalysisResult

SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def build_sarif_dict(result: AnalysisResult) -> dict[str, Any]:
    """Build a valid SARIF 2.1.0 dictionary from an AnalysisResult."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for f in result.findings:
        if f.rule_id not in rules_by_id:
            props: dict[str, Any] = {
                "tags": sorted(set([f.category, *f.cwe, *f.owasp_masvs, *f.tags])),
            }
            if f.cvss_score is not None:
                props["security-severity"] = f"{f.cvss_score:.1f}"

            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description or f.title},
                "help": {
                    "text": (
                        f"Impact: {f.impact}\nRemediation: {f.remediation}"
                        if (f.impact or f.remediation)
                        else f.title
                    )
                },
                "defaultConfiguration": {"level": _sarif_level(f.severity)},
                "properties": props,
            }

        ev = f.evidence_lines[0].entry if f.evidence_lines else None
        uri = ev.source_file if ev and ev.source_file else "logcat.log"
        start_line = ev.line_no if ev and ev.line_no >= 1 else 1
        val_display = f.matched_value or f.matched_value_masked

        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {
                    "text": (
                        f"[{f.severity.label.upper()}] {f.title} "
                        f"(value={val_display}, occurrences={f.occurrences}, "
                        f"flow={f.flow_context or 'unknown'})"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": start_line},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": f.matched_value_hash or f.id,
                },
                "properties": {
                    "findingId": f.id,
                    "severity": f.severity.value,
                    "confidence": f.confidence,
                    "cvssVector": f.cvss_vector,
                    "cvssScore": f.cvss_score,
                    "cwe": f.cwe,
                    "owaspMasvs": f.owasp_masvs,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "LogViper",
                        "version": __version__,
                        "informationUri": "https://mas.owasp.org/MASTG/",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def write_sarif_report(result: AnalysisResult, output_path: str | Path) -> Path:
    """Write SARIF 2.1.0 output to `output_path`."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = build_sarif_dict(result)
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return target
