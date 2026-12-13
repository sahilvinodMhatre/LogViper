"""Deterministic JSON report exporter for LogViper."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from logviper import __version__
from logviper.config import LogViperConfig
from logviper.models import Finding, LogEntry
from logviper.pipeline import AnalysisResult
from logviper.report.common import (
    REMEDIATION_PACK,
    build_executive_summary,
    build_steps_to_reproduce,
    compute_report_hash,
)


def _serialize_entry(entry: LogEntry) -> dict[str, Any]:
    return {
        "line_no": entry.line_no,
        "source_file": entry.source_file,
        "timestamp": entry.timestamp.isoformat() if entry.timestamp else None,
        "pid": entry.pid,
        "tid": entry.tid,
        "level": entry.level.value if entry.level else None,
        "tag": entry.tag,
        "message": entry.message,
        "buffer": entry.buffer,
        "package": entry.package,
        "is_continuation": entry.is_continuation,
        "truncated": entry.truncated,
    }


def _serialize_finding(
    finding: Finding,
    target_package: str | None = None,
) -> dict[str, Any]:
    return {
        "id": finding.id,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "category": finding.category,
        "severity": finding.severity.value,
        "confidence": finding.confidence,
        "cvss_vector": finding.cvss_vector,
        "cvss_score": finding.cvss_score,
        "cwe": finding.cwe,
        "owasp_masvs": finding.owasp_masvs,
        "owasp_mastg_ref": finding.owasp_mastg_ref,
        "matched_value": finding.matched_value,
        "matched_value_masked": finding.matched_value_masked,
        "matched_value_hash": finding.matched_value_hash,
        "first_seen": finding.first_seen.isoformat() if finding.first_seen else None,
        "last_seen": finding.last_seen.isoformat() if finding.last_seen else None,
        "occurrences": finding.occurrences,
        "occurrence_timestamps": [ts.isoformat() for ts in finding.occurrence_timestamps],
        "instance_count": len(finding.instances) if finding.instances else 1,
        "instances": [
            {
                "value": inst.value or inst.value_masked,
                "value_masked": inst.value_masked,
                "value_hash": inst.value_hash,
                "occurrences": inst.occurrences,
                "first_seen": inst.first_seen.isoformat() if inst.first_seen else None,
                "last_seen": inst.last_seen.isoformat() if inst.last_seen else None,
                "timestamps": [ts.isoformat() for ts in inst.timestamps],
                "affected_tags": inst.affected_tags,
                "affected_pids": inst.affected_pids,
                "flow_contexts": inst.flow_contexts,
                "line_numbers": inst.line_numbers,
            }
            for inst in finding.instances
        ],
        "affected_tags": finding.affected_tags,
        "affected_pids": finding.affected_pids,
        "flow_context": finding.flow_context,
        "description": finding.description,
        "impact": finding.impact,
        "remediation": finding.remediation,
        "attack_scenario": finding.attack_scenario,
        "steps_to_reproduce": build_steps_to_reproduce(finding, target_package),
        "references": finding.references,
        "tags": finding.tags,
        "metadata": finding.metadata,
        "evidence_lines": [
            {
                "entry": _serialize_entry(ev.entry),
                "context_before": [_serialize_entry(b) for b in ev.context_before],
                "context_after": [_serialize_entry(a) for a in ev.context_after],
            }
            for ev in finding.evidence_lines
        ],
    }


def build_json_report_dict(
    result: AnalysisResult,
    config: LogViperConfig,
    target_package: str | None = None,
) -> dict[str, Any]:
    """Assemble the full structured JSON report dictionary with deterministic hash."""
    core_payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "tool": {"name": "LogViper", "version": __version__},
        "target_package": target_package,
        "attack_vector": config.attack_vector,
        "masked": not config.unmask,
        "branding": config.branding.model_dump(),
        "executive_summary": build_executive_summary(result, config),
        "telemetry": {
            "total_entries": result.telemetry.total_entries,
            "multiline_count": result.telemetry.multiline_count,
            "truncated_count": result.telemetry.truncated_count,
            "level_counts": dict(sorted(result.telemetry.level_counts.items())),
            "buffer_counts": dict(sorted(result.telemetry.buffer_counts.items())),
            "raw_finding_count": result.raw_finding_count,
            "unique_finding_count": len(result.findings),
            "correlation_chain_count": len(result.chain_findings),
            "session_count": len(result.sessions),
        },
        "pid_mappings": {str(k): v for k, v in sorted(result.pid_mappings.items())},
        "sessions": [
            {
                "token_hash": s.token_hash,
                "token_display": s.token_display,
                "token_type": s.token_type,
                "first_seen": s.first_seen.isoformat() if s.first_seen else None,
                "last_seen": s.last_seen.isoformat() if s.last_seen else None,
                "duration_seconds": s.duration_seconds,
                "occurrences": s.occurrences,
                "exposed_tags": s.exposed_tags,
                "exposed_pids": s.exposed_pids,
                "flows": s.flows,
                "rule_ids": s.rule_ids,
                "line_numbers": s.line_numbers,
            }
            for s in result.sessions
        ],
        "noisy_leakers": [asdict(stat) for stat in result.noisy_leakers],
        "debug_bursts": [
            {
                "start_line": b.start_line,
                "end_line": b.end_line,
                "start_time": b.start_time.isoformat(),
                "end_time": b.end_time.isoformat(),
                "line_count": b.line_count,
                "dominant_tag": b.dominant_tag,
            }
            for b in result.debug_bursts
        ],
        "timeline_events": [
            {
                "line_no": ev.line_no,
                "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                "event_type": ev.event_type,
                "tag": ev.tag,
                "pid": ev.pid,
                "package": ev.package,
                "flow": ev.flow,
                "summary": ev.summary,
            }
            for ev in result.timeline_events
        ],
        "findings": [_serialize_finding(f, target_package) for f in result.findings],
        "remediation_pack": [asdict(item) for item in REMEDIATION_PACK],
    }

    report_hash = compute_report_hash(core_payload)
    return {
        **core_payload,
        "report_hash": report_hash,
        "generated_at": config.branding.assessment_date or date.today().isoformat(),
        "generated_utc": datetime.now(timezone.utc).isoformat(),
    }


def write_json_report(
    result: AnalysisResult,
    config: LogViperConfig,
    output_path: str | Path,
    target_package: str | None = None,
) -> Path:
    """Write formatted JSON report to `output_path`."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = build_json_report_dict(result, config, target_package=target_package)
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return target
