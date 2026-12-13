"""Self-contained interactive HTML dashboard reporter."""

from __future__ import annotations

from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from logviper import __version__
from logviper.config import LogViperConfig
from logviper.models import Severity
from logviper.pipeline import AnalysisResult
from logviper.report.common import (
    REMEDIATION_PACK,
    build_executive_summary,
    build_steps_to_reproduce,
)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def _build_donut_segments(sev_counts: dict[str, int]) -> list[dict[str, Any]]:
    total = sum(sev_counts.values())
    if total == 0:
        return []
    palette = [
        ("critical", "var(--crit)"),
        ("high", "var(--high)"),
        ("medium", "var(--med)"),
        ("low", "var(--low)"),
        ("info", "var(--info)"),
    ]
    segments: list[dict[str, Any]] = []
    # SVG circle stroke-dashoffset=25 starts at 12 o'clock
    cumulative = 0.0
    for key, color in palette:
        count = sev_counts.get(key, 0)
        if count <= 0:
            continue
        pct = (count / total) * 100.0
        offset = 25.0 - cumulative
        segments.append({"color": color, "dash": round(pct, 3), "offset": round(offset, 3)})
        cumulative += pct
    return segments


def render_html_report(
    result: AnalysisResult,
    config: LogViperConfig,
    target_package: str | None = None,
) -> str:
    """Render the self-contained interactive HTML dashboard using Jinja2 autoescaping."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "j2"]),
    )
    template = env.get_template("report.html.j2")

    sev_counter = Counter(f.severity.value for f in result.findings)
    sev_counts = {
        "critical": sev_counter["critical"],
        "high": sev_counter["high"],
        "medium": sev_counter["medium"],
        "low": sev_counter["low"],
        "info": sev_counter["info"],
    }

    cat_counter = Counter(f.category for f in result.findings)
    max_cat = max(cat_counter.values(), default=1)
    category_bars = [
        {"name": cat, "count": cnt, "pct": round((cnt / max_cat) * 100.0, 1)}
        for cat, cnt in cat_counter.most_common(10)
    ]

    tag_hits = [s for s in result.noisy_leakers if s.finding_hits > 0]
    max_tag = max((s.finding_hits for s in tag_hits), default=1)
    tag_bars = [
        {"name": s.tag, "count": s.finding_hits, "pct": round((s.finding_hits / max_tag) * 100.0, 1)}
        for s in tag_hits[:10]
    ]

    flows = sorted(
        {
            part.strip()
            for f in result.findings
            if f.flow_context
            for part in f.flow_context.split(",")
            if part.strip()
        }
    )
    categories = sorted({f.category for f in result.findings})

    finding_views: list[dict[str, Any]] = []
    for f in result.findings:
        val_disp = f.matched_value or f.matched_value_masked
        preview = val_disp if len(val_disp) <= 36 else val_disp[:33] + "..."
        ev_blocks = [
            {
                "source_file": ev.entry.source_file,
                "line_no": ev.entry.line_no,
                "tag": ev.entry.tag or "-",
                "buffer": ev.entry.buffer,
                "raw_line": ev.entry.raw_line,
                "before": [{"line_no": b.line_no, "raw_line": b.raw_line} for b in ev.context_before],
                "after": [{"line_no": a.line_no, "raw_line": a.raw_line} for a in ev.context_after],
            }
            for ev in f.evidence_lines[:5]
        ]
        finding_views.append(
            {
                "id": f.id,
                "rule_id": f.rule_id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity.value,
                "sev_rank": f.severity.rank,
                "confidence": f.confidence,
                "cvss_score": f.cvss_score,
                "cvss_vector": f.cvss_vector,
                "cwe": f.cwe,
                "owasp_masvs": f.owasp_masvs,
                "owasp_mastg_ref": f.owasp_mastg_ref,
                "occurrences": f.occurrences,
                "first_seen": f.first_seen.isoformat() if f.first_seen else "-",
                "last_seen": f.last_seen.isoformat() if f.last_seen else "-",
                "instance_count": len(f.instances) if f.instances else 1,
                "instances": [
                    {
                        "value": inst.value or inst.value_masked,
                        "value_hash": inst.value_hash,
                        "occurrences": inst.occurrences,
                        "first_seen": inst.first_seen.isoformat() if inst.first_seen else "-",
                        "last_seen": inst.last_seen.isoformat() if inst.last_seen else "-",
                        "timestamps": [ts.strftime("%Y-%m-%d %H:%M:%S") for ts in inst.timestamps[:10]],
                        "extra_ts": max(0, len(inst.timestamps) - 10),
                        "tags": inst.affected_tags,
                    }
                    for inst in f.instances
                ],
                "flow_context": f.flow_context,
                "affected_tags": f.affected_tags,
                "matched_value": val_disp,
                "matched_value_preview": preview,
                "matched_value_hash": f.matched_value_hash,
                "description": f.description,
                "impact": f.impact,
                "attack_scenario": f.attack_scenario,
                "remediation": f.remediation,
                "steps_to_reproduce": build_steps_to_reproduce(f, target_package),
                "evidence_blocks": ev_blocks,
            }
        )

    chain_views = [fv for fv in finding_views if fv["category"] == "correlation_chain"]

    timeline_views = [
        {
            "line_no": ev.line_no,
            "timestamp": ev.timestamp.strftime("%H:%M:%S.%f")[:-3] if ev.timestamp else None,
            "event_type": ev.event_type,
            "flow": ev.flow,
            "tag": ev.tag,
            "pid": ev.pid,
            "summary": ev.summary,
        }
        for ev in result.timeline_events[:300]
    ]

    return template.render(
        version=__version__,
        engagement_name=config.branding.engagement_name,
        client_name=config.branding.client_name,
        tester_name=config.branding.tester_name,
        assessment_date=config.branding.assessment_date or date.today().isoformat(),
        target_package=target_package,
        attack_vector=config.attack_vector,
        masked=not config.unmask,
        executive_summary=build_executive_summary(result, config),
        total_entries=result.telemetry.total_entries,
        sev_counts=sev_counts,
        donut_segments=_build_donut_segments(sev_counts),
        category_bars=category_bars,
        tag_bars=tag_bars,
        findings=finding_views,
        chain_findings=chain_views,
        chain_count=len(result.chain_findings),
        sessions=result.sessions,
        noisy_leakers=result.noisy_leakers[:25],
        timeline_events=timeline_views,
        categories=categories,
        flows=flows,
        remediation_pack=REMEDIATION_PACK,
    )


def write_html_report(
    result: AnalysisResult,
    config: LogViperConfig,
    output_path: str | Path,
    target_package: str | None = None,
) -> Path:
    """Write standalone HTML dashboard report to `output_path`."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        render_html_report(result, config, target_package=target_package),
        encoding="utf-8",
    )
    return target
