"""Streaming log file redactor producing client-safe sanitized logcat dumps."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from logviper.config import LogViperConfig
from logviper.engine.matcher import RuleEngine
from logviper.engine.rule_loader import load_rules
from logviper.evidence.masker import redact_line
from logviper.models import LogEntry, LogLevel, RuleMask, Severity
from logviper.parsing.formats import detect_buffer_marker, detect_format, match_line_for_format

_REDACT_CATEGORIES: frozenset[str] = frozenset(
    {"authentication", "pii", "crypto", "network", "sdk", "business_logic"}
)


@dataclass(slots=True)
class RedactionStats:
    """Summary counts from a streaming log redaction run."""

    input_path: str
    output_path: str
    total_lines: int = 0
    redacted_lines: int = 0
    values_masked: int = 0


def redact_log_file(
    input_path: str | Path,
    output_path: str | Path,
    config: LogViperConfig | None = None,
) -> RedactionStats:
    """Produce a sanitized copy of `input_path` at `output_path` with secrets/PII masked."""
    src = Path(input_path)
    if not src.is_file():
        raise FileNotFoundError(f"Log file not found: {src}")
    dst = Path(output_path)
    dst.parent.mkdir(parents=True, exist_ok=True)

    cfg = (config or LogViperConfig()).model_copy(
        update={
            "context_lines": 0,
            "min_severity": Severity.INFO,
            "unmask": True,
        }
    )
    rules = [r for r in load_rules(extra_dirs=cfg.rules_dirs) if r.category in _REDACT_CATEGORIES and r.match.type != "sequence"]
    engine = RuleEngine(rules=rules, config=cfg)
    rule_masks: dict[str, RuleMask] = {r.id: r.mask for r in rules}

    with src.open("rb") as fh:
        head = [
            fh.readline().decode("utf-8", errors="replace")
            for _ in range(50)
        ]
    detection = detect_format([h for h in head if h], default_year=cfg.default_year)
    fmt = detection.detected_format
    year = cfg.default_year or 2026

    stats = RedactionStats(input_path=str(src), output_path=str(dst))

    with src.open("rb") as in_fh, dst.open("w", encoding="utf-8", newline="\n") as out_fh:
        for line_no, raw_bytes in enumerate(in_fh, start=1):
            stats.total_lines += 1
            raw_line = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")

            if not raw_line.strip() or detect_buffer_marker(raw_line) is not None:
                out_fh.write(raw_line + "\n")
                continue

            matched_hdr = match_line_for_format(raw_line, fmt, year)
            entry = LogEntry(
                line_no=line_no,
                source_file=str(src),
                timestamp=matched_hdr.timestamp if matched_hdr else None,
                pid=matched_hdr.pid if matched_hdr else None,
                tid=matched_hdr.tid if matched_hdr else None,
                level=matched_hdr.level if matched_hdr else LogLevel.INFO,
                tag=matched_hdr.tag if matched_hdr else "",
                message=matched_hdr.message if (matched_hdr and matched_hdr.message) else raw_line,
                raw_line=raw_line,
            )

            replacements: list[tuple[str, RuleMask | None]] = []
            for finding in engine.scan([entry]):
                val = finding.matched_value
                if val:
                    replacements.append((val, rule_masks.get(finding.rule_id)))

            if replacements:
                sanitized = redact_line(raw_line, replacements)
                stats.redacted_lines += 1
                stats.values_masked += len(replacements)
                out_fh.write(sanitized + "\n")
            else:
                out_fh.write(raw_line + "\n")

    return stats
