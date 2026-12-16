"""Persistent assessment session storage and cross-session cumulative merging."""

from __future__ import annotations

import json
import re
import shutil
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from logviper.config import LogViperConfig, default_reports_dir, default_sessions_dir
from logviper.correlate.session import reconstruct_sessions
from logviper.correlate.timeline import DebugBurstAnomaly, TagNoiseStat, TimelineEvent
from logviper.models import Finding, LogEntry, Severity
from logviper.pipeline import AnalysisResult, PipelineTelemetry
from logviper.scoring.cvss import enrich_standards_and_cvss
from logviper.scoring.dedupe import merge_findings
from logviper.scoring.severity import adjust_finding_severity

_SAFE_SESSION_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_session_id(name: str) -> str:
    """Normalize a user-provided session name into a safe filename stem."""
    cleaned = _SAFE_SESSION_RE.sub("_", name.strip()).strip("._-")
    return cleaned or datetime.now(timezone.utc).strftime("session_%Y%m%d_%H%M%S")


class AssessmentRunRecord(BaseModel):
    """Metadata summary of one capture/analysis run inside a persistent session."""

    run_no: int
    started_at: datetime
    ended_at: datetime
    trigger: str = "completed"
    entries_scanned: int = 0
    raw_hits: int = 0
    unique_findings_total: int = 0
    total_occurrences: int = 0


class SavedSession(BaseModel):
    """Persistent multi-run LogViper security assessment session."""

    schema_version: str = "1.0.0"
    session_id: str
    name: str
    target_package: str | None = None
    serial: str | None = None
    output_dir: str = Field(default_factory=lambda: str(default_reports_dir()))
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    total_entries_scanned: int = 0
    total_raw_hits: int = 0
    crash_checkpoints: int = 0
    log_file: str | None = None
    stored_log_lines: int = 0
    level_counts: dict[str, int] = Field(default_factory=dict)
    buffer_counts: dict[str, int] = Field(default_factory=dict)
    pid_mappings: dict[int, str] = Field(default_factory=dict)
    runs: list[AssessmentRunRecord] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    timeline_events: list[dict[str, Any]] = Field(default_factory=list)
    debug_bursts: list[dict[str, Any]] = Field(default_factory=list)


def _session_file(sessions_dir: str | Path, session_id: str) -> Path:
    return Path(sessions_dir) / f"{sanitize_session_id(session_id)}.json"


def session_log_path(sessions_dir: str | Path, session_id: str) -> Path:
    """Return the raw log file path associated with `session_id`."""
    return Path(sessions_dir) / f"{sanitize_session_id(session_id)}.log"


class SessionLogWriter:
    """Line-buffered streaming writer storing real captured logs for a session."""

    def __init__(self, path: str | Path, *, fresh: bool = False) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        mode = "w" if fresh else "a"
        self._fh = self.path.open(mode, buffering=1, encoding="utf-8", errors="replace")
        self.lines_written = 0

    def write_entry(self, entry: LogEntry) -> None:
        """Append the real raw log line from `entry` to the session log file."""
        raw = entry.raw_line if entry.raw_line else entry.message
        if not raw:
            return
        self._fh.write(raw)
        if not raw.endswith("\n"):
            self._fh.write("\n")
        self.lines_written += 1

    def flush(self) -> None:
        """Flush buffered writes to disk."""
        if not self._fh.closed:
            self._fh.flush()

    def close(self) -> None:
        """Flush and close the underlying log file."""
        if not self._fh.closed:
            try:
                self._fh.flush()
            finally:
                self._fh.close()


def list_saved_sessions(sessions_dir: str | Path) -> list[SavedSession]:
    """List saved assessment sessions sorted by most recently updated."""
    root = Path(sessions_dir)
    if not root.is_dir():
        return []
    sessions: list[SavedSession] = []
    for path in sorted(root.glob("*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
            sessions.append(SavedSession.model_validate(raw))
        except Exception:
            continue
    sessions.sort(key=lambda s: s.updated_at, reverse=True)
    return sessions


def load_session(session_name_or_id: str, sessions_dir: str | Path) -> SavedSession | None:
    """Load an existing session by exact ID, filename stem, or case-insensitive name."""
    direct = _session_file(sessions_dir, session_name_or_id)
    if direct.is_file():
        raw = json.loads(direct.read_text(encoding="utf-8", errors="replace"))
        return SavedSession.model_validate(raw)

    target_low = session_name_or_id.strip().lower()
    for sess in list_saved_sessions(sessions_dir):
        if sess.session_id.lower() == target_low or sess.name.lower() == target_low:
            return sess
    return None


def save_session(session: SavedSession, sessions_dir: str | Path) -> Path:
    """Atomically write `session` JSON state to `sessions_dir`."""
    root = Path(sessions_dir)
    root.mkdir(parents=True, exist_ok=True)
    out_path = _session_file(root, session.session_id)
    tmp_path = out_path.with_suffix(".json.tmp")
    tmp_path.write_text(session.model_dump_json(indent=2), encoding="utf-8")
    tmp_path.replace(out_path)
    return out_path


def _is_dedicated_session_report_dir(
    report_dir: Path,
    session_id: str,
    other_sessions: list[SavedSession],
) -> bool:
    """Return True if `report_dir` appears exclusive to `session_id` and safe to remove."""
    try:
        resolved = report_dir.resolve()
    except OSError:
        return False
    if not resolved.is_dir():
        return False
    # Never delete CWD, home, or generic top-level report/session root directories
    if resolved in {
        Path.cwd().resolve(),
        Path.home().resolve(),
        Path("report").resolve(),
        default_reports_dir().resolve(),
        default_sessions_dir().resolve(),
    }:
        return False
    if any(
        s.session_id != session_id and Path(s.output_dir).resolve() == resolved
        for s in other_sessions
    ):
        return False
    return resolved.name.lower() == sanitize_session_id(session_id).lower()


def delete_session(
    session_name_or_id: str,
    sessions_dir: str | Path,
    *,
    delete_reports: bool = False,
) -> SavedSession | None:
    """Delete a saved session's JSON state, real raw log file, and optionally its report folder."""
    target = load_session(session_name_or_id, sessions_dir)
    if target is None:
        return None

    json_path = _session_file(sessions_dir, target.session_id)
    if json_path.is_file():
        json_path.unlink()

    candidate_logs = {session_log_path(sessions_dir, target.session_id)}
    if target.log_file:
        candidate_logs.add(Path(target.log_file))
    for log_p in candidate_logs:
        if log_p.is_file():
            log_p.unlink()

    if delete_reports and target.output_dir:
        remaining = list_saved_sessions(sessions_dir)
        out_p = Path(target.output_dir)
        if _is_dedicated_session_report_dir(out_p, target.session_id, remaining):
            shutil.rmtree(out_p, ignore_errors=True)

    return target


def delete_all_sessions(
    sessions_dir: str | Path,
    *,
    delete_reports: bool = False,
) -> list[SavedSession]:
    """Delete all saved sessions in `sessions_dir` and return the removed sessions."""
    existing = list_saved_sessions(sessions_dir)
    removed: list[SavedSession] = []
    for sess in existing:
        deleted = delete_session(sess.session_id, sessions_dir, delete_reports=delete_reports)
        if deleted is not None:
            removed.append(deleted)
    return removed


def _rebuild_noisy_leakers(findings: list[Finding]) -> list[TagNoiseStat]:
    tag_hits: Counter[str] = Counter()
    tag_max: dict[str, Severity] = {}
    for f in findings:
        for t in f.affected_tags or ["<untagged>"]:
            tag_hits[t] += f.occurrences
            prev = tag_max.get(t)
            if prev is None or f.severity.rank > prev.rank:
                tag_max[t] = f.severity
    stats = [
        TagNoiseStat(
            tag=tag,
            total_lines=0,
            debug_verbose_lines=0,
            finding_hits=hits,
            highest_severity=tag_max[tag].value if tag in tag_max else None,
        )
        for tag, hits in tag_hits.items()
    ]
    stats.sort(key=lambda s: (-s.finding_hits, s.tag))
    return stats


def _serialize_timeline_event(ev: TimelineEvent) -> dict[str, Any]:
    return {
        "line_no": ev.line_no,
        "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
        "event_type": ev.event_type,
        "tag": ev.tag,
        "pid": ev.pid,
        "package": ev.package,
        "flow": ev.flow,
        "summary": ev.summary,
    }


def _deserialize_timeline_event(data: dict[str, Any]) -> TimelineEvent:
    ts_raw = data.get("timestamp")
    ts = datetime.fromisoformat(ts_raw) if isinstance(ts_raw, str) and ts_raw else None
    return TimelineEvent(
        line_no=int(data.get("line_no", 0)),
        timestamp=ts,
        event_type=str(data.get("event_type", "event")),
        tag=str(data.get("tag", "")),
        pid=int(data["pid"]) if data.get("pid") is not None else None,
        package=data.get("package"),
        flow=data.get("flow"),
        summary=str(data.get("summary", "")),
    )


def _serialize_burst(b: DebugBurstAnomaly) -> dict[str, Any]:
    return {
        "dominant_tag": b.dominant_tag,
        "start_time": b.start_time.isoformat(),
        "end_time": b.end_time.isoformat(),
        "line_count": b.line_count,
        "start_line": b.start_line,
        "end_line": b.end_line,
    }


def _deserialize_burst(data: dict[str, Any]) -> DebugBurstAnomaly:
    return DebugBurstAnomaly(
        dominant_tag=str(data.get("dominant_tag", "")),
        start_time=datetime.fromisoformat(str(data["start_time"])),
        end_time=datetime.fromisoformat(str(data["end_time"])),
        line_count=int(data.get("line_count", 0)),
        start_line=int(data.get("start_line", 0)),
        end_line=int(data.get("end_line", 0)),
    )


def merge_result_into_session(
    session: SavedSession | None,
    new_result: AnalysisResult,
    *,
    session_name: str,
    target_package: str | None,
    serial: str | None,
    output_dir: str,
    config: LogViperConfig,
    trigger: str = "completed",
    started_at: datetime | None = None,
    record_run: bool = True,
    log_file: str | None = None,
    stored_log_lines: int | None = None,
) -> tuple[SavedSession, AnalysisResult]:
    """Merge `new_result` into `session` (deduplicating and sublisting instances) and return combined AnalysisResult."""
    now = datetime.now(timezone.utc)
    if session is None:
        sid = sanitize_session_id(session_name)
        session = SavedSession(
            session_id=sid,
            name=session_name,
            target_package=target_package,
            serial=serial,
            output_dir=output_dir,
            created_at=started_at or now,
            updated_at=now,
        )

    merged = merge_findings(session.findings, new_result.findings)
    scored: list[Finding] = []
    for f in merged:
        f.severity = adjust_finding_severity(f)
        enrich_standards_and_cvss(f, attack_vector=config.attack_vector)
        if f.severity.rank >= config.min_severity.rank:
            scored.append(f)

    scored.sort(
        key=lambda f: (
            -f.severity.rank,
            -f.confidence,
            f.rule_id,
            f.evidence_lines[0].entry.line_no if f.evidence_lines else 0,
        )
    )
    for idx, f in enumerate(scored, start=1):
        f.id = f"LV-{idx:05d}"

    merged_pids = {**session.pid_mappings, **new_result.pid_mappings}
    merged_levels = Counter(session.level_counts)
    merged_levels.update(new_result.telemetry.level_counts)
    merged_buffers = Counter(session.buffer_counts)
    merged_buffers.update(new_result.telemetry.buffer_counts)

    existing_tl = [ _deserialize_timeline_event(item) for item in session.timeline_events ]
    combined_tl = [*existing_tl, *new_result.timeline_events][-400:]

    existing_bursts = [ _deserialize_burst(item) for item in session.debug_bursts ]
    combined_bursts = [*existing_bursts, *new_result.debug_bursts][-100:]

    # Build cumulative AnalysisResult for reporters
    combined_telemetry = PipelineTelemetry(
        total_entries=session.total_entries_scanned + new_result.telemetry.total_entries,
        multiline_count=new_result.telemetry.multiline_count,
        truncated_count=new_result.telemetry.truncated_count,
        level_counts=merged_levels,
        buffer_counts=merged_buffers,
        tag_counts=new_result.telemetry.tag_counts,
        ownership_counts=new_result.telemetry.ownership_counts,
        preview_entries=new_result.telemetry.preview_entries,
    )

    sessions_summary = reconstruct_sessions(scored)
    noisy_leakers = new_result.noisy_leakers or _rebuild_noisy_leakers(scored)
    if session.findings and not new_result.findings:
        noisy_leakers = _rebuild_noisy_leakers(scored)
    elif session.findings:
        # Merge counts across cumulative scored findings
        rebuilt = _rebuild_noisy_leakers(scored)
        by_tag = {n.tag: n for n in new_result.noisy_leakers}
        for r in rebuilt:
            if r.tag in by_tag:
                r.total_lines = by_tag[r.tag].total_lines
                r.debug_verbose_lines = by_tag[r.tag].debug_verbose_lines
        noisy_leakers = rebuilt

    total_occurrences = sum(f.occurrences for f in scored)

    if record_run:
        run_no = len(session.runs) + 1
        session.runs.append(
            AssessmentRunRecord(
                run_no=run_no,
                started_at=started_at or now,
                ended_at=now,
                trigger=trigger,
                entries_scanned=new_result.telemetry.total_entries,
                raw_hits=new_result.raw_finding_count,
                unique_findings_total=len(scored),
                total_occurrences=total_occurrences,
            )
        )
        session.total_entries_scanned += new_result.telemetry.total_entries
        session.total_raw_hits += new_result.raw_finding_count
        session.level_counts = dict(merged_levels)
        session.buffer_counts = dict(merged_buffers)
        session.timeline_events = [_serialize_timeline_event(ev) for ev in combined_tl]
        session.debug_bursts = [_serialize_burst(b) for b in combined_bursts]

    if trigger == "crash_checkpoint":
        session.crash_checkpoints += 1

    if log_file is not None:
        session.log_file = log_file
    if stored_log_lines is not None:
        session.stored_log_lines = stored_log_lines

    session.findings = scored
    session.pid_mappings = merged_pids
    session.target_package = target_package or session.target_package
    session.serial = serial or session.serial
    session.output_dir = output_dir
    session.updated_at = now

    combined_result = AnalysisResult(
        findings=scored,
        raw_finding_count=session.total_raw_hits if record_run else (session.total_raw_hits + new_result.raw_finding_count),
        chain_findings=[f for f in scored if f.category == "correlation_chain"],
        sessions=sessions_summary,
        timeline_events=combined_tl,
        noisy_leakers=noisy_leakers,
        debug_bursts=combined_bursts,
        pid_mappings=merged_pids,
        telemetry=combined_telemetry,
    )
    return session, combined_result
