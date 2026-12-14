"""Ordered event timeline, debug burst anomalies, and noisiest-leakers analytics."""

from __future__ import annotations

import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime

from logviper.models import Finding, LogEntry, LogLevel

_APP_START_RE = re.compile(r"(?i)\b(?:Start proc|am_proc_start|Application\.onCreate)\b")
_ACTIVITY_RE = re.compile(
    r"(?i)(?:Displayed\s+([A-Za-z0-9._/]+)|START\s+u\d+\s+\{[^}]*cmp=([A-Za-z0-9._/]+))"
)
_NETWORK_RE = re.compile(r"(?i)(?:-->\s+(?:GET|POST|PUT|DELETE|PATCH)\s+\S+|https?://[^\s\"']+)")
_AUTH_RE = re.compile(
    r"(?i)\b(?:login|logout|authenticate|Bearer\s+|eyJ[A-Za-z0-9_-]+\.|BiometricPrompt|otp|pin)\b"
)
_CRASH_RE = re.compile(r"(?i)(?:FATAL EXCEPTION|SIGSEGV|SIGABRT|ANR in )")


_TIMELINE_PREFILTER_RE = re.compile(
    r"(?i)(?:FATAL EXCEPTION|SIGSEGV|SIGABRT|ANR in |Start proc|am_proc_start|Application\.onCreate"
    r"|Displayed\s+|cmp=|https?://|-->\s+(?:GET|POST|PUT|DELETE|PATCH)\s+"
    r"|\b(?:login|logout|authenticate|Bearer\s+|eyJ[A-Za-z0-9_-]+\.|BiometricPrompt|otp|pin)\b)"
)


@dataclass(slots=True)
class TimelineEvent:
    """Significant lifecycle, network, auth, or crash event on the timeline."""

    line_no: int
    timestamp: datetime | None
    event_type: str  # app_start | activity_transition | network_call | auth_event | crash
    tag: str
    pid: int | None
    package: str | None
    flow: str | None
    summary: str


@dataclass(slots=True)
class DebugBurstAnomaly:
    """Detected sudden burst of debug/verbose logging within a short time window."""

    start_line: int
    end_line: int
    start_time: datetime
    end_time: datetime
    line_count: int
    dominant_tag: str


@dataclass(slots=True)
class TagNoiseStat:
    """Per-tag volume and security-finding density ("noisiest leakers")."""

    tag: str
    total_lines: int
    debug_verbose_lines: int
    finding_hits: int
    highest_severity: str | None = None


class TimelineBuilder:
    """Collects timeline events, tag volume, and debug burst anomalies in streaming mode."""

    def __init__(
        self,
        burst_window_seconds: int = 5,
        burst_min_lines: int = 200,
        max_events: int = 5000,
    ) -> None:
        self.burst_window_seconds = burst_window_seconds
        self.burst_min_lines = burst_min_lines
        self.max_events = max_events

        self.events: list[TimelineEvent] = []
        self.tag_totals: Counter[str] = Counter()
        self.tag_debug_totals: Counter[str] = Counter()
        self.bursts: list[DebugBurstAnomaly] = []

        self._burst_window: deque[tuple[datetime, int, str]] = deque()
        self._last_burst_end_line: int = 0

    def observe(self, entry: LogEntry, flow: str | None = None) -> None:
        """Process one LogEntry for timeline events and statistical anomalies."""
        tag_name = entry.tag or "<untagged>"
        self.tag_totals[tag_name] += 1
        if entry.level in (LogLevel.VERBOSE, LogLevel.DEBUG):
            self.tag_debug_totals[tag_name] += 1
            if entry.timestamp is not None:
                self._track_burst(entry.timestamp, entry.line_no, tag_name)

        if len(self.events) >= self.max_events:
            return

        msg = entry.message
        if (
            entry.tag not in ("TOMBSTONE", "ANR", "am_proc_start")
            and _TIMELINE_PREFILTER_RE.search(msg) is None
        ):
            return

        event_type: str | None = None
        summary = msg[:140]

        if _CRASH_RE.search(msg) or entry.tag in ("TOMBSTONE", "ANR"):
            event_type = "crash"
        elif _APP_START_RE.search(msg) or entry.tag == "am_proc_start":
            event_type = "app_start"
        else:
            act_m = _ACTIVITY_RE.search(msg)
            if act_m:
                event_type = "activity_transition"
                comp = act_m.group(1) or act_m.group(2)
                summary = f"Activity -> {comp}"
            elif _NETWORK_RE.search(msg):
                event_type = "network_call"
            elif _AUTH_RE.search(msg):
                event_type = "auth_event"

        if event_type is not None:
            self.events.append(
                TimelineEvent(
                    line_no=entry.line_no,
                    timestamp=entry.timestamp,
                    event_type=event_type,
                    tag=tag_name,
                    pid=entry.pid,
                    package=entry.package,
                    flow=flow,
                    summary=summary.replace("\n", " "),
                )
            )

    def _track_burst(self, ts: datetime, line_no: int, tag_name: str) -> None:
        self._burst_window.append((ts, line_no, tag_name))
        while self._burst_window:
            oldest_ts, _, _ = self._burst_window[0]
            if (ts - oldest_ts).total_seconds() > self.burst_window_seconds:
                self._burst_window.popleft()
            else:
                break

        if (
            len(self._burst_window) >= self.burst_min_lines
            and self._burst_window[0][1] > self._last_burst_end_line
        ):
            dom_tag = Counter(item[2] for item in self._burst_window).most_common(1)[0][0]
            self.bursts.append(
                DebugBurstAnomaly(
                    start_line=self._burst_window[0][1],
                    end_line=line_no,
                    start_time=self._burst_window[0][0],
                    end_time=ts,
                    line_count=len(self._burst_window),
                    dominant_tag=dom_tag,
                )
            )
            self._last_burst_end_line = line_no

    def build_noisy_leakers(self, findings: list[Finding], limit: int = 15) -> list[TagNoiseStat]:
        """Rank tags by finding hits and total log volume."""
        tag_hits: Counter[str] = Counter()
        tag_max_sev: dict[str, str] = {}
        sev_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

        for f in findings:
            for t in f.affected_tags or ["<untagged>"]:
                tag_hits[t] += f.occurrences
                prev = tag_max_sev.get(t)
                if prev is None or f.severity.rank > sev_order.get(prev, -1):
                    tag_max_sev[t] = f.severity.value

        all_tags = set(tag_hits.keys()) | {t for t, _ in self.tag_totals.most_common(limit)}
        stats = [
            TagNoiseStat(
                tag=t,
                total_lines=self.tag_totals[t],
                debug_verbose_lines=self.tag_debug_totals[t],
                finding_hits=tag_hits[t],
                highest_severity=tag_max_sev.get(t),
            )
            for t in all_tags
        ]
        stats.sort(key=lambda s: (s.finding_hits, s.total_lines), reverse=True)
        return stats[:limit]
