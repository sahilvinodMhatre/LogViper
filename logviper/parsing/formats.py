"""Android logcat format definitions, regexes, and auto-detection."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

from logviper.models import LogFormat, LogLevel

BUFFER_MARKER_RE = re.compile(
    r"^-{4,}\s+(?:beginning of|switch to)\s+(?P<buffer>[a-zA-Z0-9_-]+)\s*$"
)

# [ 12-13 14:22:01.123  1234: 5678 D/AuthMgr  ]
LONG_HEADER_RE = re.compile(
    r"^\[\s*"
    r"(?:(?P<year>\d{4})-)?"
    r"(?P<month>\d{2})-(?P<day>\d{2})\s+"
    r"(?P<hour>\d{2}):(?P<min>\d{2}):(?P<sec>\d{2})"
    r"(?:\.(?P<frac>\d{3,6}))?\s+"
    r"(?P<pid>\d+):\s*(?P<tid>(?:0x)?[0-9a-fA-F]+)\s+"
    r"(?P<level>[VDIWEFAS])/(?P<tag>.*?)\s*\]\s*$"
)

# Classic AS: 2026-12-13 14:22:01.123 1234-5678/com.example.app D/AuthMgr: msg
ANDROID_STUDIO_CLASSIC_RE = re.compile(
    r"^(?:(?P<year>\d{4})-)?"
    r"(?P<month>\d{2})-(?P<day>\d{2})\s+"
    r"(?P<hour>\d{2}):(?P<min>\d{2}):(?P<sec>\d{2})"
    r"(?:\.(?P<frac>\d{3,6}))?\s+"
    r"(?P<pid>\d+)-(?P<tid>\d+)/(?P<package>\S+)\s+"
    r"(?P<level>[VDIWEFAS])/(?P<tag>.*?):(?:\s?(?P<msg>.*))?$"
)

# Modern AS (Electric Eel+): 2026-12-13 14:22:01.123 1234-5678 AuthMgr com.example.app D  msg
ANDROID_STUDIO_MODERN_RE = re.compile(
    r"^(?:(?P<year>\d{4})-)?"
    r"(?P<month>\d{2})-(?P<day>\d{2})\s+"
    r"(?P<hour>\d{2}):(?P<min>\d{2}):(?P<sec>\d{2})"
    r"(?:\.(?P<frac>\d{3,6}))?\s+"
    r"(?P<pid>\d+)-(?P<tid>\d+)\s+"
    r"(?P<tag>\S+)\s+"
    r"(?P<package>\S+)\s+"
    r"(?P<level>[VDIWEFAS])\s+"
    r"(?P<msg>.*)$"
)

# Epoch: 1702477321.123  1234  5678 D AuthMgr : msg
EPOCH_RE = re.compile(
    r"^\s*(?P<epoch>\d{9,11})(?:\.(?P<frac>\d{3,6}))?\s+"
    r"(?:(?P<uid>\S+)\s+)?"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+"
    r"(?P<level>[VDIWEFAS])\s+"
    r"(?P<tag>.*?)\s*:(?: (?P<msg>.*)|$)"
)

# Threadtime: 12-13 14:22:01.123  1234  5678 D AuthMgr : msg
THREADTIME_RE = re.compile(
    r"^(?:(?P<year>\d{4})-)?"
    r"(?P<month>\d{2})-(?P<day>\d{2})\s+"
    r"(?P<hour>\d{2}):(?P<min>\d{2}):(?P<sec>\d{2})"
    r"(?:\.(?P<frac>\d{3,6}))?\s+"
    r"(?:(?P<uid>\S+)\s+)?"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+"
    r"(?P<level>[VDIWEFAS])\s+"
    r"(?P<tag>.*?)\s*:(?: (?P<msg>.*)|$)"
)

# Time: 12-13 14:22:01.123 D/AuthMgr ( 1234): msg
TIME_RE = re.compile(
    r"^(?:(?P<year>\d{4})-)?"
    r"(?P<month>\d{2})-(?P<day>\d{2})\s+"
    r"(?P<hour>\d{2}):(?P<min>\d{2}):(?P<sec>\d{2})"
    r"(?:\.(?P<frac>\d{3,6}))?\s+"
    r"(?P<level>[VDIWEFAS])/(?P<tag>.*?)\(\s*(?P<pid>\d+)\s*\):(?:\s?(?P<msg>.*))?$"
)

# Brief: D/AuthMgr ( 1234): msg
BRIEF_RE = re.compile(
    r"^(?P<level>[VDIWEFAS])/(?P<tag>.*?)\(\s*(?P<pid>\d+)\s*\):(?:\s?(?P<msg>.*))?$"
)

# Process: I( 1234) msg  (Tag)
PROCESS_RE = re.compile(
    r"^(?P<level>[VDIWEFAS])\(\s*(?P<pid>\d+)\s*\)\s?(?P<body>.*)$"
)
PROCESS_TRAILING_TAG_RE = re.compile(r"^(?P<msg>.*?)\s{2,}\((?P<tag>[^()]+)\)\s*$")

# Tag: D/AuthMgr: msg
TAG_RE = re.compile(
    r"^(?P<level>[VDIWEFAS])/(?P<tag>[^:\r\n]+?):(?:\s?(?P<msg>.*))?$"
)

DETECTION_ORDER: tuple[LogFormat, ...] = (
    LogFormat.LONG,
    LogFormat.ANDROID_STUDIO,
    LogFormat.EPOCH,
    LogFormat.THREADTIME,
    LogFormat.TIME,
    LogFormat.BRIEF,
    LogFormat.PROCESS,
    LogFormat.TAG,
)

_FAST_LEVEL_MAP: dict[str, LogLevel] = {
    "V": LogLevel.VERBOSE,
    "D": LogLevel.DEBUG,
    "I": LogLevel.INFO,
    "W": LogLevel.WARN,
    "E": LogLevel.ERROR,
    "F": LogLevel.FATAL,
    "A": LogLevel.FATAL,
    "S": LogLevel.VERBOSE,
    "v": LogLevel.VERBOSE,
    "d": LogLevel.DEBUG,
    "i": LogLevel.INFO,
    "w": LogLevel.WARN,
    "e": LogLevel.ERROR,
    "f": LogLevel.FATAL,
    "a": LogLevel.FATAL,
    "s": LogLevel.VERBOSE,
}


@dataclass(slots=True)
class ParsedLineMatch:
    """Normalized fields extracted from a matched logcat header line."""

    log_format: LogFormat
    timestamp: datetime | None = None
    pid: int | None = None
    tid: int | None = None
    level: LogLevel | None = None
    tag: str = ""
    message: str = ""
    package: str | None = None


@dataclass(frozen=True, slots=True)
class FormatDetectionResult:
    """Summary of format auto-detection over a sample of lines."""

    detected_format: LogFormat
    confidence: float
    sampled_lines: int
    matched_lines: int
    scores: dict[LogFormat, int]


def detect_buffer_marker(line: str) -> str | None:
    """Return buffer name if the line is a logcat buffer marker, else None."""
    match = BUFFER_MARKER_RE.match(line.strip())
    if match:
        return match.group("buffer").lower()
    return None


def _parse_fraction_to_microsecond(frac: str | None) -> int:
    if not frac:
        return 0
    if len(frac) <= 3:
        return int(frac.ljust(3, "0")) * 1000
    return int(frac[:6].ljust(6, "0"))


def _build_datetime(match: re.Match[str], default_year: int) -> datetime | None:
    groupdict = match.groupdict()
    if "epoch" in groupdict and groupdict["epoch"] is not None:
        epoch_sec = int(groupdict["epoch"])
        micro = _parse_fraction_to_microsecond(groupdict.get("frac"))
        try:
            dt = datetime.fromtimestamp(epoch_sec, tz=timezone.utc).replace(tzinfo=None)
            return dt.replace(microsecond=micro)
        except (OverflowError, OSError, ValueError):
            return None

    year = int(groupdict["year"]) if groupdict.get("year") else default_year
    month = int(groupdict["month"])
    day = int(groupdict["day"])
    hour = int(groupdict["hour"])
    minute = int(groupdict["min"])
    sec = int(groupdict["sec"])
    micro = _parse_fraction_to_microsecond(groupdict.get("frac"))
    try:
        return datetime(year, month, day, hour, minute, sec, micro)
    except ValueError:
        return None


def _parse_tid(raw_tid: str | None) -> int | None:
    if raw_tid is None:
        return None
    if raw_tid.startswith("0x") or raw_tid.startswith("0X"):
        return int(raw_tid, 16)
    return int(raw_tid)


def match_line_for_format(
    line: str,
    fmt: LogFormat,
    default_year: int,
) -> ParsedLineMatch | None:
    """Attempt to match a single line against a specific logcat format."""
    if fmt == LogFormat.LONG:
        m = LONG_HEADER_RE.match(line)
        if not m:
            return None
        return ParsedLineMatch(
            log_format=LogFormat.LONG,
            timestamp=_build_datetime(m, default_year),
            pid=int(m.group("pid")),
            tid=_parse_tid(m.group("tid")),
            level=_FAST_LEVEL_MAP.get(m.group("level")),
            tag=m.group("tag").strip(),
            message="",
        )

    if fmt == LogFormat.ANDROID_STUDIO:
        m = ANDROID_STUDIO_CLASSIC_RE.match(line)
        if m:
            pkg = m.group("package")
            return ParsedLineMatch(
                log_format=LogFormat.ANDROID_STUDIO,
                timestamp=_build_datetime(m, default_year),
                pid=int(m.group("pid")),
                tid=int(m.group("tid")),
                level=_FAST_LEVEL_MAP.get(m.group("level")),
                tag=m.group("tag").strip(),
                message=m.group("msg") or "",
                package=None if pkg in ("?", "pid-tid") else pkg,
            )
        m = ANDROID_STUDIO_MODERN_RE.match(line)
        if m:
            pkg = m.group("package")
            return ParsedLineMatch(
                log_format=LogFormat.ANDROID_STUDIO,
                timestamp=_build_datetime(m, default_year),
                pid=int(m.group("pid")),
                tid=int(m.group("tid")),
                level=_FAST_LEVEL_MAP.get(m.group("level")),
                tag=m.group("tag").strip(),
                message=m.group("msg") or "",
                package=None if pkg in ("?", "pid-tid") else pkg,
            )
        return None

    if fmt == LogFormat.EPOCH:
        m = EPOCH_RE.match(line)
        if not m:
            return None
        return ParsedLineMatch(
            log_format=LogFormat.EPOCH,
            timestamp=_build_datetime(m, default_year),
            pid=int(m.group("pid")),
            tid=int(m.group("tid")),
            level=_FAST_LEVEL_MAP.get(m.group("level")),
            tag=m.group("tag").strip(),
            message=m.group("msg") or "",
        )

    if fmt == LogFormat.THREADTIME:
        m = THREADTIME_RE.match(line)
        if not m:
            return None
        return ParsedLineMatch(
            log_format=LogFormat.THREADTIME,
            timestamp=_build_datetime(m, default_year),
            pid=int(m.group("pid")),
            tid=int(m.group("tid")),
            level=_FAST_LEVEL_MAP.get(m.group("level")),
            tag=m.group("tag").strip(),
            message=m.group("msg") or "",
        )

    if fmt == LogFormat.TIME:
        m = TIME_RE.match(line)
        if not m:
            return None
        return ParsedLineMatch(
            log_format=LogFormat.TIME,
            timestamp=_build_datetime(m, default_year),
            pid=int(m.group("pid")),
            level=_FAST_LEVEL_MAP.get(m.group("level")),
            tag=m.group("tag").strip(),
            message=m.group("msg") or "",
        )

    if fmt == LogFormat.BRIEF:
        m = BRIEF_RE.match(line)
        if not m:
            return None
        return ParsedLineMatch(
            log_format=LogFormat.BRIEF,
            pid=int(m.group("pid")),
            level=_FAST_LEVEL_MAP.get(m.group("level")),
            tag=m.group("tag").strip(),
            message=m.group("msg") or "",
        )

    if fmt == LogFormat.PROCESS:
        m = PROCESS_RE.match(line)
        if not m:
            return None
        body = m.group("body") or ""
        tag = ""
        msg = body
        trailing = PROCESS_TRAILING_TAG_RE.match(body)
        if trailing:
            msg = trailing.group("msg")
            tag = trailing.group("tag").strip()
        return ParsedLineMatch(
            log_format=LogFormat.PROCESS,
            pid=int(m.group("pid")),
            level=_FAST_LEVEL_MAP.get(m.group("level")),
            tag=tag,
            message=msg,
        )

    if fmt == LogFormat.TAG:
        m = TAG_RE.match(line)
        if not m:
            return None
        return ParsedLineMatch(
            log_format=LogFormat.TAG,
            level=_FAST_LEVEL_MAP.get(m.group("level")),
            tag=m.group("tag").strip(),
            message=m.group("msg") or "",
        )

    return None


def detect_line_format(line: str, default_year: int | None = None) -> LogFormat:
    """Detect the logcat format of a single line, falling back to RAW."""
    year = default_year or datetime.now().year
    for fmt in DETECTION_ORDER:
        if match_line_for_format(line, fmt, year) is not None:
            return fmt
    return LogFormat.RAW


def detect_format(
    lines: Iterable[str],
    max_sample: int = 100,
    default_year: int | None = None,
) -> FormatDetectionResult:
    """Auto-detect the dominant logcat format from a sample of lines.

    Args:
        lines: Iterable of raw log lines.
        max_sample: Maximum number of non-empty, non-marker lines to inspect.
        default_year: Year used when validating date-without-year timestamps.

    Returns:
        FormatDetectionResult containing the winning LogFormat and confidence.
    """
    year = default_year or datetime.now().year
    scores: dict[LogFormat, int] = {fmt: 0 for fmt in DETECTION_ORDER}
    sampled = 0

    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        if detect_buffer_marker(line) is not None:
            continue

        sampled += 1
        for fmt in DETECTION_ORDER:
            if match_line_for_format(line, fmt, year) is not None:
                scores[fmt] += 1
                break

        if sampled >= max_sample:
            break

    if sampled == 0:
        return FormatDetectionResult(
            detected_format=LogFormat.RAW,
            confidence=0.0,
            sampled_lines=0,
            matched_lines=0,
            scores=scores,
        )

    best_fmt = LogFormat.RAW
    best_count = 0
    for fmt in DETECTION_ORDER:
        count = scores[fmt]
        if count > best_count:
            best_count = count
            best_fmt = fmt

    if best_count == 0:
        return FormatDetectionResult(
            detected_format=LogFormat.RAW,
            confidence=1.0,
            sampled_lines=sampled,
            matched_lines=0,
            scores=scores,
        )

    return FormatDetectionResult(
        detected_format=best_fmt,
        confidence=round(best_count / sampled, 4),
        sampled_lines=sampled,
        matched_lines=best_count,
        scores=scores,
    )
