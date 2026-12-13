"""Tombstone and ANR trace file sources for LogViper."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator, TextIO

from logviper.models import LogEntry, LogFormat, LogLevel

TOMBSTONE_BANNER_RE = re.compile(r"^\*{3}\s+\*{3}\s+\*{3}")
TOMBSTONE_TIMESTAMP_RE = re.compile(
    r"^Timestamp:\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.(\d+))?"
)
TOMBSTONE_PID_RE = re.compile(
    r"^pid:\s+(?P<pid>\d+),\s+tid:\s+(?P<tid>\d+),\s+name:\s+\S+\s+>>>\s+(?P<pkg>\S+)\s+<<<"
)
ANR_PID_START_RE = re.compile(
    r"^-{5}\s+pid\s+(?P<pid>\d+)\s+at\s+(?P<ts>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.(?P<frac>\d+))?\s+-{5}$"
)
ANR_PID_END_RE = re.compile(r"^-{5}\s+end\s+(?P<pid>\d+)\s+-{5}$")
ANR_CMD_LINE_RE = re.compile(r"^Cmd line:\s+(?P<pkg>\S+)\s*$")


def _iter_text(lines: Iterable[str | bytes]) -> Iterator[str]:
    for item in lines:
        if isinstance(item, bytes):
            yield item.decode("utf-8", errors="replace").rstrip("\r\n")
        else:
            yield item.rstrip("\r\n")


def _truncate_text(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    return encoded[:max_bytes].decode("utf-8", errors="replace"), True


def _parse_iso_ts(ts_str: str, frac: str | None = None) -> datetime | None:
    try:
        dt = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
        if frac:
            micro = int(frac[:6].ljust(6, "0"))
            dt = dt.replace(microsecond=micro)
        return dt
    except ValueError:
        return None


def looks_like_tombstone_or_anr(lines: Iterable[str | bytes]) -> str | None:
    """Inspect initial lines and return 'tombstone', 'anr', or None."""
    checked = 0
    for line in _iter_text(lines):
        if not line.strip():
            continue
        checked += 1
        if TOMBSTONE_BANNER_RE.match(line):
            return "tombstone"
        if ANR_PID_START_RE.match(line):
            return "anr"
        if checked >= 15:
            break
    return None


class TombstoneSource:
    """Parser/source for Android native tombstones and ANR trace files."""

    def __init__(
        self,
        source_file: str = "<tombstone>",
        max_line_bytes: int = 65536,
        mode: str = "auto",
    ) -> None:
        self.source_file = source_file
        self.max_line_bytes = max_line_bytes
        self.mode = mode  # auto | tombstone | anr

    def parse_lines(self, lines: Iterable[str | bytes]) -> Iterator[LogEntry]:
        """Yield structured LogEntry objects from tombstone or ANR trace lines."""
        buffered = [_line for _line in _iter_text(lines)]
        if not buffered:
            return

        detected_mode = self.mode
        if detected_mode == "auto":
            detected_mode = looks_like_tombstone_or_anr(buffered) or "tombstone"

        if detected_mode == "anr":
            yield from self._parse_anr(buffered)
        else:
            yield from self._parse_tombstone(buffered)

    def parse_stream(self, stream: TextIO | BinaryIO) -> Iterator[LogEntry]:
        """Parse an open tombstone/ANR file-like stream."""
        yield from self.parse_lines(stream)

    def parse_file(self, path: str | Path) -> Iterator[LogEntry]:
        """Parse a tombstone or ANR trace file from disk."""
        file_path = Path(path)
        self.source_file = str(file_path)
        with file_path.open("rb") as fh:
            yield from self.parse_stream(fh)

    def _parse_tombstone(self, lines: list[str]) -> Iterator[LogEntry]:
        current_pid: int | None = None
        current_tid: int | None = None
        current_pkg: str | None = None
        current_ts: datetime | None = None

        block_lines: list[str] = []
        block_start = 1

        def flush_block() -> LogEntry | None:
            if not block_lines:
                return None
            joined = "\n".join(block_lines)
            msg, trunc = _truncate_text(joined, self.max_line_bytes)
            return LogEntry(
                line_no=block_start,
                source_file=self.source_file,
                timestamp=current_ts,
                pid=current_pid,
                tid=current_tid,
                level=LogLevel.FATAL,
                tag="TOMBSTONE",
                message=msg,
                raw_line=msg,
                buffer="crash",
                package=current_pkg,
                truncated=trunc,
                log_format=LogFormat.RAW,
            )

        for idx, line in enumerate(lines, start=1):
            if TOMBSTONE_BANNER_RE.match(line) and block_lines:
                flushed = flush_block()
                if flushed is not None:
                    yield flushed
                block_lines = [line]
                block_start = idx
                current_pid = None
                current_tid = None
                current_pkg = None
                current_ts = None
                continue

            if not block_lines:
                block_start = idx
            block_lines.append(line)

            ts_m = TOMBSTONE_TIMESTAMP_RE.match(line)
            if ts_m:
                current_ts = _parse_iso_ts(ts_m.group(1), ts_m.group(2))
                continue

            pid_m = TOMBSTONE_PID_RE.match(line)
            if pid_m:
                current_pid = int(pid_m.group("pid"))
                current_tid = int(pid_m.group("tid"))
                current_pkg = pid_m.group("pkg")

        tail = flush_block()
        if tail is not None:
            yield tail

    def _parse_anr(self, lines: list[str]) -> Iterator[LogEntry]:
        current_pid: int | None = None
        current_ts: datetime | None = None
        current_pkg: str | None = None
        block_lines: list[str] = []
        block_start = 1

        def flush_block() -> LogEntry | None:
            if not block_lines:
                return None
            joined = "\n".join(block_lines)
            msg, trunc = _truncate_text(joined, self.max_line_bytes)
            return LogEntry(
                line_no=block_start,
                source_file=self.source_file,
                timestamp=current_ts,
                pid=current_pid,
                level=LogLevel.ERROR,
                tag="ANR",
                message=msg,
                raw_line=msg,
                buffer="crash",
                package=current_pkg,
                truncated=trunc,
                log_format=LogFormat.RAW,
            )

        for idx, line in enumerate(lines, start=1):
            start_m = ANR_PID_START_RE.match(line)
            if start_m:
                flushed = flush_block()
                if flushed is not None:
                    yield flushed
                current_pid = int(start_m.group("pid"))
                current_ts = _parse_iso_ts(start_m.group("ts"), start_m.group("frac"))
                current_pkg = None
                block_lines = [line]
                block_start = idx
                continue

            if not block_lines:
                block_start = idx
            block_lines.append(line)

            cmd_m = ANR_CMD_LINE_RE.match(line)
            if cmd_m:
                current_pkg = cmd_m.group("pkg")

            end_m = ANR_PID_END_RE.match(line)
            if end_m:
                flushed = flush_block()
                if flushed is not None:
                    yield flushed
                block_lines = []
                current_pid = None
                current_ts = None
                current_pkg = None

        tail = flush_block()
        if tail is not None:
            yield tail
