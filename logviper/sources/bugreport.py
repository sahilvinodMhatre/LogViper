"""Android `adb bugreport` zip and dumpstate text extractor."""

from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from logviper.models import LogEntry, LogFormat, LogLevel
from logviper.parsing.parser import LogcatParser
from logviper.sources.tombstone import TombstoneSource

SECTION_START_RE = re.compile(r"^------\s+(?P<title>.+?)\s+------\s*$")
SECTION_END_RE = re.compile(
    r"^------\s+\d+(?:\.\d+)?s\s+was\s+the\s+duration\s+of\s+'(?P<title>[^']+)'\s+------\s*$"
)
BUILD_FINGERPRINT_RE = re.compile(r"^Build fingerprint:\s*'?(?P<fp>[^'\r\n]+)'?$")
DUMPSTATE_MAIN_FILE_RE = re.compile(r"^bugreport-.*\.txt$", re.IGNORECASE)

# Map bugreport section title prefixes to logcat buffer names
_LOGCAT_SECTION_BUFFERS: tuple[tuple[str, str], ...] = (
    ("SYSTEM LOG", "system"),
    ("MAIN LOG", "main"),
    ("EVENT LOG", "events"),
    ("RADIO LOG", "radio"),
    ("CRASH LOG", "crash"),
    ("SECURITY LOG", "security"),
    ("KERNEL LOG", "kernel"),
)

# High-value dumpsys sections to emit as synthetic LogEntry items for rule scanning
_INTERESTING_DUMPSYS_PREFIXES: tuple[str, ...] = (
    "DUMPSYS PACKAGE",
    "DUMPSYS ACTIVITY",
    "DUMPSYS MEMINFO",
    "DUMPSYS ACCOUNT",
    "DUMPSYS NOTIFICATION",
    "DUMPSYS CLIPBOARD",
    "DUMPSYS NETWORK_MANAGEMENT",
    "DUMPSYS WIFI",
    "DUMPSYS DROPBOX",
)


@dataclass(slots=True)
class BugreportMetadata:
    """Summary metadata extracted from an Android bugreport archive."""

    archive_path: str
    build_fingerprint: str | None = None
    sections_found: list[str] = field(default_factory=list)
    anr_files: list[str] = field(default_factory=list)
    tombstone_files: list[str] = field(default_factory=list)
    dumpsys_lines: dict[str, list[str]] = field(default_factory=dict)


def _match_logcat_buffer(section_title: str) -> str | None:
    upper = section_title.upper()
    for prefix, buffer_name in _LOGCAT_SECTION_BUFFERS:
        if upper.startswith(prefix):
            return buffer_name
    return None


def _is_interesting_dumpsys(section_title: str) -> bool:
    upper = section_title.upper()
    return any(upper.startswith(prefix) for prefix in _INTERESTING_DUMPSYS_PREFIXES)


def _is_safe_zip_member(member_name: str) -> bool:
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or ".." in normalized.split("/"):
        return False
    return True


class BugreportSource:
    """Streams logcat sections, ANR traces, tombstones, and dumpsys from a bugreport."""

    def __init__(
        self,
        path: str | Path,
        default_year: int | None = None,
        max_line_bytes: int = 65536,
        include_dumpsys: bool = True,
    ) -> None:
        self.path = Path(path)
        if not self.path.is_file():
            raise FileNotFoundError(f"Bugreport file not found: {self.path}")
        self.default_year = default_year
        self.max_line_bytes = max_line_bytes
        self.include_dumpsys = include_dumpsys
        self.metadata = BugreportMetadata(archive_path=str(self.path))

    def read_entries(self) -> Iterator[LogEntry]:
        """Extract and yield LogEntry items from a bugreport .zip or .txt file."""
        if zipfile.is_zipfile(self.path):
            yield from self._read_zip()
        else:
            with self.path.open("rb") as fh:
                lines = (raw.decode("utf-8", errors="replace").rstrip("\r\n") for raw in fh)
                yield from self._parse_dumpstate_lines(lines, source_label=str(self.path))

    def _read_zip(self) -> Iterator[LogEntry]:
        with zipfile.ZipFile(self.path, "r") as zf:
            members = sorted(m for m in zf.namelist() if _is_safe_zip_member(m))

            main_txt = next(
                (m for m in members if "/" not in m and DUMPSTATE_MAIN_FILE_RE.match(m)),
                None,
            )
            if main_txt is None:
                main_txt = next(
                    (m for m in members if m.lower().endswith(".txt") and "main" in m.lower()),
                    None,
                )

            if main_txt is not None:
                with zf.open(main_txt, "r") as member_fh:
                    lines = (
                        raw.decode("utf-8", errors="replace").rstrip("\r\n")
                        for raw in member_fh
                    )
                    yield from self._parse_dumpstate_lines(
                        lines,
                        source_label=f"{self.path}::{main_txt}",
                    )

            for member in members:
                lower = member.lower()
                if member.endswith("/"):
                    continue
                if "/data/anr/" in lower or lower.startswith("fs/data/anr/"):
                    self.metadata.anr_files.append(member)
                    with zf.open(member, "r") as member_fh:
                        ts_src = TombstoneSource(
                            source_file=f"{self.path}::{member}",
                            max_line_bytes=self.max_line_bytes,
                            mode="anr",
                        )
                        yield from ts_src.parse_stream(member_fh)
                elif "/data/tombstones/" in lower or lower.startswith("fs/data/tombstones/"):
                    if lower.endswith(".pb"):
                        continue
                    self.metadata.tombstone_files.append(member)
                    with zf.open(member, "r") as member_fh:
                        ts_src = TombstoneSource(
                            source_file=f"{self.path}::{member}",
                            max_line_bytes=self.max_line_bytes,
                            mode="tombstone",
                        )
                        yield from ts_src.parse_stream(member_fh)

    def _parse_dumpstate_lines(
        self,
        lines: Iterator[str],
        source_label: str,
    ) -> Iterator[LogEntry]:
        active_section: str | None = None
        active_buffer: str | None = None
        section_buffer_lines: list[str] = []
        section_start_line = 1

        def flush_section() -> Iterator[LogEntry]:
            nonlocal section_buffer_lines, active_section, active_buffer
            if not active_section or not section_buffer_lines:
                section_buffer_lines = []
                return
            if active_buffer is not None:
                parser = LogcatParser(
                    source_file=f"{source_label}#{active_buffer}",
                    default_year=self.default_year,
                    max_line_bytes=self.max_line_bytes,
                    initial_buffer=active_buffer,
                )
                for entry in parser.parse_lines(section_buffer_lines):
                    entry.line_no = section_start_line + entry.line_no - 1
                    yield entry
            elif active_section.upper().startswith("VM TRACES"):
                ts_src = TombstoneSource(
                    source_file=f"{source_label}#anr",
                    max_line_bytes=self.max_line_bytes,
                    mode="anr",
                )
                for entry in ts_src.parse_lines(section_buffer_lines):
                    entry.line_no = section_start_line + entry.line_no - 1
                    yield entry
            elif self.include_dumpsys and _is_interesting_dumpsys(active_section):
                self.metadata.dumpsys_lines[active_section] = list(section_buffer_lines)
                tag = f"DUMPSYS:{active_section.split('(')[0].strip()}"
                for offset, raw_line in enumerate(section_buffer_lines):
                    if not raw_line.strip():
                        continue
                    yield LogEntry(
                        line_no=section_start_line + offset,
                        source_file=f"{source_label}#{active_section}",
                        level=LogLevel.INFO,
                        tag=tag[:64],
                        message=raw_line[: self.max_line_bytes],
                        raw_line=raw_line[: self.max_line_bytes],
                        buffer="system",
                        log_format=LogFormat.RAW,
                    )
            section_buffer_lines = []

        for idx, line in enumerate(lines, start=1):
            if self.metadata.build_fingerprint is None:
                fp_m = BUILD_FINGERPRINT_RE.match(line.strip())
                if fp_m:
                    self.metadata.build_fingerprint = fp_m.group("fp").strip()

            end_m = SECTION_END_RE.match(line)
            if end_m:
                yield from flush_section()
                active_section = None
                active_buffer = None
                continue

            start_m = SECTION_START_RE.match(line)
            if start_m:
                yield from flush_section()
                active_section = start_m.group("title").strip()
                self.metadata.sections_found.append(active_section)
                active_buffer = _match_logcat_buffer(active_section)
                section_start_line = idx + 1
                continue

            if active_section is not None:
                section_buffer_lines.append(line)

        yield from flush_section()
