"""File, directory (batch), and stdin input sources for LogViper."""

from __future__ import annotations

import gzip
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

from logviper.models import LogEntry, LogFormat
from logviper.parsing.parser import LogcatParser
from logviper.sources.tombstone import TombstoneSource, looks_like_tombstone_or_anr

SUPPORTED_LOG_EXTENSIONS: frozenset[str] = frozenset(
    {".log", ".txt", ".logcat", ".out", ".trace", ".anr", ".gz"}
)


@dataclass(slots=True)
class SourceParseStats:
    """Metadata captured while reading an input source."""

    source: str
    detected_format: str
    entries_count: int = 0


def _is_tombstone_or_anr_path(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower.startswith("tombstone") or name_lower.startswith("anr_"):
        return True
    if name_lower in {"traces.txt", "anr.txt"}:
        return True
    return False


def _open_binary_reader(path: Path) -> BinaryIO:
    if path.suffix.lower() == ".gz":
        return gzip.open(path, "rb")  # type: ignore[return-value]
    return path.open("rb")


def _looks_binary_prefix(sample: bytes) -> bool:
    if not sample:
        return False
    # Treat files with NUL bytes (not gzipped) as binary
    return b"\x00" in sample


class FileLogSource:
    """Streaming logcat source for a single file (plain or .gz) or tombstone/ANR."""

    def __init__(
        self,
        path: str | Path,
        log_format: LogFormat | str | None = None,
        default_year: int | None = None,
        max_line_bytes: int = 65536,
        fold_continuations: bool = True,
    ) -> None:
        self.path = Path(path)
        if not self.path.is_file():
            raise FileNotFoundError(f"Log file not found: {self.path}")
        self.log_format = log_format
        self.default_year = default_year
        self.max_line_bytes = max_line_bytes
        self.fold_continuations = fold_continuations
        self.detected_format: str = "unknown"

    def read_entries(self) -> Iterator[LogEntry]:
        """Stream parsed LogEntry items from the file."""
        with _open_binary_reader(self.path) as fh:
            head_lines: list[bytes] = []
            for _ in range(20):
                line = fh.readline()
                if not line:
                    break
                head_lines.append(line)

            if head_lines and _looks_binary_prefix(b"".join(head_lines)):
                self.detected_format = "binary-skipped"
                return

            tombstone_kind = (
                "tombstone"
                if self.path.name.lower().startswith("tombstone")
                else looks_like_tombstone_or_anr(head_lines)
            )

            def all_lines() -> Iterator[bytes]:
                yield from head_lines
                yield from fh

            if tombstone_kind is not None or _is_tombstone_or_anr_path(self.path):
                mode = tombstone_kind or "auto"
                self.detected_format = mode
                ts_src = TombstoneSource(
                    source_file=str(self.path),
                    max_line_bytes=self.max_line_bytes,
                    mode=mode,
                )
                yield from ts_src.parse_lines(all_lines())
                return

            parser = LogcatParser(
                log_format=self.log_format,
                source_file=str(self.path),
                default_year=self.default_year,
                max_line_bytes=self.max_line_bytes,
                fold_continuations=self.fold_continuations,
            )
            for entry in parser.parse_lines(all_lines()):
                if self.detected_format == "unknown" and parser.detected_format is not None:
                    self.detected_format = parser.detected_format.value
                yield entry

            if parser.detected_format is not None:
                self.detected_format = parser.detected_format.value


class StdinLogSource:
    """Streaming logcat source reading from standard input."""

    def __init__(
        self,
        log_format: LogFormat | str | None = None,
        default_year: int | None = None,
        max_line_bytes: int = 65536,
        fold_continuations: bool = True,
        stream: BinaryIO | None = None,
    ) -> None:
        self.log_format = log_format
        self.default_year = default_year
        self.max_line_bytes = max_line_bytes
        self.fold_continuations = fold_continuations
        self.stream = stream if stream is not None else sys.stdin.buffer
        self.detected_format: str = "unknown"

    def read_entries(self) -> Iterator[LogEntry]:
        """Stream parsed LogEntry items from stdin."""
        parser = LogcatParser(
            log_format=self.log_format,
            source_file="<stdin>",
            default_year=self.default_year,
            max_line_bytes=self.max_line_bytes,
            fold_continuations=self.fold_continuations,
        )
        for entry in parser.parse_lines(self.stream):
            if self.detected_format == "unknown" and parser.detected_format is not None:
                self.detected_format = parser.detected_format.value
            yield entry

        if parser.detected_format is not None:
            self.detected_format = parser.detected_format.value


class DirectoryLogSource:
    """Batch directory source discovering and streaming all log files."""

    def __init__(
        self,
        directory: str | Path,
        log_format: LogFormat | str | None = None,
        default_year: int | None = None,
        max_line_bytes: int = 65536,
        fold_continuations: bool = True,
        recursive: bool = True,
    ) -> None:
        self.directory = Path(directory)
        if not self.directory.is_dir():
            raise NotADirectoryError(f"Directory not found: {self.directory}")
        self.log_format = log_format
        self.default_year = default_year
        self.max_line_bytes = max_line_bytes
        self.fold_continuations = fold_continuations
        self.recursive = recursive
        self.file_formats: dict[str, str] = {}

    def discover_files(self) -> list[Path]:
        """Return deterministically sorted candidate log files in the directory."""
        iterator = self.directory.rglob("*") if self.recursive else self.directory.glob("*")
        candidates: list[Path] = []
        for item in iterator:
            if not item.is_file():
                continue
            if any(part.startswith(".") for part in item.relative_to(self.directory).parts):
                continue
            suffix = item.suffix.lower()
            if (
                suffix in SUPPORTED_LOG_EXTENSIONS
                or suffix == ""
                or _is_tombstone_or_anr_path(item)
            ):
                candidates.append(item)
        return sorted(candidates)

    def read_entries(self) -> Iterator[LogEntry]:
        """Stream parsed LogEntry items across all discovered files."""
        for file_path in self.discover_files():
            src = FileLogSource(
                path=file_path,
                log_format=self.log_format,
                default_year=self.default_year,
                max_line_bytes=self.max_line_bytes,
                fold_continuations=self.fold_continuations,
            )
            yield from src.read_entries()
            self.file_formats[str(file_path)] = src.detected_format
