"""Streaming Android logcat parser supporting all standard and Studio formats."""

from __future__ import annotations

from datetime import datetime
from typing import BinaryIO, Iterable, Iterator, TextIO

from logviper.models import LogEntry, LogFormat
from logviper.parsing.formats import (
    DETECTION_ORDER,
    ParsedLineMatch,
    detect_buffer_marker,
    detect_format,
    match_line_for_format,
)
from logviper.parsing.multiline import MultilineAssembler, is_stack_trace_line

# Timestamped fallback formats checked when a mixed stream contains another header style
_TIMESTAMPED_FALLBACKS: tuple[LogFormat, ...] = (
    LogFormat.LONG,
    LogFormat.ANDROID_STUDIO,
    LogFormat.EPOCH,
    LogFormat.THREADTIME,
    LogFormat.TIME,
)


def _truncate_line(line: str, max_bytes: int) -> tuple[str, bool]:
    # Max UTF-8 bytes per code point is 4; short strings never need encoding
    if len(line) * 4 <= max_bytes:
        return line, False
    encoded = line.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return line, False
    truncated_str = encoded[:max_bytes].decode("utf-8", errors="replace")
    return truncated_str, True


def _iter_decoded_lines(stream: Iterable[str | bytes]) -> Iterator[str]:
    """Yield decoded text lines from either str or bytes iterables."""
    for item in stream:
        if isinstance(item, bytes):
            yield item.decode("utf-8", errors="replace")
        else:
            yield item


class LogcatParser:
    """Streaming, constant-memory Android logcat parser."""

    def __init__(
        self,
        log_format: LogFormat | str | None = None,
        source_file: str = "<stdin>",
        default_year: int | None = None,
        max_line_bytes: int = 65536,
        fold_continuations: bool = True,
        initial_buffer: str = "main",
        sample_size: int = 100,
    ) -> None:
        if isinstance(log_format, str):
            self.log_format: LogFormat | None = (
                None if log_format.lower() == "auto" else LogFormat(log_format.lower())
            )
        else:
            self.log_format = log_format
        self.source_file = source_file
        self.default_year = default_year or datetime.now().year
        self.max_line_bytes = max_line_bytes
        self.fold_continuations = fold_continuations
        self.initial_buffer = initial_buffer
        self.sample_size = sample_size
        self.detected_format: LogFormat | None = self.log_format

    def parse_lines(self, lines: Iterable[str | bytes]) -> Iterator[LogEntry]:
        """Parse an iterable of raw log lines into a stream of LogEntry objects."""
        text_iter = _iter_decoded_lines(lines)
        buffered_head: list[str] = []

        active_format = self.log_format
        if active_format is None:
            for raw in text_iter:
                buffered_head.append(raw)
                if len(buffered_head) >= self.sample_size:
                    break
            detection = detect_format(
                buffered_head,
                max_sample=self.sample_size,
                default_year=self.default_year,
            )
            active_format = detection.detected_format
            self.detected_format = active_format

        assembler = MultilineAssembler(
            fold_continuations=self.fold_continuations,
            max_message_bytes=self.max_line_bytes,
        )
        current_buffer = self.initial_buffer
        line_no = 0

        def chained_lines() -> Iterator[str]:
            yield from buffered_head
            yield from text_iter

        for raw in chained_lines():
            line_no += 1
            stripped = raw.rstrip("\r\n")
            line, truncated = _truncate_line(stripped, self.max_line_bytes)

            if line.startswith("----"):
                buffer_name = detect_buffer_marker(line)
                if buffer_name is not None:
                    flushed = assembler.reset_context()
                    if flushed is not None:
                        yield flushed
                    current_buffer = buffer_name
                    continue

            if active_format == LogFormat.RAW:
                if not line:
                    continue
                yield LogEntry(
                    line_no=line_no,
                    source_file=self.source_file,
                    buffer=current_buffer,
                    message=line,
                    raw_line=line,
                    truncated=truncated,
                    log_format=LogFormat.RAW,
                )
                continue

            matched = self._match_with_fallback(line, active_format, assembler)
            if matched is not None:
                entry = LogEntry.model_construct(
                    line_no=line_no,
                    source_file=self.source_file,
                    timestamp=matched.timestamp,
                    pid=matched.pid,
                    tid=matched.tid,
                    level=matched.level,
                    tag=matched.tag,
                    message=matched.message,
                    raw_line=line,
                    buffer=current_buffer,
                    package=matched.package,
                    is_continuation=False,
                    truncated=truncated,
                    log_format=matched.log_format,
                )
                for ready_entry in assembler.push_header(entry):
                    yield ready_entry
                continue

            if not line and active_format != LogFormat.LONG:
                continue

            cont_entry = assembler.push_continuation(
                line=line,
                line_no=line_no,
                source_file=self.source_file,
                buffer=current_buffer,
                truncated=truncated,
            )
            if cont_entry is not None:
                yield cont_entry

        tail = assembler.flush()
        if tail is not None:
            yield tail

    def parse_stream(self, stream: TextIO | BinaryIO) -> Iterator[LogEntry]:
        """Parse an open text or binary file-like object."""
        yield from self.parse_lines(stream)

    def _match_with_fallback(
        self,
        line: str,
        active_format: LogFormat,
        assembler: MultilineAssembler,
    ) -> ParsedLineMatch | None:
        if not line:
            return None

        primary = match_line_for_format(line, active_format, self.default_year)
        if primary is not None:
            return primary

        if active_format == LogFormat.LONG:
            return None

        if is_stack_trace_line(line):
            return None

        # Allow timestamped fallback headers in mixed files (e.g. bugreport/dumps)
        for fallback_fmt in _TIMESTAMPED_FALLBACKS:
            if fallback_fmt == active_format or fallback_fmt not in DETECTION_ORDER:
                continue
            matched = match_line_for_format(line, fallback_fmt, self.default_year)
            if matched is not None:
                return matched

        return None
