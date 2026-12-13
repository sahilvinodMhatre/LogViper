"""Multi-line logcat message and stack-trace assembly."""

from __future__ import annotations

import re

from logviper.models import LogEntry, LogFormat

STACK_TRACE_LINE_RE = re.compile(
    r"^(?:"
    r"\s+at\s+[A-Za-z0-9_.$<>]+\([^)]*\)"
    r"|\s*Caused by:\s+.+"
    r"|\s*Suppressed:\s+.+"
    r"|\s+\.\.\.\s+\d+\s+more"
    r"|(?:[A-Za-z0-9_.$]+(?:Exception|Error|Throwable))(?::\s*.*)?$"
    r"|FATAL EXCEPTION(?::\s*.*)?"
    r"|\s*#\d{2}\s+pc\s+[0-9a-fA-F]+"
    r"|\s*backtrace:"
    r")"
)


def is_stack_trace_line(text: str) -> bool:
    """Return True if text resembles a Java/Kotlin/native stack-trace line."""
    return bool(STACK_TRACE_LINE_RE.match(text))


class MultilineAssembler:
    """Streaming assembler that handles `long` blocks and continuation lines.

    In `fold_continuations=True` mode (default), un-headered continuation lines
    and `long`-format body lines are folded into the preceding LogEntry.
    In `fold_continuations=False` mode, `long`-format body lines are still folded
    into the header entry (since `long` headers carry no message), while
    un-headered continuation lines for other formats are emitted immediately as
    separate LogEntry items with `is_continuation=True` inheriting header metadata.
    """

    def __init__(
        self,
        fold_continuations: bool = True,
        max_message_bytes: int = 65536,
    ) -> None:
        self.fold_continuations = fold_continuations
        self.max_message_bytes = max_message_bytes
        self._pending: LogEntry | None = None
        self._last_header: LogEntry | None = None
        self._in_long_block: bool = False

    def push_header(self, entry: LogEntry) -> list[LogEntry]:
        """Register a newly parsed headered LogEntry and return any ready entries."""
        ready: list[LogEntry] = []
        flushed = self.flush()
        if flushed is not None:
            ready.append(flushed)

        self._last_header = entry
        if entry.log_format == LogFormat.LONG or self.fold_continuations:
            self._pending = entry
            self._in_long_block = entry.log_format == LogFormat.LONG
        else:
            ready.append(entry)
        return ready

    def push_continuation(
        self,
        line: str,
        line_no: int,
        source_file: str,
        buffer: str,
        truncated: bool = False,
    ) -> LogEntry | None:
        """Handle an un-headered line that follows or precedes headered entries."""
        if self._in_long_block and self._pending is not None:
            if line == "":
                return self.flush()
            self._append_to_pending(line, truncated)
            return None

        if self._pending is not None and self.fold_continuations:
            if not line:
                return None
            self._append_to_pending(line, truncated)
            return None

        if self._last_header is None:
            if not line:
                return None
            return LogEntry(
                line_no=line_no,
                source_file=source_file,
                buffer=buffer,
                message=line,
                raw_line=line,
                is_continuation=False,
                truncated=truncated,
                log_format=LogFormat.RAW,
            )

        if not line:
            return None

        return LogEntry(
            line_no=line_no,
            source_file=source_file,
            timestamp=self._last_header.timestamp,
            pid=self._last_header.pid,
            tid=self._last_header.tid,
            level=self._last_header.level,
            tag=self._last_header.tag,
            message=line,
            raw_line=line,
            buffer=self._last_header.buffer,
            package=self._last_header.package,
            is_continuation=True,
            truncated=truncated,
            log_format=self._last_header.log_format,
        )

    def flush(self) -> LogEntry | None:
        """Flush and return any buffered LogEntry."""
        entry = self._pending
        self._pending = None
        self._in_long_block = False
        return entry

    def reset_context(self) -> LogEntry | None:
        """Flush buffered entry and clear continuation header state (e.g. buffer switch)."""
        flushed = self.flush()
        self._last_header = None
        return flushed

    def _append_to_pending(self, line: str, truncated: bool) -> None:
        assert self._pending is not None
        current_msg = self._pending.message
        if len(current_msg.encode("utf-8", errors="replace")) < self.max_message_bytes:
            combined_msg = f"{current_msg}\n{line}" if current_msg else line
            msg_bytes = combined_msg.encode("utf-8", errors="replace")
            if len(msg_bytes) > self.max_message_bytes:
                combined_msg = msg_bytes[: self.max_message_bytes].decode("utf-8", errors="replace")
                self._pending.truncated = True
            self._pending.message = combined_msg
        else:
            self._pending.truncated = True

        if truncated:
            self._pending.truncated = True

        current_raw = self._pending.raw_line
        if len(current_raw.encode("utf-8", errors="replace")) < self.max_message_bytes:
            combined_raw = f"{current_raw}\n{line}" if current_raw else line
            raw_bytes = combined_raw.encode("utf-8", errors="replace")
            if len(raw_bytes) > self.max_message_bytes:
                combined_raw = raw_bytes[: self.max_message_bytes].decode("utf-8", errors="replace")
            self._pending.raw_line = combined_raw
