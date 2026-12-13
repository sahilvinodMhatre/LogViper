"""Bounded streaming context window for ±N log evidence lines."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from logviper.models import EvidenceContext, LogEntry


@dataclass(slots=True)
class PendingEvidence:
    """Tracks an EvidenceContext while collecting trailing `context_after` lines."""

    context: EvidenceContext
    remaining_after: int
    metadata: dict[str, object] = field(default_factory=dict)


class StreamingContextTracker:
    """Maintains a constant-memory ±N context window over streaming LogEntry records."""

    def __init__(self, context_lines: int = 3) -> None:
        self.context_lines = max(0, context_lines)
        self._before: deque[LogEntry] = deque(maxlen=self.context_lines)
        self._pending: list[PendingEvidence] = []

    def advance(self, entry: LogEntry) -> list[PendingEvidence]:
        """Feed the next LogEntry and return any PendingEvidence items that are complete."""
        completed: list[PendingEvidence] = []
        still_pending: list[PendingEvidence] = []

        for item in self._pending:
            if item.remaining_after > 0:
                item.context.context_after.append(entry)
                item.remaining_after -= 1
            if item.remaining_after == 0:
                completed.append(item)
            else:
                still_pending.append(item)

        self._pending = still_pending
        return completed

    def snapshot_before(self) -> list[LogEntry]:
        """Return the current preceding context entries (oldest to newest)."""
        return list(self._before)

    def record_entry(self, entry: LogEntry) -> None:
        """Push `entry` into the `context_before` ring buffer after matching."""
        if self.context_lines > 0:
            self._before.append(entry)

    def register_match(
        self,
        entry: LogEntry,
        context_before: list[LogEntry],
        window_size: int | None = None,
        metadata: dict[str, object] | None = None,
    ) -> PendingEvidence | None:
        """Register a match; returns immediately if trailing window is 0, else queues it."""
        after_n = self.context_lines if window_size is None else max(0, window_size)
        ev = EvidenceContext(entry=entry, context_before=context_before)
        pending = PendingEvidence(
            context=ev,
            remaining_after=after_n,
            metadata=metadata or {},
        )
        if after_n == 0:
            return pending
        self._pending.append(pending)
        return None

    def flush(self) -> list[PendingEvidence]:
        """Flush all pending evidence items at end-of-stream."""
        flushed = self._pending
        self._pending = []
        return flushed
