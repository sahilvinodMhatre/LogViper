"""Session and token lifetime reconstruction across logcat findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from logviper.models import Finding

SESSION_RULE_IDS: frozenset[str] = frozenset(
    {
        "LH-AUTH-004",  # JWT
        "LH-AUTH-005",  # Bearer
        "LH-AUTH-006",  # Basic
        "LH-AUTH-007",  # Cookie
        "LH-AUTH-009",  # OAuth code
        "LH-AUTH-010",  # Refresh token
        "LH-AUTH-011",  # Access/ID token
        "LH-AUTH-019",  # Session ID
    }
)


@dataclass(slots=True)
class SessionSummary:
    """Reconstructed lifetime and exposure footprint for a single session/token."""

    token_hash: str
    token_display: str
    token_type: str
    first_seen: datetime | None
    last_seen: datetime | None
    duration_seconds: float | None
    occurrences: int
    exposed_tags: list[str] = field(default_factory=list)
    exposed_pids: list[int] = field(default_factory=list)
    flows: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    line_numbers: list[int] = field(default_factory=list)


def reconstruct_sessions(findings: list[Finding]) -> list[SessionSummary]:
    """Group token/session findings by value hash to trace lifetime and exposure points."""
    grouped: dict[str, list[tuple[Finding, dict[str, object]]]] = {}
    for f in findings:
        if f.rule_id in SESSION_RULE_IDS or "session" in f.tags or "jwt" in f.tags or "token" in f.tags:
            if f.instances:
                for inst in f.instances:
                    if not inst.value_hash:
                        continue
                    grouped.setdefault(inst.value_hash, []).append(
                        (
                            f,
                            {
                                "display": inst.value or inst.value_masked,
                                "first_seen": inst.first_seen,
                                "last_seen": inst.last_seen,
                                "tags": inst.affected_tags,
                                "pids": inst.affected_pids,
                                "flows": inst.flow_contexts,
                                "lines": inst.line_numbers,
                                "occurrences": inst.occurrences,
                            },
                        )
                    )
            else:
                if not f.matched_value_hash:
                    continue
                grouped.setdefault(f.matched_value_hash, []).append(
                    (
                        f,
                        {
                            "display": f.matched_value or f.matched_value_masked,
                            "first_seen": f.first_seen,
                            "last_seen": f.last_seen,
                            "tags": f.affected_tags,
                            "pids": f.affected_pids,
                            "flows": [p.strip() for p in (f.flow_context or "").split(",") if p.strip()],
                            "lines": [ev.entry.line_no for ev in f.evidence_lines],
                            "occurrences": f.occurrences,
                        },
                    )
                )

    sessions: list[SessionSummary] = []
    for token_hash, items in grouped.items():
        timestamps = [
            ts
            for _, info in items
            for ts in (info["first_seen"], info["last_seen"])
            if isinstance(ts, datetime)
        ]
        first_seen = min(timestamps) if timestamps else None
        last_seen = max(timestamps) if timestamps else None
        duration = (
            round((last_seen - first_seen).total_seconds(), 3)
            if first_seen is not None and last_seen is not None
            else None
        )

        tags = sorted({str(t) for _, info in items for t in info["tags"] if t})  # type: ignore[attr-defined]
        pids = sorted({int(p) for _, info in items for p in info["pids"]})  # type: ignore[attr-defined]
        flows = sorted({str(fl) for _, info in items for fl in info["flows"] if fl})  # type: ignore[attr-defined]
        rule_ids = sorted({item.rule_id for item, _ in items})
        lines = sorted({int(ln) for _, info in items for ln in info["lines"]})  # type: ignore[attr-defined]
        occurrences = sum(int(info["occurrences"]) for _, info in items)  # type: ignore[arg-type]

        rep, rep_info = items[0]
        token_type = "JWT" if "jwt" in rep.tags else ("Cookie" if "cookie" in rep.tags else "Token/Session")
        sessions.append(
            SessionSummary(
                token_hash=token_hash,
                token_display=str(rep_info["display"]),
                token_type=token_type,
                first_seen=first_seen,
                last_seen=last_seen,
                duration_seconds=duration,
                occurrences=occurrences,
                exposed_tags=tags,
                exposed_pids=pids,
                flows=flows,
                rule_ids=rule_ids,
                line_numbers=lines,
            )
        )

    sessions.sort(key=lambda s: (s.occurrences, len(s.exposed_tags)), reverse=True)
    return sessions
