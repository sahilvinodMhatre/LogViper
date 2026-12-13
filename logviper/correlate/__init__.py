"""Event correlation (timeline builder, session reconstruction, attack chains)."""

from logviper.correlate.chains import correlate_chains, evaluate_sequence_rules
from logviper.correlate.session import SessionSummary, reconstruct_sessions
from logviper.correlate.timeline import (
    DebugBurstAnomaly,
    TagNoiseStat,
    TimelineBuilder,
    TimelineEvent,
)

__all__ = [
    "DebugBurstAnomaly",
    "SessionSummary",
    "TagNoiseStat",
    "TimelineBuilder",
    "TimelineEvent",
    "correlate_chains",
    "evaluate_sequence_rules",
    "reconstruct_sessions",
]
