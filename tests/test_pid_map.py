"""Unit tests for PID-to-package mapping and ownership classification."""

from __future__ import annotations

from logviper.enrich.pid_map import PidPackageMapper, canonical_package_name
from logviper.models import LogEntry


def test_canonical_package_name_strips_process_suffix() -> None:
    assert canonical_package_name("com.example.app:remote") == "com.example.app"
    assert canonical_package_name("com.example.app") == "com.example.app"


def test_pid_mapper_learns_from_logcat_events_and_reuse() -> None:
    mapper = PidPackageMapper(target_package="com.target.bank")

    e1 = LogEntry(
        line_no=1,
        tag="ActivityManager",
        pid=1000,
        message="Start proc 4500:com.target.bank/u0a201 for activity {com.target.bank/.LoginActivity}",
    )
    mapper.enrich(e1)
    assert mapper.resolve(4500) == "com.target.bank"

    e2 = LogEntry(line_no=2, tag="AuthMgr", pid=4500, message="PIN verified")
    mapper.enrich(e2)
    assert e2.package == "com.target.bank"
    assert mapper.ownership(e2) == "target"

    e3 = LogEntry(
        line_no=3,
        tag="am_proc_start",
        buffer="events",
        pid=1000,
        message="[0,5500,10255,com.other.evil,service,{com.other.evil/.SpyService}]",
    )
    mapper.enrich(e3)
    e4 = LogEntry(line_no=4, tag="Reader", pid=5500, message="Read token for com.target.bank")
    mapper.enrich(e4)
    assert e4.package == "com.other.evil"
    assert mapper.ownership(e4) == "other"

    # PID reuse overrides previous package
    e5 = LogEntry(
        line_no=5,
        tag="AndroidRuntime",
        pid=4500,
        message="Process: com.reused.app:worker, PID: 4500",
    )
    mapper.enrich(e5)
    assert mapper.resolve(4500) == "com.reused.app"

    e6 = LogEntry(line_no=6, tag="UnknownTag", pid=9999, message="unmapped")
    assert mapper.ownership(e6) == "unknown"
