"""Unit tests for logcat format detection across all supported formats."""

from __future__ import annotations

from datetime import datetime

from logviper.models import LogFormat, LogLevel
from logviper.parsing.formats import (
    detect_buffer_marker,
    detect_format,
    detect_line_format,
    match_line_for_format,
)


def test_detect_buffer_markers() -> None:
    assert detect_buffer_marker("--------- beginning of main") == "main"
    assert detect_buffer_marker("--------- beginning of crash") == "crash"
    assert detect_buffer_marker("--------- switch to events") == "events"
    assert detect_buffer_marker("12-13 14:22:01.123  1000  1001 I Tag: hi") is None


def test_match_all_supported_formats() -> None:
    # 1. threadtime
    m = match_line_for_format(
        "12-13 14:22:01.123  1234  5678 D AuthMgr : User logged in",
        LogFormat.THREADTIME,
        2026,
    )
    assert m is not None
    assert m.timestamp == datetime(2026, 12, 13, 14, 22, 1, 123000)
    assert m.pid == 1234
    assert m.tid == 5678
    assert m.level == LogLevel.DEBUG
    assert m.tag == "AuthMgr"
    assert m.message == "User logged in"

    # threadtime with uid and year and microseconds
    m_uid = match_line_for_format(
        "2026-12-13 14:22:01.123456 u0_a123 1234 5678 E Audio::Track: Failed",
        LogFormat.THREADTIME,
        2026,
    )
    assert m_uid is not None
    assert m_uid.timestamp == datetime(2026, 12, 13, 14, 22, 1, 123456)
    assert m_uid.tag == "Audio::Track"
    assert m_uid.message == "Failed"

    # 2. time
    m_time = match_line_for_format(
        "12-13 14:22:01.123 W/NetClient( 4321): Retrying",
        LogFormat.TIME,
        2026,
    )
    assert m_time is not None
    assert m_time.pid == 4321
    assert m_time.level == LogLevel.WARN
    assert m_time.tag == "NetClient"
    assert m_time.message == "Retrying"

    # 3. brief
    m_brief = match_line_for_format(
        "I/ActivityManager(  900): Displayed com.example.app/.MainActivity",
        LogFormat.BRIEF,
        2026,
    )
    assert m_brief is not None
    assert m_brief.pid == 900
    assert m_brief.level == LogLevel.INFO
    assert m_brief.tag == "ActivityManager"

    # 4. long header
    m_long = match_line_for_format(
        "[ 12-13 14:22:01.500  1234: 5678 E/AndroidRuntime  ]",
        LogFormat.LONG,
        2026,
    )
    assert m_long is not None
    assert m_long.pid == 1234
    assert m_long.tid == 5678
    assert m_long.level == LogLevel.ERROR
    assert m_long.tag == "AndroidRuntime"

    # 5. epoch
    m_epoch = match_line_for_format(
        "    1702477321.250  1234  5678 I KeyStore: Unlocked",
        LogFormat.EPOCH,
        2026,
    )
    assert m_epoch is not None
    assert m_epoch.timestamp is not None
    assert m_epoch.timestamp.microsecond == 250000
    assert m_epoch.tag == "KeyStore"

    # 6. process
    m_proc = match_line_for_format(
        "I( 1234) Start proc 5678:com.demo/u0a42  (ActivityManager)",
        LogFormat.PROCESS,
        2026,
    )
    assert m_proc is not None
    assert m_proc.pid == 1234
    assert m_proc.tag == "ActivityManager"
    assert m_proc.message == "Start proc 5678:com.demo/u0a42"

    # 7. tag
    m_tag = match_line_for_format("D/TokenStore: saved token", LogFormat.TAG, 2026)
    assert m_tag is not None
    assert m_tag.level == LogLevel.DEBUG
    assert m_tag.tag == "TokenStore"
    assert m_tag.message == "saved token"

    # 8. android studio classic & modern
    m_as_classic = match_line_for_format(
        "2026-12-13 14:22:01.123 1234-5678/com.example.app D/AuthMgr: token=abc",
        LogFormat.ANDROID_STUDIO,
        2026,
    )
    assert m_as_classic is not None
    assert m_as_classic.package == "com.example.app"
    assert m_as_classic.tid == 5678

    m_as_modern = match_line_for_format(
        "2026-12-13 14:22:01.123  1234-5678  AuthMgr  com.example.app  D  token=abc",
        LogFormat.ANDROID_STUDIO,
        2026,
    )
    assert m_as_modern is not None
    assert m_as_modern.package == "com.example.app"
    assert m_as_modern.tag == "AuthMgr"
    assert m_as_modern.message == "token=abc"


def test_auto_detect_format() -> None:
    lines = [
        "--------- beginning of main",
        "",
        "12-13 14:22:01.100  1000  1001 I Init    : booting",
        "12-13 14:22:01.200  1000  1001 D Auth    : ok",
        "12-13 14:22:01.300  1000  1001 W Net     : timeout",
    ]
    res = detect_format(lines, default_year=2026)
    assert res.detected_format == LogFormat.THREADTIME
    assert res.confidence == 1.0
    assert res.matched_lines == 3

    assert detect_line_format("D/BriefTag(123): hello") == LogFormat.BRIEF
    assert detect_line_format("unstructured raw text line") == LogFormat.RAW
