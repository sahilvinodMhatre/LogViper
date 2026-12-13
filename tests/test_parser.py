"""Unit tests for the streaming LogcatParser and MultilineAssembler."""

from __future__ import annotations

from logviper.models import LogFormat, LogLevel
from logviper.parsing.multiline import is_stack_trace_line
from logviper.parsing.parser import LogcatParser


def test_parse_threadtime_with_buffers_and_folded_stacktrace() -> None:
    lines = [
        "--------- beginning of main",
        "12-13 14:22:01.100  1234  5678 D AuthMgr : login started",
        "--------- beginning of crash",
        "12-13 14:22:02.200  1234  5678 E AndroidRuntime: FATAL EXCEPTION: main",
        "java.lang.NullPointerException: Attempt to invoke virtual method",
        "\tat com.example.auth.LoginActivity.onCreate(LoginActivity.java:42)",
        "\t... 8 more",
        "12-13 14:22:03.000  1234  5678 I Cleanup : done",
    ]
    parser = LogcatParser(source_file="app.log", default_year=2026, fold_continuations=True)
    entries = list(parser.parse_lines(lines))

    assert parser.detected_format == LogFormat.THREADTIME
    assert len(entries) == 3

    assert entries[0].buffer == "main"
    assert entries[0].tag == "AuthMgr"

    assert entries[1].buffer == "crash"
    assert entries[1].level == LogLevel.ERROR
    assert "NullPointerException" in entries[1].message
    assert "LoginActivity.java:42" in entries[1].message
    assert entries[1].is_continuation is False

    assert entries[2].tag == "Cleanup"
    assert entries[2].line_no == 8


def test_parse_unfolded_continuations_emit_continuation_entries() -> None:
    lines = [
        "D/NetMgr( 222): Request body:",
        '  {"user": "alice"}',
        "\tat com.example.Net.send(Net.java:19)",
    ]
    parser = LogcatParser(
        log_format=LogFormat.BRIEF,
        fold_continuations=False,
    )
    entries = list(parser.parse_lines(lines))

    assert len(entries) == 3
    assert entries[0].is_continuation is False
    assert entries[1].is_continuation is True
    assert entries[1].pid == 222
    assert entries[1].tag == "NetMgr"
    assert entries[2].is_continuation is True
    assert is_stack_trace_line(entries[2].message)


def test_parse_long_format_multiline_blocks() -> None:
    lines = [
        "[ 12-13 14:22:01.123  1234: 5678 D/HttpLog  ]",
        "POST /api/login HTTP/1.1",
        '{"username": "bob"}',
        "",
        "[ 12-13 14:22:02.000  1234:0x162e I/HttpLog  ]",
        "200 OK",
        "",
    ]
    parser = LogcatParser(default_year=2026)
    entries = list(parser.parse_lines(lines))

    assert parser.detected_format == LogFormat.LONG
    assert len(entries) == 2
    assert entries[0].message == 'POST /api/login HTTP/1.1\n{"username": "bob"}'
    assert entries[0].tid == 5678
    assert entries[1].message == "200 OK"
    assert entries[1].tid == 0x162E


def test_parse_all_remaining_formats() -> None:
    samples = {
        LogFormat.TIME: ["12-13 14:22:01.123 I/App(100): hello"],
        LogFormat.EPOCH: ["1702477321.123  100  101 D Tag : hello"],
        LogFormat.PROCESS: ["W( 100) warning msg  (MyTag)"],
        LogFormat.TAG: ["E/MyTag: error msg"],
        LogFormat.ANDROID_STUDIO: [
            "2026-12-13 14:22:01.123  100-101  MyTag  com.demo.app  I  started"
        ],
        LogFormat.RAW: ["plain unformatted log line"],
    }
    for expected_fmt, lines in samples.items():
        parser = LogcatParser(default_year=2026)
        entries = list(parser.parse_lines(lines))
        assert len(entries) == 1
        assert entries[0].log_format == expected_fmt


def test_mixed_encoding_and_line_truncation() -> None:
    bad_bytes = b"12-13 14:22:01.123  100  101 D Tag : invalid-\xff\xfe-bytes-" + (b"A" * 1024)
    parser = LogcatParser(default_year=2026, max_line_bytes=300)
    entries = list(parser.parse_lines([bad_bytes]))

    assert len(entries) == 1
    assert entries[0].truncated is True
    assert "\ufffd" in entries[0].message
    assert len(entries[0].raw_line.encode("utf-8")) <= 300


def test_orphan_and_malformed_lines_do_not_crash() -> None:
    lines = [
        "orphan leading line before header",
        "12-13 14:22:01.123  100  101 I Tag : valid",
        "malformed trailing text",
    ]
    parser = LogcatParser(log_format=LogFormat.THREADTIME, default_year=2026)
    entries = list(parser.parse_lines(lines))

    assert len(entries) == 2
    assert entries[0].log_format == LogFormat.RAW
    assert entries[0].message == "orphan leading line before header"
    assert "malformed trailing text" in entries[1].message
