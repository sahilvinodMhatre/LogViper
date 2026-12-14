"""Tests for TruffleHog-style secret rules, instance sublisting, persistent sessions, app spawn, and crash auto-save."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from logviper.cli import create_console, main
from logviper.config import LogViperConfig
from logviper.engine.matcher import RuleEngine
from logviper.models import EvidenceContext, Finding, LogEntry, LogLevel, Severity
from logviper.parsing.parser import LogcatParser
from logviper.report.html import render_html_report
from logviper.report.json_out import build_json_report_dict
from logviper.report.markdown import render_markdown_report
from logviper.scoring.dedupe import deduplicate_findings, merge_findings
from logviper.sources import adb_live


def test_trufflehog_extended_secret_rules_detect_correctly() -> None:
    lines = [
        "openai_key=sk-proj-TestFakeOpenAiSecretToken1234567890abcd",
        "hf=hf_abcdefghijklmnopqrstuvwxyz12345678",
        "slack=https://hooks.slack.com/services/T12345678/B12345678/FakeSlackWebhookSecretToken1",
        "db=postgres://appuser:SuperDbPass99@db.internal:5432/prod",
        "shopify=shpat_0123456789abcdef0123456789abcdef",
        "age=AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
    ]
    entries = [
        LogEntry(line_no=idx + 1, level=LogLevel.DEBUG, tag="App", message=msg)
        for idx, msg in enumerate(lines)
    ]
    findings = list(RuleEngine.from_config(LogViperConfig(context_lines=0)).scan(entries))
    rule_ids = {f.rule_id for f in findings}
    assert {
        "LH-THOG-001",
        "LH-THOG-002",
        "LH-THOG-004",
        "LH-THOG-006",
        "LH-THOG-007",
        "LH-THOG-009",
        "LH-THOG-010",
    }.issubset(rule_ids)


def test_dedupe_sublists_distinct_instances_and_counts_duplicates_with_timestamps() -> None:
    t0 = datetime(2026, 12, 13, 18, 0, 0)
    entries = [
        LogEntry(line_no=1, level=LogLevel.DEBUG, timestamp=t0, pid=100, tag="Auth", message="secret=pass123"),
        LogEntry(line_no=2, level=LogLevel.DEBUG, timestamp=t0 + timedelta(seconds=5), pid=100, tag="Auth", message="secret=pass123"),
        LogEntry(line_no=3, level=LogLevel.DEBUG, timestamp=t0 + timedelta(seconds=12), pid=100, tag="Net", message="secret=OtherSecret99"),
    ]
    res = RuleEngine.from_config(LogViperConfig(context_lines=0)).scan(entries)
    auth_raw = [f for f in res if f.rule_id == "LH-AUTH-001"]
    deduped = deduplicate_findings(auth_raw)

    assert len(deduped) == 1
    main_finding = deduped[0]
    assert main_finding.occurrences == 3
    assert len(main_finding.instances) == 2

    inst_pass = next(i for i in main_finding.instances if i.value == "pass123")
    inst_other = next(i for i in main_finding.instances if i.value == "OtherSecret99")
    assert inst_pass.occurrences == 2
    assert len(inst_pass.timestamps) == 2
    assert inst_other.occurrences == 1
    assert len(inst_other.timestamps) == 1

    # Verify merge_findings across a subsequent session adds occurrences without duplicating entries
    t_next = t0 + timedelta(minutes=5)
    f_repeat = Finding(
        id="TMP",
        rule_id="LH-AUTH-001",
        title=main_finding.title,
        category="authentication",
        severity=Severity.CRITICAL,
        confidence=85,
        matched_value="pass123",
        matched_value_masked="p******",
        matched_value_hash=inst_pass.value_hash,
        first_seen=t_next,
        last_seen=t_next,
        affected_tags=["Auth"],
        affected_pids=[200],
        evidence_lines=[EvidenceContext(entry=LogEntry(line_no=99, timestamp=t_next, pid=200, tag="Auth", message="secret=pass123"))],
    )
    merged = merge_findings(deduped, [f_repeat])
    assert len(merged) == 1
    assert merged[0].occurrences == 4
    merged_pass = next(i for i in merged[0].instances if i.value == "pass123")
    assert merged_pass.occurrences == 3
    assert len(merged_pass.timestamps) == 3

    # Verify HTML, Markdown, and JSON serialize sublisted instances
    from logviper.pipeline import AnalysisPipeline, AnalysisResult, PipelineTelemetry

    fake_res = AnalysisResult(
        findings=merged,
        raw_finding_count=4,
        chain_findings=[],
        sessions=[],
        timeline_events=[],
        noisy_leakers=[],
        debug_bursts=[],
        pid_mappings={100: "com.demo.app"},
        telemetry=PipelineTelemetry(total_entries=4),
    )
    cfg = LogViperConfig()
    j = build_json_report_dict(fake_res, cfg, target_package="com.demo.app")
    assert j["findings"][0]["instance_count"] == 2
    assert len(j["findings"][0]["instances"]) == 2
    assert j["findings"][0]["instances"][0]["occurrences"] == 3

    md = render_markdown_report(fake_res, cfg, target_package="com.demo.app")
    assert "Detected Instances (Sublisted):" in md
    assert "`pass123`" in md and "**3x**" in md
    assert "`OtherSecret99`" in md

    html = render_html_report(fake_res, cfg, target_package="com.demo.app")
    assert "Detected Instances Sublist" in html
    assert "OtherSecret99" in html


def test_launch_app_uses_monkey_and_resolves_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append(cmd)
        if "monkey" in cmd:
            return SimpleNamespace(returncode=0, stdout="Events injected: 1", stderr="")
        if "pidof" in cmd:
            return SimpleNamespace(returncode=0, stdout="7788\n", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(adb_live.subprocess, "run", fake_run)
    launched, pids = adb_live.launch_app("adb", "com.demo.app", serial="emu-1")
    assert launched is True
    assert pids == {7788}
    assert any("monkey" in c for c in calls)


def test_cli_live_sessions_persist_spawn_and_crash_auto_checkpoint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from logviper.sources.adb_live import AdbDevice

    sessions_dir = tmp_path / "sessions"
    out_dir = tmp_path / "report_out"

    monkeypatch.setattr("logviper.cli._is_interactive_tty", lambda _c: True)
    monkeypatch.setattr("logviper.cli.discover_adb", lambda p=None: "adb")
    monkeypatch.setattr(
        "logviper.cli.list_devices",
        lambda adb_bin: [AdbDevice(serial="emu-1", state="device", model="Pixel")],
    )
    monkeypatch.setattr(
        "logviper.cli.list_installed_packages",
        lambda adb_bin, serial=None, third_party_only=True: ["infosecadventures.allsafe"],
    )

    spawned: list[str] = []
    # Session 1: app is NOT running -> prompt asks to spawn -> user says Yes
    monkeypatch.setattr("logviper.cli.resolve_package_pids", lambda adb_bin, pkg, serial=None: set())

    def _fake_launch(adb_bin: str, pkg: str, serial: str | None = None):
        spawned.append(pkg)
        return True, {4536}

    monkeypatch.setattr("logviper.cli.launch_app", _fake_launch)

    crash_checkpoint_seen: list[bool] = []

    class _Session1Source:
        def __init__(self, **kwargs) -> None:
            pass

        def stop(self) -> None:
            pass

        def read_entries(self, mapper=None):
            lines = [
                "12-13 18:10:00.100   900   900 I ActivityManager: Start proc 4536:infosecadventures.allsafe/u0a200 for activity {infosecadventures.allsafe/.Main}",
                "12-13 18:10:01.100  4536  4536 D ALLSAFE : User entered secret: pass123",
                "12-13 18:10:02.100  4536  4536 E AndroidRuntime: FATAL EXCEPTION: main",
                "12-13 18:10:02.101  4536  4536 E AndroidRuntime: Process: infosecadventures.allsafe, PID: 4536",
                "12-13 18:10:02.102  4536  4536 E AndroidRuntime: java.lang.RuntimeException: boom",
                "12-13 18:10:02.103  4536  4536 E AndroidRuntime: \tat infosecadventures.allsafe.Main.go(Main.kt:12)",
                "12-13 18:10:02.104  4536  4536 E AndroidRuntime: \tat android.app.Activity.performCreate(Activity.java:1)",
                "12-13 18:10:02.110   900   900 I ActivityManager: Process infosecadventures.allsafe (pid 4536) has died",
            ]
            for entry in LogcatParser(source_file="adb://emu-1", default_year=2026).parse_lines(lines):
                if mapper:
                    mapper.enrich(entry)
                yield entry
                if "has died" in entry.message and (out_dir / "report.json").is_file():
                    crash_checkpoint_seen.append(True)

    monkeypatch.setattr("logviper.cli.AdbLiveSource", _Session1Source)

    # Interactive prompts Run 1: save persistent session ('y'), name ('allsafe_test'), pick app (#1), spawn ('y')
    answers1 = iter(["y", "allsafe_test", "1", "y"])
    con1 = create_console(force_terminal=False, width=120)
    monkeypatch.setattr(con1, "input", lambda prompt="": next(answers1))

    rc1 = main(
        [
            "live",
            "--out",
            str(out_dir),
            "--sessions-dir",
            str(sessions_dir),
            "--formats",
            "console,json,html",
            "--no-banner",
        ],
        out_console=con1,
    )
    assert rc1 == 0
    assert spawned == ["infosecadventures.allsafe"]
    assert crash_checkpoint_seen == [True]
    assert (sessions_dir / "allsafe_test.json").is_file()
    assert (sessions_dir / "allsafe_test.log").is_file()
    saved1 = json.loads((sessions_dir / "allsafe_test.json").read_text(encoding="utf-8"))
    assert saved1["crash_checkpoints"] >= 1
    assert saved1["stored_log_lines"] == 8
    raw_log1 = (sessions_dir / "allsafe_test.log").read_text(encoding="utf-8")
    assert "User entered secret: pass123" in raw_log1
    assert "FATAL EXCEPTION: main" in raw_log1

    rep1 = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    auth1 = next(f for f in rep1["findings"] if f["rule_id"] == "LH-AUTH-001")
    assert auth1["occurrences"] == 1

    # Session 2: resume stored session #1, keep package ('y'), app IS running -> add repeat pass123 + new secret
    monkeypatch.setattr("logviper.cli.resolve_package_pids", lambda adb_bin, pkg, serial=None: {8899})

    class _Session2Source:
        def __init__(self, **kwargs) -> None:
            pass

        def stop(self) -> None:
            pass

        def read_entries(self, mapper=None):
            lines = [
                "12-13 18:20:00.100  8899  8899 D ALLSAFE : User entered secret: pass123",
                "12-13 18:20:05.100  8899  8899 D ALLSAFE : User entered secret: SecondSecret99",
            ]
            for entry in LogcatParser(source_file="adb://emu-1", default_year=2026).parse_lines(lines):
                if mapper:
                    mapper.enrich(entry)
                yield entry

    monkeypatch.setattr("logviper.cli.AdbLiveSource", _Session2Source)
    answers2 = iter(["1", "y"])
    con2 = create_console(force_terminal=False, width=120)
    monkeypatch.setattr(con2, "input", lambda prompt="": next(answers2))

    rc2 = main(
        [
            "live",
            "--out",
            str(out_dir),
            "--sessions-dir",
            str(sessions_dir),
            "--formats",
            "console,json,html",
            "--no-banner",
        ],
        out_console=con2,
    )
    assert rc2 == 0

    rep2 = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    auth2 = next(f for f in rep2["findings"] if f["rule_id"] == "LH-AUTH-001")
    # No duplicate main findings; pass123 occurred twice across 2 sessions, SecondSecret99 is sublisted!
    assert len([f for f in rep2["findings"] if f["rule_id"] == "LH-AUTH-001"]) == 1
    assert auth2["occurrences"] == 3
    assert auth2["instance_count"] == 2
    inst_map = {inst["value"]: inst for inst in auth2["instances"]}
    assert inst_map["pass123"]["occurrences"] == 2
    assert len(inst_map["pass123"]["timestamps"]) == 2
    assert inst_map["SecondSecret99"]["occurrences"] == 1

    saved2 = json.loads((sessions_dir / "allsafe_test.json").read_text(encoding="utf-8"))
    assert saved2["stored_log_lines"] == 10
    raw_log2 = (sessions_dir / "allsafe_test.log").read_text(encoding="utf-8")
    assert "User entered secret: pass123" in raw_log2
    assert "SecondSecret99" in raw_log2


def test_is_interactive_tty_true_for_default_cli_console_and_ignores_historical_crashes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import logviper.cli as cli_mod
    from logviper.pipeline import AnalysisPipeline

    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    assert cli_mod._is_interactive_tty(cli_mod.console) is True
    assert cli_mod._is_interactive_tty(None) is True

    # Historical crash in ring buffer BEFORE crash_after must NOT trigger crash auto-save,
    # and crash-buffer non-crash messages must NOT trigger crash auto-save either.
    lines = [
        "12-13 18:00:00.100   900   900 I ActivityManager: Start proc 4536:infosecadventures.allsafe/u0a200 for activity {infosecadventures.allsafe/.Main}",
        "--------- beginning of crash",
        "12-13 18:05:00.100  4536  4536 E AndroidRuntime: FATAL EXCEPTION: main",
        "12-13 18:05:00.101  4536  4536 E AndroidRuntime: Process: infosecadventures.allsafe, PID: 4536",
        "12-13 18:05:00.102  4536  4536 E AndroidRuntime: java.lang.RuntimeException: old crash",
        "12-13 18:05:00.103  4536  4536 E AndroidRuntime: \tat infosecadventures.allsafe.Old.x(Old.kt:1)",
        "12-13 19:07:05.000  4536  4536 I ALLSAFE : normal log after startup",
    ]
    entries = list(LogcatParser(source_file="adb://emu-1", default_year=2026).parse_lines(lines))
    crash_calls: list[int] = []
    AnalysisPipeline(
        config=LogViperConfig(),
        target_package="infosecadventures.allsafe",
    ).run(
        entries,
        on_crash=lambda snap: crash_calls.append(len(snap.findings)),
        crash_after=datetime(2026, 12, 13, 19, 7, 0),
    )
    assert crash_calls == []


def test_different_sessions_use_separate_report_folders(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sessions_dir = tmp_path / "sessions"
    base_reports = tmp_path / "reports"
    cfg_file = tmp_path / "logviper.yaml"
    cfg_file.write_text(f"output_dir: {base_reports.as_posix()}\n", encoding="utf-8")

    class _FakeSourceAlpha:
        def __init__(self, **kwargs) -> None:
            pass

        def stop(self) -> None:
            pass

        def read_entries(self, mapper=None):
            yield from LogcatParser(source_file="adb://emu-1", default_year=2026).parse_lines(
                ["12-13 19:15:00.100  1111  1111 D Alpha : secret=AlphaSecret11"]
            )

    class _FakeSourceBeta:
        def __init__(self, **kwargs) -> None:
            pass

        def stop(self) -> None:
            pass

        def read_entries(self, mapper=None):
            yield from LogcatParser(source_file="adb://emu-1", default_year=2026).parse_lines(
                ["12-13 19:16:00.100  2222  2222 D Beta  : secret=BetaSecret22"]
            )

    monkeypatch.setattr("logviper.cli.AdbLiveSource", _FakeSourceAlpha)
    con1 = create_console(force_terminal=False, width=120)
    rc1 = main(
        [
            "live",
            "--config",
            str(cfg_file),
            "-s",
            "emu-1",
            "--package",
            "com.example.alpha",
            "--session",
            "session_alpha",
            "--sessions-dir",
            str(sessions_dir),
            "--formats",
            "json",
            "--no-spawn",
            "--no-banner",
        ],
        out_console=con1,
    )
    assert rc1 == 0

    monkeypatch.setattr("logviper.cli.AdbLiveSource", _FakeSourceBeta)
    con2 = create_console(force_terminal=False, width=120)
    rc2 = main(
        [
            "live",
            "--config",
            str(cfg_file),
            "-s",
            "emu-1",
            "--package",
            "com.example.beta",
            "--session",
            "session_beta",
            "--sessions-dir",
            str(sessions_dir),
            "--formats",
            "json",
            "--no-spawn",
            "--no-banner",
        ],
        out_console=con2,
    )
    assert rc2 == 0

    alpha_report = base_reports / "session_alpha" / "report.json"
    beta_report = base_reports / "session_beta" / "report.json"
    assert alpha_report.is_file()
    assert beta_report.is_file()

    alpha_data = json.loads(alpha_report.read_text(encoding="utf-8"))
    beta_data = json.loads(beta_report.read_text(encoding="utf-8"))
    assert alpha_data["findings"][0]["matched_value"] == "AlphaSecret11"
    assert beta_data["findings"][0]["matched_value"] == "BetaSecret22"


def test_instant_finding_callback_without_waiting_for_context_and_continues_after_crash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from logviper.pipeline import AnalysisPipeline

    immediate_events: list[tuple[int, str]] = []
    processed_lines: list[int] = []

    def _entry_stream():
        lines = [
            "12-13 18:10:00.100   900   900 I ActivityManager: Start proc 5001:com.demo.live/u0a200 for activity {com.demo.live/.Main}",
            "12-13 18:10:01.100  5001  5001 D Auth    : password=InstantSecret01",
            "12-13 18:10:02.100  5001  5001 I App     : unrelated line 1",
            "12-13 18:10:03.100  5001  5001 E AndroidRuntime: FATAL EXCEPTION: main",
            "12-13 18:10:03.101  5001  5001 E AndroidRuntime: Process: com.demo.live, PID: 5001",
            "12-13 18:10:03.102  5001  5001 E AndroidRuntime: java.lang.RuntimeException: crash",
            "12-13 18:10:04.100   900   900 I ActivityManager: Start proc 5002:com.demo.live/u0a200 for activity {com.demo.live/.Main}",
            "12-13 18:10:05.100  5002  5002 D Auth    : password=PostCrashSecret02",
        ]
        parser = LogcatParser(source_file="adb://emu-1", default_year=2026, fold_continuations=False)
        for entry in parser.parse_lines(lines):
            processed_lines.append(entry.line_no)
            yield entry

    crash_snapshots: list[int] = []
    res = AnalysisPipeline(
        config=LogViperConfig(context_lines=3),
        target_package="com.demo.live",
    ).run(
        _entry_stream(),
        on_finding=lambda f: immediate_events.append((len(processed_lines), f.matched_value)),
        on_crash=lambda snap: crash_snapshots.append(len(snap.findings)),
    )

    # InstantSecret01 was logged on line 2 -> notified immediately when line 2 was processed (not delayed until line 5!)
    assert (2, "InstantSecret01") in immediate_events
    # PostCrashSecret02 logged AFTER the crash checkpoint was emitted -> still captured and notified!
    assert (8, "PostCrashSecret02") in immediate_events
    assert len(crash_snapshots) >= 1
    assert any(
        inst.value == "PostCrashSecret02"
        for f in res.findings
        for inst in f.instances
    )


def test_cli_sessions_list_delete_and_interactive_delete(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from io import StringIO
    from logviper.session_store import SavedSession, save_session, session_log_path

    sessions_dir = tmp_path / "sessions"
    rep_root = tmp_path / "reports"
    rep_one = rep_root / "sess_one"
    rep_two = rep_root / "sess_two"
    rep_one.mkdir(parents=True)
    rep_two.mkdir(parents=True)
    (rep_one / "report.json").write_text("{}", encoding="utf-8")
    (rep_two / "report.json").write_text("{}", encoding="utf-8")

    s1 = SavedSession(
        session_id="sess_one",
        name="sess_one",
        target_package="com.one.app",
        output_dir=str(rep_one),
        log_file=str(session_log_path(sessions_dir, "sess_one")),
        stored_log_lines=2,
    )
    s2 = SavedSession(
        session_id="sess_two",
        name="sess_two",
        target_package="com.two.app",
        output_dir=str(rep_two),
        log_file=str(session_log_path(sessions_dir, "sess_two")),
        stored_log_lines=3,
    )
    save_session(s1, sessions_dir)
    save_session(s2, sessions_dir)
    session_log_path(sessions_dir, "sess_one").write_text("line1\nline2\n", encoding="utf-8")
    session_log_path(sessions_dir, "sess_two").write_text("a\nb\nc\n", encoding="utf-8")

    buf = StringIO()
    con = create_console(file=buf, force_terminal=False, width=120)
    assert main(["sessions", "list", "--sessions-dir", str(sessions_dir), "--no-banner"], out_console=con) == 0
    assert "sess_one" in buf.getvalue()
    assert "sess_two" in buf.getvalue()

    # CLI delete single session with --with-reports
    assert (
        main(
            [
                "sessions",
                "delete",
                "sess_one",
                "--with-reports",
                "--sessions-dir",
                str(sessions_dir),
                "--no-banner",
            ],
            out_console=con,
        )
        == 0
    )
    assert not (sessions_dir / "sess_one.json").exists()
    assert not (sessions_dir / "sess_one.log").exists()
    assert not rep_one.exists()
    assert (sessions_dir / "sess_two.json").is_file()

    # Deleting missing session returns error code 2
    assert (
        main(
            ["sessions", "delete", "does_not_exist", "--sessions-dir", str(sessions_dir), "--no-banner"],
            out_console=con,
        )
        == 2
    )

    # Interactive delete inside `live` session prompt: 'd 1' deletes sess_two, then 'n' -> no saved sessions -> skip ('n')
    monkeypatch.setattr("logviper.cli._is_interactive_tty", lambda _c: True)
    answers = iter(["d 1", "n"])
    con_i = create_console(file=StringIO(), force_terminal=False, width=120)
    monkeypatch.setattr(con_i, "input", lambda prompt="": next(answers))

    import logviper.cli as cli_mod

    chosen_sess, chosen_name, use_sess = cli_mod._select_session_interactively(
        LogViperConfig(sessions_dir=str(sessions_dir)),
        con_i,
    )
    assert chosen_sess is None and chosen_name is None and use_sess is False
    assert not (sessions_dir / "sess_two.json").exists()
    assert not (sessions_dir / "sess_two.log").exists()
    assert not rep_two.exists()

    # CLI delete --all on two more sessions
    save_session(s1, sessions_dir)
    save_session(s2, sessions_dir)
    assert (
        main(
            ["sessions", "delete", "--all", "--sessions-dir", str(sessions_dir), "--no-banner"],
            out_console=con,
        )
        == 0
    )
    assert list(sessions_dir.glob("*.json")) == []
