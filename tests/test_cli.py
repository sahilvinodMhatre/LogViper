"""Unit tests for the LogViper CLI scaffolding."""

from __future__ import annotations

from io import StringIO
from pathlib import Path

from rich.console import Console

from logviper.cli import build_parser, create_console, main


def _capture_console() -> tuple[Console, StringIO]:
    buf = StringIO()
    con = create_console(file=buf, force_terminal=False, width=120)
    return con, buf


def test_cli_analyze_file(tmp_path: Path) -> None:
    log_file = tmp_path / "sample.log"
    log_file.write_text(
        "12-13 14:22:01.123  1234  5678 I AuthMgr : Login success\n"
        "12-13 14:22:02.456  1234  5678 E NetMgr  : Connection failed\n",
        encoding="utf-8",
    )
    con, buf = _capture_console()
    rc = main(["analyze", str(log_file), "--formats", "console", "--no-banner"], out_console=con)
    output = buf.getvalue()

    assert rc == 0
    assert "threadtime" in output
    assert "Total Entries" in output
    assert "AuthMgr" in output


def test_cli_analyze_directory_dry_run(tmp_path: Path) -> None:
    (tmp_path / "a.log").write_text("D/TagA(10): one\n", encoding="utf-8")
    (tmp_path / "b.log").write_text("I/TagB(20): two\n", encoding="utf-8")
    con, buf = _capture_console()

    rc = main(["analyze", str(tmp_path), "--dry-run"], out_console=con)
    assert rc == 0
    assert "Dry-run complete" in buf.getvalue()


def test_cli_analyze_missing_path_returns_error(tmp_path: Path) -> None:
    con, buf = _capture_console()
    rc = main(["analyze", str(tmp_path / "missing.log"), "--no-banner"], out_console=con)
    assert rc == 2
    assert "Input error" in buf.getvalue()


def test_cli_subcommands_parse_cleanly() -> None:
    parser = build_parser()
    live_args = parser.parse_args(["live", "-s", "emulator-5554", "--package", "com.demo"])
    assert live_args.command == "live"
    assert live_args.serial == "emulator-5554"

    rules_args = parser.parse_args(["rules", "lint"])
    assert rules_args.command == "rules"
    assert rules_args.rules_action == "lint"

    diff_args = parser.parse_args(["diff", "old.json", "new.json"])
    assert diff_args.command == "diff"

    redact_args = parser.parse_args(["redact", "in.log", "--out", "out.log"])
    assert redact_args.command == "redact"
    assert redact_args.out == "out.log"

    mask_args = parser.parse_args(["analyze", "in.log", "--mask"])
    assert mask_args.unmask is False

    unmask_args = parser.parse_args(["analyze", "in.log", "--unmask"])
    assert unmask_args.unmask is True


def test_cli_bugreport_command(tmp_path: Path) -> None:
    import zipfile

    zip_path = tmp_path / "br.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr(
            "bugreport-dev.txt",
            "------ MAIN LOG ------\n12-13 14:22:01.123  100  101 I Tag : br ok\n",
        )
    con, buf = _capture_console()
    rc = main(["bugreport", str(zip_path), "--formats", "console", "--no-banner"], out_console=con)
    assert rc == 0
    assert "bugreport" in buf.getvalue()
    assert "Sections Extracted" in buf.getvalue()


def test_cli_rules_lint_list_new_and_analyze_findings(tmp_path: Path) -> None:
    con, buf = _capture_console()
    assert main(["rules", "lint", "--no-banner"], out_console=con) == 0
    assert "PASS" in buf.getvalue()

    con_list, buf_list = _capture_console()
    assert main(["rules", "list", "--only", "authentication", "--no-banner"], out_console=con_list) == 0
    assert "LH-AUTH-001" in buf_list.getvalue()

    skel_out = tmp_path / "custom.yaml"
    con_new, _ = _capture_console()
    assert main(["rules", "new", "LH-CUST-001", "--out", str(skel_out), "--no-banner"], out_console=con_new) == 0
    assert skel_out.is_file()

    vuln_log = tmp_path / "vuln.log"
    vuln_log.write_text(
        "12-13 14:30:00.100  1234  1234 D AuthMgr : password=SecretPassword99\n",
        encoding="utf-8",
    )
    con_unmasked, buf_unmasked = _capture_console()
    assert (
        main(
            ["analyze", str(vuln_log), "--formats", "console", "--no-banner"],
            out_console=con_unmasked,
        )
        == 0
    )
    assert "SecretPassword99" in buf_unmasked.getvalue()

    con_masked, buf_masked = _capture_console()
    assert (
        main(
            ["analyze", str(vuln_log), "--mask", "--formats", "console", "--no-banner"],
            out_console=con_masked,
        )
        == 0
    )
    assert "SecretPassword99" not in buf_masked.getvalue()


def test_cli_live_streams_realtime_and_exports_reports(tmp_path: Path, monkeypatch) -> None:
    from logviper.parsing.parser import LogcatParser

    sample_lines = [
        "12-13 14:30:00.100  1234  1234 D AuthMgr : password=LiveStreamSecret99\n",
        "12-13 14:30:01.100  1234  1234 I OkHttp  : --> GET http://10.0.2.2:8080/api/login\n",
    ]

    class _FakeAdbLiveSource:
        def __init__(self, **kwargs) -> None:
            self.stopped = False

        def stop(self) -> None:
            self.stopped = True

        def read_entries(self, mapper=None):
            yield from LogcatParser(source_file="adb://emulator-5554").parse_lines(sample_lines)

    monkeypatch.setattr("logviper.cli.AdbLiveSource", _FakeAdbLiveSource)

    out_dir = tmp_path / "live_report"
    con, buf = _capture_console()
    rc = main(
        [
            "live",
            "-s",
            "emulator-5554",
            "--package",
            "com.example.vuln",
            "--out",
            str(out_dir),
            "--formats",
            "console,html,json",
            "--no-session",
            "--no-banner",
        ],
        out_console=con,
    )
    assert rc == 0
    out_text = buf.getvalue()
    assert "Streaming live logcat for com.example.vuln" in out_text
    assert "LH-AUTH-001" in out_text
    assert "LiveStreamSecret99" in out_text
    assert (out_dir / "report.html").is_file()
    assert (out_dir / "report.json").is_file()

    con_masked, buf_masked = _capture_console()
    rc_masked = main(
        [
            "live",
            "-s",
            "emulator-5554",
            "--package",
            "com.example.vuln",
            "--mask",
            "--formats",
            "console",
            "--no-session",
            "--no-banner",
        ],
        out_console=con_masked,
    )
    assert rc_masked == 0
    assert "LiveStreamSecret99" not in buf_masked.getvalue()


def test_cli_live_interactive_device_and_package_lookup(tmp_path: Path, monkeypatch) -> None:
    from logviper.parsing.parser import LogcatParser
    from logviper.sources.adb_live import AdbDevice

    captured: dict[str, object] = {}

    class _FakeAdbLiveSource:
        def __init__(self, **kwargs) -> None:
            captured.update(kwargs)

        def stop(self) -> None:
            pass

        def read_entries(self, mapper=None):
            yield from LogcatParser(source_file="adb://emu-2").parse_lines(
                ["12-13 14:30:00.100  1234  1234 D AuthMgr : password=InteractivePass77\n"]
            )

    monkeypatch.setattr("logviper.cli.discover_adb", lambda p=None: "adb")
    monkeypatch.setattr(
        "logviper.cli.list_devices",
        lambda adb_bin: [
            AdbDevice(serial="emu-1", state="device", model="Pixel_7"),
            AdbDevice(serial="emu-2", state="device", model="Pixel_8"),
        ],
    )

    def _fake_list_packages(adb_bin: str, serial: str | None = None, third_party_only: bool = True):
        assert serial == "emu-2"
        if third_party_only:
            return ["com.alpha.shop", "com.beta.bank", "com.gamma.chat"]
        return ["com.android.settings", "com.alpha.shop", "com.beta.bank"]

    monkeypatch.setattr("logviper.cli.list_installed_packages", _fake_list_packages)
    monkeypatch.setattr("logviper.cli.AdbLiveSource", _FakeAdbLiveSource)

    # Sequence of user inputs: pick device #2, filter by 'bank', pick #1 from filtered table
    answers = iter(["2", "bank", "1"])
    con, buf = _capture_console()
    monkeypatch.setattr(con, "input", lambda prompt="": next(answers))

    out_dir = tmp_path / "interactive_report"
    rc = main(
        ["live", "--out", str(out_dir), "--formats", "console,json", "--no-session", "--no-banner"],
        out_console=con,
    )
    assert rc == 0
    assert captured["serial"] == "emu-2"
    assert captured["package"] == "com.beta.bank"
    out_text = buf.getvalue()
    assert "Connected Android Devices" in out_text
    assert "com.beta.bank" in out_text
    assert "InteractivePass77" in out_text
    assert (out_dir / "report.json").is_file()


def test_cli_live_keyboard_interrupt_still_finalizes_reports(tmp_path: Path, monkeypatch) -> None:
    from logviper.parsing.parser import LogcatParser

    class _InterruptingAdbSource:
        def __init__(self, **kwargs) -> None:
            self.stopped = False

        def stop(self) -> None:
            self.stopped = True

        def read_entries(self, mapper=None):
            yield from LogcatParser(source_file="adb://emu-1").parse_lines(
                ["12-13 17:40:00.100  1234  1234 D AuthMgr : password=BeforeInterruptPass1\n"]
            )
            raise KeyboardInterrupt()

    monkeypatch.setattr("logviper.cli.AdbLiveSource", _InterruptingAdbSource)
    out_dir = tmp_path / "sigint_report"
    con, buf = _capture_console()
    rc = main(
        [
            "live",
            "-s",
            "emu-1",
            "--package",
            "com.example.app",
            "--out",
            str(out_dir),
            "--formats",
            "console,html,json",
            "--no-session",
            "--no-banner",
        ],
        out_console=con,
    )
    assert rc == 0
    assert (out_dir / "report.json").is_file()
    assert (out_dir / "report.html").is_file()
    assert "BeforeInterruptPass1" in buf.getvalue()


def test_package_table_shows_app_name_before_package_and_filters_by_name(monkeypatch) -> None:
    from logviper.cli import _select_package_interactively

    monkeypatch.setattr(
        "logviper.cli.list_installed_packages",
        lambda adb_bin, serial=None, third_party_only=True: [
            "com.alpha.shop",
            "com.xyz.p1234",
        ],
    )
    monkeypatch.setattr(
        "logviper.cli.resolve_package_names",
        lambda adb_bin, pkgs, serial=None: {
            "com.alpha.shop": "Alpha Shop",
            "com.xyz.p1234": "Acme Pay",
        },
    )

    # Filter by app name 'Acme Pay' (which does not appear in package id) then select #1
    answers = iter(["Acme", "1"])
    con, buf = _capture_console()
    monkeypatch.setattr(con, "input", lambda prompt="": next(answers))

    selected = _select_package_interactively("adb", "emu-1", con)
    assert selected == "com.xyz.p1234"
    out_text = buf.getvalue()
    assert "App Name" in out_text
    assert "Package" in out_text
    assert out_text.index("App Name") < out_text.index("Package")
    assert "Acme Pay" in out_text
    assert out_text.index("Acme Pay") < out_text.index("com.xyz.p1234")


def test_cli_live_defaults_to_unlimited_duration_and_normalizes_zero(tmp_path: Path, monkeypatch) -> None:
    parser = build_parser()
    assert parser.parse_args(["live"]).duration is None
    assert parser.parse_args(["live", "--duration", "0"]).duration == 0
    assert parser.parse_args(["live", "--duration", "120"]).duration == 120

    seen_durations: list[object] = []

    class _FakeSource:
        stop_reason = "eof"

        def __init__(self, **kwargs) -> None:
            seen_durations.append(kwargs.get("duration"))

        def stop(self) -> None:
            pass

        def read_entries(self, mapper=None):
            return iter(())

    monkeypatch.setattr("logviper.cli.AdbLiveSource", _FakeSource)

    con_default, buf_default = _capture_console()
    rc_default = main(
        [
            "live",
            "-s",
            "emu-1",
            "--package",
            "com.example.app",
            "--out",
            str(tmp_path / "r1"),
            "--formats",
            "console",
            "--no-session",
            "--no-banner",
        ],
        out_console=con_default,
    )
    assert rc_default == 0
    assert "duration=unlimited" in buf_default.getvalue()
    assert "EOF" in buf_default.getvalue()

    con_zero, buf_zero = _capture_console()
    rc_zero = main(
        [
            "live",
            "-s",
            "emu-1",
            "--package",
            "com.example.app",
            "--duration",
            "0",
            "--out",
            str(tmp_path / "r2"),
            "--formats",
            "console",
            "--no-session",
            "--no-banner",
        ],
        out_console=con_zero,
    )
    assert rc_zero == 0
    assert "duration=unlimited" in buf_zero.getvalue()
    assert seen_durations == [None, None]

