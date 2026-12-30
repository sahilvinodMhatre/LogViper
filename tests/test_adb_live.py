"""Unit tests for the live `adb logcat` source (with mocked subprocess)."""

from __future__ import annotations

import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from logviper.enrich.pid_map import PidPackageMapper
from logviper.sources import adb_live


def test_discover_adb_explicit_and_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_adb = tmp_path / "adb.exe"
    fake_adb.write_text("", encoding="utf-8")
    assert adb_live.discover_adb(str(fake_adb)) == str(fake_adb)

    monkeypatch.setattr(adb_live.shutil, "which", lambda _: None)
    with pytest.raises(adb_live.AdbError):
        adb_live.discover_adb(None)


def test_list_devices_parses_output(monkeypatch: pytest.MonkeyPatch) -> None:
    sample = (
        "List of devices attached\n"
        "emulator-5554          device product:sdk_gphone64 model:Pixel_8 device:emu64a\n"
        "R58M123456A            unauthorized\n"
    )
    monkeypatch.setattr(
        adb_live.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=sample, stderr=""),
    )
    devs = adb_live.list_devices("adb")
    assert len(devs) == 2
    assert devs[0].serial == "emulator-5554"
    assert devs[0].state == "device"
    assert devs[0].model == "Pixel_8"
    assert devs[1].state == "unauthorized"


def test_resolve_package_pids_pidof_and_ps_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        adb_live.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout="1234 5678\n", stderr=""),
    )
    assert adb_live.resolve_package_pids("adb", "com.demo.app", serial="emu") == {1234, 5678}

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        if "pidof" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        if "ps" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout="u0_a120  9012  500  1024  512 0 0 S com.demo.app:remote\n",
                stderr="",
            )
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(adb_live.subprocess, "run", fake_run)
    assert adb_live.resolve_package_pids("adb", "com.demo.app") == {9012}


def test_adb_live_source_streams_and_tracks_restart(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(adb_live, "discover_adb", lambda p=None: "adb")

    pid_calls = {"n": 0}

    def fake_resolve(adb_bin: str, pkg: str, serial: str | None = None) -> set[int]:
        pid_calls["n"] += 1
        return {1111} if pid_calls["n"] == 1 else {2222}

    monkeypatch.setattr(adb_live, "resolve_package_pids", fake_resolve)

    fake_logcat_bytes = (
        b"12-13 14:20:00.100  1111  1111 D Auth    : initial pid log\n"
        b"12-13 14:20:01.000   900   900 I ActivityManager: Start proc 2222:com.demo.app/u0a99 for activity {com.demo.app/.Main}\n"
        b"12-13 14:20:01.500  2222  2222 I Auth    : restarted pid log\n"
        b"12-13 14:20:02.000  3333  3333 W Other   : unrelated process\n"
    )

    class FakePopen:
        def __init__(self, *args: object, **kwargs: object) -> None:
            self.stdout = io.BytesIO(fake_logcat_bytes)
            self.stderr = io.BytesIO(b"")
            self._rc: int | None = None

        def poll(self) -> int | None:
            return 0

        def terminate(self) -> None:
            self._rc = 0

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def kill(self) -> None:
            self._rc = -9

    monkeypatch.setattr(adb_live.subprocess, "Popen", FakePopen)

    src = adb_live.AdbLiveSource(
        package="com.demo.app",
        serial="emu-1",
        buffers="main,system",
        default_year=2026,
        strict_package=False,
    )
    mapper = PidPackageMapper(target_package="com.demo.app")
    entries = list(src.read_entries(mapper=mapper))

    assert len(entries) == 4
    assert entries[0].package == "com.demo.app"
    assert entries[2].package == "com.demo.app"
    assert entries[2].pid == 2222
    assert mapper.ownership(entries[2]) == "target"
    assert mapper.ownership(entries[3]) == "unknown"


def test_list_installed_packages_parses_and_sorts(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        calls.append(cmd)
        return SimpleNamespace(
            returncode=0,
            stdout="package:com.zeta.bank\r\npackage:com.alpha.wallet\r\npackage:com.zeta.bank\r\n",
            stderr="",
        )

    monkeypatch.setattr(adb_live.subprocess, "run", fake_run)
    pkgs = adb_live.list_installed_packages("adb", serial="emu-1", third_party_only=True)
    assert pkgs == ["com.alpha.wallet", "com.zeta.bank"]
    assert calls[0] == ["adb", "-s", "emu-1", "shell", "pm", "list", "packages", "-3"]


def test_adb_live_source_tail_flag_and_reconnect_on_eof(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(adb_live, "discover_adb", lambda p=None: "adb")
    monkeypatch.setattr(adb_live, "resolve_package_pids", lambda adb_bin, pkg, serial=None: {1000})
    monkeypatch.setattr(adb_live.time, "sleep", lambda _s: None)

    src_tail = adb_live.AdbLiveSource(package="com.demo.app", serial="emu-1", buffers="main", tail_lines=1)
    assert "-T" in src_tail.build_logcat_command("adb")
    src_full = adb_live.AdbLiveSource(package="com.demo.app", serial="emu-1", buffers="main", tail_lines=None)
    assert "-T" not in src_full.build_logcat_command("adb")

    spawn_calls = {"n": 0}

    class FakePopenReconnect:
        def __init__(self, *args: object, **kwargs: object) -> None:
            spawn_calls["n"] += 1
            if spawn_calls["n"] == 1:
                self.stdout = io.BytesIO(
                    b"12-13 14:20:00.100  1000  1000 E AndroidRuntime: FATAL EXCEPTION: main\n"
                )
                self.stderr = io.BytesIO(b"read: unexpected EOF!\n")
                self._rc = 1
            else:
                self.stdout = io.BytesIO(
                    b"12-13 14:20:05.100  1000  1000 D Auth    : password=AfterReconnect99\n"
                )
                self.stderr = io.BytesIO(b"")
                self._rc = 0

        def poll(self) -> int | None:
            return self._rc

        def terminate(self) -> None:
            pass

        def wait(self, timeout: float | None = None) -> int:
            return self._rc

        def kill(self) -> None:
            pass

    monkeypatch.setattr(adb_live.subprocess, "Popen", FakePopenReconnect)
    entries = list(src_tail.read_entries(mapper=PidPackageMapper(target_package="com.demo.app")))
    assert spawn_calls["n"] == 2
    assert len(entries) == 2
    assert "AfterReconnect99" in entries[1].message


def test_app_name_from_package_and_resolve_package_names(monkeypatch: pytest.MonkeyPatch) -> None:
    assert adb_live.app_name_from_package("com.beta.bank") == "Beta Bank"
    assert adb_live.app_name_from_package("com.phonepe.app") == "Phonepe"
    assert adb_live.app_name_from_package("com.myWallet.mobile") == "My Wallet"

    dumpsys_out = (
        "Packages:\n"
        "  Package [com.beta.bank] (abc123):\n"
        "    userId=10101\n"
        "    applicationInfo=ApplicationInfo{123 com.beta.bank}\n"
        "    labelRes=0x7f120001 nonLocalizedLabel=Beta Mobile Banking icon=0x7f080001\n"
        "  Package [com.alpha.shop] (def456):\n"
        "    labelRes=0x7f120002 nonLocalizedLabel=null icon=0x7f080002\n"
    )

    monkeypatch.setattr(
        adb_live.subprocess,
        "run",
        lambda cmd, **kwargs: SimpleNamespace(returncode=0, stdout=dumpsys_out, stderr=""),
    )
    resolved = adb_live.resolve_package_names(
        "adb",
        ["com.beta.bank", "com.alpha.shop"],
        serial="emu-1",
    )
    assert resolved == {
        "com.beta.bank": "Beta Mobile Banking",
        "com.alpha.shop": "Alpha Shop",
    }

    # Failure in dumpsys falls back cleanly to package-derived names
    monkeypatch.setattr(
        adb_live.subprocess,
        "run",
        lambda cmd, **kwargs: SimpleNamespace(returncode=1, stdout="", stderr="err"),
    )
    fallback = adb_live.resolve_package_names("adb", ["com.beta.bank"], serial="emu-1")
    assert fallback == {"com.beta.bank": "Beta Bank"}


def test_adb_live_source_sets_stop_reason_for_duration_and_max_reconnects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(adb_live, "discover_adb", lambda p=None: "adb")
    monkeypatch.setattr(adb_live, "resolve_package_pids", lambda adb_bin, pkg, serial=None: set())
    monkeypatch.setattr(adb_live.time, "sleep", lambda _s: None)

    class _FakeEmptyFailPopen:
        def __init__(self, *args: object, **kwargs: object) -> None:
            self.stdout = io.BytesIO(b"")
            self.stderr = io.BytesIO(b"adb: device offline\n")

        def poll(self) -> int:
            return 1

        def terminate(self) -> None:
            pass

        def wait(self, timeout: float | None = None) -> int:
            return 1

        def kill(self) -> None:
            pass

    monkeypatch.setattr(adb_live.subprocess, "Popen", _FakeEmptyFailPopen)

    src_dur = adb_live.AdbLiveSource(package="com.demo.app", serial="emu-1", duration=0.0)
    assert list(src_dur.read_entries()) == []
    assert src_dur.stop_reason == "duration_reached"

    src_rec = adb_live.AdbLiveSource(
        package="com.demo.app",
        serial="emu-1",
        duration=None,
        max_reconnects=2,
    )
    assert list(src_rec.read_entries()) == []
    assert src_rec.stop_reason == "max_reconnects"


def test_resolve_package_pids_returns_empty_on_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_timeout(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        raise adb_live.subprocess.TimeoutExpired(cmd=cmd, timeout=5.0)

    monkeypatch.setattr(adb_live.subprocess, "run", raise_timeout)
    assert adb_live.resolve_package_pids("adb", "com.demo.app", serial="emu-1") == set()

    def pidof_miss_ps_timeout(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        if "pidof" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        raise adb_live.subprocess.TimeoutExpired(cmd=cmd, timeout=5.0)

    monkeypatch.setattr(adb_live.subprocess, "run", pidof_miss_ps_timeout)
    assert adb_live.resolve_package_pids("adb", "com.demo.app", serial="emu-1") == set()


