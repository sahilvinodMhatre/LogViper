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
