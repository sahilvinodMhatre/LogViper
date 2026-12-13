"""Unit tests for file, stdin, directory, tombstone, ANR, and bugreport sources."""

from __future__ import annotations

import gzip
import io
import zipfile
from pathlib import Path

import pytest

from logviper.models import LogLevel
from logviper.sources.bugreport import BugreportSource
from logviper.sources.file_source import DirectoryLogSource, FileLogSource, StdinLogSource
from logviper.sources.tombstone import TombstoneSource


def test_file_and_gzip_sources(tmp_path: Path) -> None:
    plain = tmp_path / "app.log"
    plain.write_text(
        "12-13 14:00:00.100  1000  1001 I Auth : hello\n",
        encoding="utf-8",
    )
    src = FileLogSource(plain, default_year=2026)
    entries = list(src.read_entries())
    assert len(entries) == 1
    assert src.detected_format == "threadtime"

    gz_path = tmp_path / "app.log.gz"
    with gzip.open(gz_path, "wb") as gz:
        gz.write(b"D/Net( 200): request sent\n")
    gz_src = FileLogSource(gz_path)
    gz_entries = list(gz_src.read_entries())
    assert len(gz_entries) == 1
    assert gz_src.detected_format == "brief"
    assert gz_entries[0].pid == 200


def test_stdin_source() -> None:
    raw_stream = io.BytesIO(b"12-13 14:00:01.000  500  501 W Tag : from stdin\n")
    src = StdinLogSource(default_year=2026, stream=raw_stream)
    entries = list(src.read_entries())
    assert len(entries) == 1
    assert entries[0].source_file == "<stdin>"
    assert entries[0].message == "from stdin"


def test_tombstone_and_anr_parsing(tmp_path: Path) -> None:
    tomb = tmp_path / "tombstone_00"
    tomb.write_text(
        "*** *** *** *** *** *** *** *** *** *** *** *** *** *** *** ***\n"
        "Build fingerprint: 'google/panther/panther:14/UQ1A/123:user/release-keys'\n"
        "Timestamp: 2026-12-13 14:05:10.123456\n"
        "pid: 4444, tid: 4455, name: RenderThread  >>> com.target.app <<<\n"
        "signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x00000000\n"
        "backtrace:\n"
        "    #00 pc 0000000000012340  /data/app/com.target.app/lib/arm64/libcrypto.so\n",
        encoding="utf-8",
    )
    ts_entries = list(TombstoneSource().parse_file(tomb))
    assert len(ts_entries) == 1
    assert ts_entries[0].pid == 4444
    assert ts_entries[0].tid == 4455
    assert ts_entries[0].package == "com.target.app"
    assert ts_entries[0].level == LogLevel.FATAL
    assert ts_entries[0].buffer == "crash"
    assert "SIGSEGV" in ts_entries[0].message

    anr = tmp_path / "anr_01.txt"
    anr.write_text(
        "----- pid 7777 at 2026-12-13 14:06:00.500 -----\n"
        "Cmd line: com.target.app\n"
        '"main" prio=5 tid=1 Blocked\n'
        "  at com.target.app.MainActivity.onCreate(MainActivity.java:42)\n"
        "----- end 7777 -----\n",
        encoding="utf-8",
    )
    anr_entries = list(TombstoneSource().parse_file(anr))
    assert len(anr_entries) == 1
    assert anr_entries[0].pid == 7777
    assert anr_entries[0].package == "com.target.app"
    assert anr_entries[0].tag == "ANR"


def test_directory_batch_source_skips_hidden_and_binary(tmp_path: Path) -> None:
    (tmp_path / ".hidden").mkdir()
    (tmp_path / ".hidden" / "ignore.log").write_text("I/Skip(1): x\n", encoding="utf-8")
    (tmp_path / "01.log").write_text("I/One(10): first\n", encoding="utf-8")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "tombstone_01").write_text(
        "*** *** *** *** ***\npid: 99, tid: 100, name: t >>> com.app <<<\n",
        encoding="utf-8",
    )
    (sub / "blob.log").write_bytes(b"\x00\x01\x02binary")

    dir_src = DirectoryLogSource(tmp_path)
    entries = list(dir_src.read_entries())
    assert len(entries) == 2
    assert entries[0].tag == "One"
    assert entries[1].tag == "TOMBSTONE"


def test_bugreport_zip_extraction_and_zip_slip_guard(tmp_path: Path) -> None:
    zip_path = tmp_path / "bugreport-test.zip"
    dump_txt = (
        "Build fingerprint: 'pixel/device/14/release-keys'\n"
        "------ MAIN LOG (logcat -v threadtime -d) ------\n"
        "12-13 14:10:00.100  1234  1234 I AuthMgr : token issued\n"
        "------ 0.05s was the duration of 'MAIN LOG' ------\n"
        "------ CRASH LOG (logcat -b crash -v threadtime -d) ------\n"
        "12-13 14:11:00.200  1234  1234 E AndroidRuntime: Process: com.demo.app, PID: 1234\n"
        "------ 0.01s was the duration of 'CRASH LOG' ------\n"
        "------ DUMPSYS ACTIVITY (dumpsys activity) ------\n"
        "ProcessRecord{deadbeef 1234:com.demo.app/u0a123}\n"
        "------ 0.02s was the duration of 'DUMPSYS ACTIVITY' ------\n"
    )
    anr_txt = (
        "----- pid 1234 at 2026-12-13 14:12:00 -----\n"
        "Cmd line: com.demo.app\n"
        '"main" prio=5 tid=1 Waiting\n'
        "----- end 1234 -----\n"
    )
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("bugreport-pixel-2026.txt", dump_txt)
        zf.writestr("FS/data/anr/anr_2026-12-13", anr_txt)
        zf.writestr("../../evil_traversal.txt", "should be ignored")

    src = BugreportSource(zip_path, default_year=2026)
    entries = list(src.read_entries())

    assert src.metadata.build_fingerprint == "pixel/device/14/release-keys"
    assert len(src.metadata.sections_found) == 3
    assert src.metadata.anr_files == ["FS/data/anr/anr_2026-12-13"]
    assert any(e.buffer == "main" and e.tag == "AuthMgr" for e in entries)
    assert any(e.buffer == "crash" and e.tag == "AndroidRuntime" for e in entries)
    assert any(e.tag == "DUMPSYS:DUMPSYS ACTIVITY" for e in entries)
    assert any(e.tag == "ANR" and e.package == "com.demo.app" for e in entries)


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        FileLogSource(tmp_path / "nope.log")
    with pytest.raises(FileNotFoundError):
        BugreportSource(tmp_path / "nope.zip")
