"""Tests for exact APK launcher labels, OS default paths + first-run setup, `logviper update`, and key/IV rules."""

from __future__ import annotations

import io
import json
import struct
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from logviper import config as cfg_mod
from logviper.cli import create_console, main
from logviper.config import (
    LogViperConfig,
    default_config_dir,
    default_data_dir,
    default_reports_dir,
    default_sessions_dir,
    load_config,
)
from logviper.models import LogEntry, LogLevel
from logviper.pipeline import AnalysisPipeline
from logviper.sources import adb_live
from logviper.sources.apk_label import (
    parse_manifest_labels,
    resolve_resource_strings,
)
from logviper import updater


def _build_string_pool_chunk(strings: list[str], *, utf8: bool = True) -> bytes:
    encoded_entries: list[bytes] = []
    offsets: list[int] = []
    cursor = 0
    for s in strings:
        offsets.append(cursor)
        if utf8:
            u16_len = len(s.encode("utf-16-le")) // 2
            raw = s.encode("utf-8")
            b_len = len(raw)
            prefix = bytes([u16_len & 0x7F, b_len & 0x7F])
            entry = prefix + raw + b"\x00"
        else:
            raw = s.encode("utf-16-le")
            u16_len = len(raw) // 2
            entry = struct.pack("<H", u16_len) + raw + b"\x00\x00"
        encoded_entries.append(entry)
        cursor += len(entry)

    strings_blob = b"".join(encoded_entries)
    while len(strings_blob) % 4 != 0:
        strings_blob += b"\x00"

    header_size = 28
    offsets_blob = struct.pack(f"<{len(offsets)}I", *offsets) if offsets else b""
    strings_start = header_size + len(offsets_blob)
    total_size = strings_start + len(strings_blob)
    flags = 0x0100 if utf8 else 0
    header = struct.pack(
        "<HHIIIIII",
        0x0001,
        header_size,
        total_size,
        len(strings),
        0,
        flags,
        strings_start,
        0,
    )
    return header + offsets_blob + strings_blob


def _build_arsc(strings: list[str], entries: dict[int, tuple[int, int]], *, utf8: bool = True) -> bytes:
    """Build a synthetic `resources.arsc` with one package (0x7f) and one type (0x12)."""
    sp_chunk = _build_string_pool_chunk(strings, utf8=utf8)

    max_idx = max(entries.keys()) if entries else 0
    entry_count = max_idx + 1
    entry_blobs: list[bytes] = []
    offsets: list[int] = []
    cur = 0
    for idx in range(entry_count):
        if idx not in entries:
            offsets.append(0xFFFFFFFF)
            continue
        offsets.append(cur)
        dtype, data = entries[idx]
        # ResTable_entry (8 bytes) + Res_value (8 bytes)
        ent = struct.pack("<HHIHBBI", 8, 0, 0, 8, 0, dtype, data)
        entry_blobs.append(ent)
        cur += len(ent)

    type_hdr_size = 20 + 64  # ResTable_type header (20) + ResTable_config (64)
    offsets_blob = struct.pack(f"<{entry_count}I", *offsets)
    entries_start = type_hdr_size + len(offsets_blob)
    entries_blob = b"".join(entry_blobs)
    type_size = entries_start + len(entries_blob)
    config_blob = struct.pack("<I", 64) + (b"\x00" * 60)
    type_header = (
        struct.pack("<HHI", 0x0201, type_hdr_size, type_size)
        + struct.pack("<BBHII", 0x12, 0, 0, entry_count, entries_start)
        + config_blob
    )
    type_chunk = type_header + offsets_blob + entries_blob

    pkg_hdr_size = 288
    pkg_name = "com.test".encode("utf-16-le").ljust(256, b"\x00")
    pkg_size = pkg_hdr_size + len(type_chunk)
    pkg_header = (
        struct.pack("<HHI", 0x0200, pkg_hdr_size, pkg_size)
        + struct.pack("<I", 0x7F)
        + pkg_name
        + struct.pack("<IIIII", 0, 0, 0, 0, 0)
    )
    pkg_chunk = pkg_header + type_chunk

    table_hdr_size = 12
    total_size = table_hdr_size + len(sp_chunk) + len(pkg_chunk)
    return struct.pack("<HHII", 0x0002, table_hdr_size, total_size, 1) + sp_chunk + pkg_chunk


def _build_manifest_axml(app_label_res: int, launcher_label_str: str | None = None) -> bytes:
    """Build a minimal binary `AndroidManifest.xml` with application and MAIN+LAUNCHER activity."""
    strings = [
        "label",  # 0 -> 0x01010001
        "name",  # 1 -> 0x01010003
        "manifest",  # 2
        "application",  # 3
        "activity",  # 4
        "intent-filter",  # 5
        "action",  # 6
        "category",  # 7
        "android.intent.action.MAIN",  # 8
        "android.intent.category.LAUNCHER",  # 9
    ]
    if launcher_label_str is not None:
        strings.append(launcher_label_str)  # 10

    sp_chunk = _build_string_pool_chunk(strings, utf8=False)
    res_map_ids = [0x01010001, 0x01010003]
    res_map_chunk = struct.pack("<HHI", 0x0180, 8 + len(res_map_ids) * 4, 8 + len(res_map_ids) * 4) + struct.pack(
        f"<{len(res_map_ids)}I", *res_map_ids
    )

    def _start_elem(name_idx: int, attrs: list[tuple[int, int, int, int]]) -> bytes:
        attr_bytes = b"".join(
            struct.pack("<iiiHBBI", -1, a_name, a_raw, 8, 0, v_type, v_data)
            for a_name, a_raw, v_type, v_data in attrs
        )
        chunk_size = 16 + 20 + len(attr_bytes)
        return (
            struct.pack("<HHIii", 0x0102, 16, chunk_size, 1, -1)
            + struct.pack("<iiHHHHHH", -1, name_idx, 20, 20, len(attrs), 0, 0, 0)
            + attr_bytes
        )

    def _end_elem(name_idx: int) -> bytes:
        return struct.pack("<HHIiiii", 0x0103, 16, 24, 1, -1, -1, name_idx)

    act_attrs = []
    if launcher_label_str is not None:
        act_attrs.append((0, 10, 0x03, 10))

    body = b"".join(
        [
            _start_elem(2, []),
            _start_elem(3, [(0, -1, 0x01, app_label_res)]),
            _start_elem(4, act_attrs),
            _start_elem(5, []),
            _start_elem(6, [(1, 8, 0x03, 8)]),
            _end_elem(6),
            _start_elem(7, [(1, 9, 0x03, 9)]),
            _end_elem(7),
            _end_elem(5),
            _end_elem(4),
            _end_elem(3),
            _end_elem(2),
        ]
    )
    total = 8 + len(sp_chunk) + len(res_map_chunk) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + sp_chunk + res_map_chunk + body


def test_apk_arsc_and_manifest_label_resolution_and_remote_adb(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    arsc = _build_arsc(
        ["Unused", "AllSafe"],
        {0x0001: (0x03, 1), 0x0002: (0x01, 0x7F120001)},
        utf8=True,
    )
    assert resolve_resource_strings(arsc, {0x7F120001, 0x7F120002}) == {
        0x7F120001: "AllSafe",
        0x7F120002: "AllSafe",
    }

    manifest = _build_manifest_axml(0x7F120001, launcher_label_str="Menu Label Override")
    launcher_ref, app_ref = parse_manifest_labels(manifest)
    assert launcher_ref == ("string", "Menu Label Override")
    assert app_ref == ("res", 0x7F120001)

    # Build a synthetic APK zip on disk to back mocked `adb exec-out` reads
    apk_buf = io.BytesIO()
    with zipfile.ZipFile(apk_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", _build_manifest_axml(0x7F120001, launcher_label_str=None))
        zf.writestr("resources.arsc", arsc)
    apk_bytes = apk_buf.getvalue()

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdgdata"))

    query_out = (
        "Activity #0:\n"
        "  ActivityInfo:\n"
        "    name=infosecadventures.allsafe.MainActivity\n"
        "    packageName=infosecadventures.allsafe\n"
        "    labelRes=0x0 nonLocalizedLabel=null icon=0x7f080001\n"
        "    ApplicationInfo:\n"
        "      packageName=infosecadventures.allsafe\n"
        "      labelRes=0x7f120001 nonLocalizedLabel=null icon=0x7f080001\n"
    )

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        if "query-activities" in cmd:
            return SimpleNamespace(returncode=0, stdout=query_out, stderr="")
        if "dumpsys" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout="  Package [infosecadventures.allsafe] (1):\n    versionCode=10\n    labelRes=0x7f120001 nonLocalizedLabel=null\n",
                stderr="",
            )
        if "pm" in cmd and "-f" in cmd:
            return SimpleNamespace(
                returncode=0,
                stdout="package:/data/app/allsafe/base.apk=infosecadventures.allsafe\n",
                stderr="",
            )
        if "exec-out" in cmd:
            shell_cmd = cmd[-1]
            if "tail -c 65536" in shell_cmd:
                return SimpleNamespace(returncode=0, stdout=apk_bytes[-65536:], stderr=b"")
            if "tail -c +" in shell_cmd and "| head -c " in shell_cmd:
                part1 = shell_cmd.split("tail -c +", 1)[1]
                start_1 = int(part1.split()[0])
                count = int(shell_cmd.split("| head -c ", 1)[1].strip())
                return SimpleNamespace(
                    returncode=0,
                    stdout=apk_bytes[start_1 - 1 : start_1 - 1 + count],
                    stderr=b"",
                )
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.setattr(adb_live.subprocess, "run", fake_run)
    monkeypatch.setattr("logviper.sources.apk_label.subprocess.run", fake_run)

    resolved = adb_live.resolve_package_names("adb", ["infosecadventures.allsafe"], serial="emu-1")
    assert resolved == {"infosecadventures.allsafe": "AllSafe"}

    # Verify cache was written so subsequent lookups avoid APK extraction
    cache_file = cfg_mod.default_cache_dir() / "app_names.json"
    assert cache_file.is_file()
    assert "AllSafe" in cache_file.read_text(encoding="utf-8")


def test_os_default_directories_and_first_run_prompt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))

    assert default_config_dir("win32") == tmp_path / "Roaming" / "LogViper"
    assert default_reports_dir("win32") == tmp_path / "Local" / "LogViper" / "reports"
    assert default_sessions_dir("win32") == tmp_path / "Local" / "LogViper" / "sessions"

    assert default_config_dir("darwin") == Path.home() / "Library" / "Application Support" / "LogViper"
    assert default_reports_dir("darwin") == Path.home() / "Library" / "Application Support" / "LogViper" / "reports"
    assert default_sessions_dir("darwin") == Path.home() / "Library" / "Application Support" / "LogViper" / "sessions"

    assert default_config_dir("linux") == tmp_path / "xdg_cfg" / "logviper"
    assert default_reports_dir("linux") == tmp_path / "xdg_data" / "logviper" / "reports"
    assert default_sessions_dir("linux") == tmp_path / "xdg_data" / "logviper" / "sessions"

    # Loading with repo's logviper.yaml (where output_dir/sessions_dir are null) resolves to OS defaults
    cfg = load_config()
    assert Path(cfg.output_dir) == default_reports_dir()
    assert Path(cfg.sessions_dir) == default_sessions_dir()

    # First-run interactive prompt allows customizing paths and persists them so it asks only once
    monkeypatch.setattr("logviper.cli._is_interactive_tty", lambda _c: True)
    custom_reports = tmp_path / "my_pentest_reports"
    custom_sessions = tmp_path / "my_pentest_sessions"
    log_file = tmp_path / "sample.log"
    log_file.write_text("12-13 14:22:01.123  1234  5678 I AuthMgr : Login ok\n", encoding="utf-8")

    # Isolate from real ~/.config/logviper/logviper.yaml if any
    monkeypatch.setattr("logviper.config.Path.home", lambda: tmp_path / "home")
    answers = iter(["y", str(custom_reports), str(custom_sessions)])
    con = create_console(file=io.StringIO(), force_terminal=False, width=120)
    monkeypatch.setattr(con, "input", lambda prompt="": next(answers))

    rc = main(["analyze", str(log_file), "--formats", "json", "--no-banner"], out_console=con)
    assert rc == 0
    assert (custom_reports / "report.json").is_file()
    assert cfg_mod.has_user_paths_config()

    # Second run loads persisted custom paths and does NOT prompt again
    cfg2 = load_config()
    assert Path(cfg2.output_dir) == custom_reports.resolve()
    assert Path(cfg2.sessions_dir) == custom_sessions.resolve()


def test_cli_update_command_check_dry_run_and_pip_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    con_buf = io.StringIO()
    con = create_console(file=con_buf, force_terminal=False, width=120)

    monkeypatch.setattr("logviper.updater.fetch_remote_head_commit", lambda repo_url="": "deadbeef1234")
    rc_check = main(["update", "--check", "--no-banner"], out_console=con)
    assert rc_check == 0
    assert "deadbeef1234" in con_buf.getvalue()

    con_dry_buf = io.StringIO()
    con_dry = create_console(file=con_dry_buf, force_terminal=False, width=120)
    rc_dry = main(["update", "--dry-run", "--no-banner"], out_console=con_dry)
    assert rc_dry == 0
    assert "Dry-run" in con_dry_buf.getvalue()

    # Test pip update when running as non-editable install without git (falls back to archive URL)
    fake_info = updater.InstallInfo(
        mode="pip-git",
        version="0.1.0",
        repo_root=None,
        repo_url=updater.DEFAULT_REPO_URL,
        installed_commit="000011112222",
        editable=False,
    )
    monkeypatch.setattr("logviper.updater.detect_install_info", lambda repo_url_override=None: fake_info)
    monkeypatch.setattr("logviper.updater.shutil.which", lambda name: None)
    ran_cmds: list[list[str]] = []

    def fake_subproc(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        ran_cmds.append(cmd)
        return SimpleNamespace(returncode=0, stdout="Successfully installed logviper\n", stderr="")

    monkeypatch.setattr("logviper.updater.subprocess.run", fake_subproc)
    res = updater.perform_update()
    assert res.updated is True
    assert ran_cmds
    assert "--force-reinstall" in ran_cmds[0]
    assert updater.DEFAULT_ARCHIVE_URL in ran_cmds[0]


def test_secret_key_secret_iv_and_generic_key_detection() -> None:
    vuln_lines = [
        "12-13 18:00:01.000  1000  1000 D Crypto  : secret_key=MySecretKey123",
        "12-13 18:00:02.000  1000  1000 D Crypto  : SECRET_KEY: AlphaSecret99",
        "12-13 18:00:03.000  1000  1000 D Crypto  : secret_iv=MySecretIv99",
        "12-13 18:00:04.000  1000  1000 D Crypto  : SECRET_IV: 1234567890abcdef",
        "12-13 18:00:05.000  1000  1000 D Crypto  : KEY=SuperRawKeyValue1",
        '12-13 18:00:06.000  1000  1000 D Crypto  : KEY="spaced secret value"',
        '12-13 18:00:07.000  1000  1000 D Crypto  : {"SECRET_KEY":"JsonSecret1","secret_iv":"JsonIv123","KEY":"JsonKey99"}',
        "12-13 18:00:08.000  1000  1000 D Crypto  : secretKey=CamelKeyValue99 secretIv=CamelIvValue99",
    ]
    from logviper.parsing.parser import LogcatParser

    entries = list(LogcatParser(default_year=2026).parse_lines(vuln_lines))
    res = AnalysisPipeline(config=LogViperConfig(context_lines=0)).run(entries)
    matched_vals = {
        inst.value
        for f in res.findings
        for inst in (f.instances or [])
    } | {f.matched_value for f in res.findings}

    for expected in (
        "MySecretKey123",
        "AlphaSecret99",
        "MySecretIv99",
        "1234567890abcdef",
        "SuperRawKeyValue1",
        "spaced secret value",
        "JsonSecret1",
        "JsonIv123",
        "JsonKey99",
        "CamelKeyValue99",
        "CamelIvValue99",
    ):
        assert expected in matched_vals, f"Missed expected secret/key/iv value: {expected}"

    # Verify placeholders and Android KEYCODE events do not false-positive
    fp_lines = [
        LogEntry(line_no=1, level=LogLevel.DEBUG, tag="Crypto", message="secret_key=<redacted> secret_iv=null"),
        LogEntry(line_no=2, level=LogLevel.DEBUG, tag="Input", message="key=KEYCODE_BACK"),
        LogEntry(line_no=3, level=LogLevel.DEBUG, tag="Crypto", message="secret_key is missing"),
    ]
    fp_res = AnalysisPipeline(config=LogViperConfig(context_lines=0)).run(fp_lines)
    assert fp_res.findings == []
