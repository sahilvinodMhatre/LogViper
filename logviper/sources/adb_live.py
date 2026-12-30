"""Live `adb logcat` streaming source with dynamic PID resolution."""

from __future__ import annotations

import json
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator, Sequence

from logviper.config import default_cache_dir
from logviper.enrich.pid_map import PidPackageMapper, canonical_package_name, package_matches
from logviper.models import LogEntry, LogFormat
from logviper.parsing.parser import LogcatParser
from logviper.sources.apk_label import extract_app_label_from_remote_apk


class AdbError(RuntimeError):
    """Raised when `adb` cannot be located or fails to execute."""


@dataclass(frozen=True, slots=True)
class AdbDevice:
    """Connected Android device reported by `adb devices -l`."""

    serial: str
    state: str
    model: str | None = None
    device: str | None = None


def discover_adb(adb_path: str | None = None) -> str:
    """Locate the `adb` binary from explicit path or system PATH."""
    if adb_path:
        candidate = Path(adb_path)
        if candidate.is_file():
            return str(candidate)
        found = shutil.which(adb_path)
        if found:
            return found
        raise AdbError(f"Specified adb executable not found: {adb_path}")

    found = shutil.which("adb")
    if found:
        return found
    raise AdbError(
        "Could not find 'adb' on PATH. Install Android Platform Tools or pass --adb-path."
    )


def list_devices(adb_bin: str, timeout: float = 5.0) -> list[AdbDevice]:
    """Return connected devices from `adb devices -l`."""
    proc = subprocess.run(
        [adb_bin, "devices", "-l"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise AdbError(proc.stderr.strip() or f"adb devices failed with code {proc.returncode}")

    devices: list[AdbDevice] = []
    for raw in proc.stdout.splitlines():
        line = raw.strip()
        if not line or line.startswith("List of devices"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        model = None
        device = None
        for token in parts[2:]:
            if token.startswith("model:"):
                model = token.split(":", 1)[1]
            elif token.startswith("device:"):
                device = token.split(":", 1)[1]
        devices.append(AdbDevice(serial=serial, state=state, model=model, device=device))
    return devices


def list_installed_packages(
    adb_bin: str,
    serial: str | None = None,
    third_party_only: bool = True,
    timeout: float = 15.0,
) -> list[str]:
    """Return sorted Android package names installed on the target device via `pm list packages`."""
    cmd = [adb_bin]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(["shell", "pm", "list", "packages"])
    if third_party_only:
        cmd.append("-3")

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise AdbError(
            proc.stderr.strip() or f"adb shell pm list packages failed with code {proc.returncode}"
        )

    packages: set[str] = set()
    for raw in proc.stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("package:"):
            pkg = line.split(":", 1)[1].strip()
        else:
            pkg = line
        if pkg:
            packages.add(pkg)
    return sorted(packages)


_LEADING_PKG_TLDS = frozenset(
    {
        "com",
        "org",
        "net",
        "io",
        "co",
        "in",
        "uk",
        "us",
        "de",
        "fr",
        "jp",
        "cn",
        "br",
        "ru",
        "eu",
        "au",
        "ca",
        "app",
        "dev",
        "me",
        "tv",
        "xyz",
        "ai",
        "gov",
        "edu",
        "mil",
        "biz",
        "info",
    }
)
_TRAILING_PKG_NOISE = frozenset({"app", "android", "mobile"})
_DUMPSYS_PKG_RE = re.compile(r"^\s*Package\s+\[([^\]]+)\]")
_DUMPSYS_LABEL_RE = re.compile(
    r"\bnonLocalizedLabel=(.+?)(?:\s+(?:icon|flags|privateFlags|pkgFlags|hwFlags|theme|targetSdk|banner|logo)=|\s*$)"
)
_LABEL_RES_RE = re.compile(r"\blabelRes=0x([0-9a-fA-F]+)\b")
_VERSION_CODE_RE = re.compile(r"\bversionCode=(\d+)\b")
_QUERY_PKG_NAME_RE = re.compile(r"^\s*packageName=(\S+)\s*$")


def app_name_from_package(package: str) -> str:
    """Derive a readable display name from an Android package identifier."""
    cleaned = canonical_package_name(package).strip()
    if not cleaned:
        return package
    parts = [p for p in cleaned.split(".") if p]
    while len(parts) > 1 and parts[0].lower() in _LEADING_PKG_TLDS:
        parts.pop(0)
    while len(parts) > 1 and parts[-1].lower() in _TRAILING_PKG_NOISE:
        parts.pop()
    if len(parts) > 2:
        parts = [parts[0], *[p for p in parts[1:-1] if p.lower() != "apps"], parts[-1]]

    words: list[str] = []
    for part in parts:
        spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", part.replace("_", " ").replace("-", " "))
        for token in spaced.split():
            words.append(token if token.isupper() else token.capitalize())
    return " ".join(words) or cleaned


def _run_adb_shell(
    adb_bin: str,
    shell_args: list[str],
    serial: str | None = None,
    timeout: float = 5.0,
) -> str | None:
    cmd = [adb_bin]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(["shell", *shell_args])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    return proc.stdout


def _clean_nonlocalized_label(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned.lower() in {"null", "(null)", "none"}:
        return None
    return cleaned


def _parse_label_res(line: str) -> int | None:
    m = _LABEL_RES_RE.search(line)
    if not m:
        return None
    val = int(m.group(1), 16)
    return val if val != 0 else None


def _parse_nonlocalized_label(line: str) -> str | None:
    if "nonLocalizedLabel=" not in line:
        return None
    m = _DUMPSYS_LABEL_RE.search(line)
    return _clean_nonlocalized_label(m.group(1) if m else None)


def _query_launcher_activity_info(
    adb_bin: str,
    target_set: set[str],
    serial: str | None = None,
    timeout: float = 5.0,
) -> dict[str, dict[str, object]]:
    """Query launcher activities via `cmd package query-activities` for exact menu labels/resIDs."""
    stdout = _run_adb_shell(
        adb_bin,
        [
            "cmd",
            "package",
            "query-activities",
            "-a",
            "android.intent.action.MAIN",
            "-c",
            "android.intent.category.LAUNCHER",
        ],
        serial=serial,
        timeout=timeout,
    )
    if not stdout:
        return {}

    info: dict[str, dict[str, object]] = {}
    section = ""
    act_pkg: str | None = None
    act_label: str | None = None
    act_res: int | None = None
    app_label: str | None = None
    app_res: int | None = None

    def _flush() -> None:
        if not act_pkg or act_pkg not in target_set:
            return
        slot = info.setdefault(act_pkg, {})
        if act_label and "launcher_label" not in slot:
            slot["launcher_label"] = act_label
        if act_res and "launcher_res" not in slot:
            slot["launcher_res"] = act_res
        if app_label and "app_label" not in slot:
            slot["app_label"] = app_label
        if app_res and "app_res" not in slot:
            slot["app_res"] = app_res

    for raw in stdout.splitlines():
        stripped = raw.strip()
        if stripped.startswith("Activity #"):
            _flush()
            section = ""
            act_pkg = None
            act_label = None
            act_res = None
            app_label = None
            app_res = None
            continue
        if stripped == "ActivityInfo:":
            section = "activity"
            continue
        if stripped == "ApplicationInfo:":
            section = "application"
            continue
        if not section:
            continue

        pm = _QUERY_PKG_NAME_RE.match(stripped)
        if pm:
            pkg = pm.group(1).strip()
            if section == "activity" or act_pkg is None:
                act_pkg = pkg
            continue

        lbl = _parse_nonlocalized_label(stripped)
        rid = _parse_label_res(stripped)
        if section == "activity":
            if lbl:
                act_label = lbl
            if rid:
                act_res = rid
        elif section == "application":
            if lbl:
                app_label = lbl
            if rid:
                app_res = rid

    _flush()
    return info


def _list_package_apk_paths(
    adb_bin: str,
    target_set: set[str],
    serial: str | None = None,
    timeout: float = 8.0,
) -> dict[str, str]:
    """Return `{package: apk_path}` for packages in `target_set` via `pm list packages -f`."""
    stdout = _run_adb_shell(adb_bin, ["pm", "list", "packages", "-f"], serial=serial, timeout=timeout)
    if not stdout:
        return {}
    paths: dict[str, str] = {}
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line.startswith("package:") or "=" not in line:
            continue
        body = line[len("package:") :]
        apk_path, pkg = body.rsplit("=", 1)
        pkg = pkg.strip()
        apk_path = apk_path.strip()
        if pkg in target_set and apk_path:
            paths[pkg] = apk_path
    return paths


def _load_app_name_cache() -> dict[str, str]:
    cache_file = default_cache_dir() / "app_names.json"
    if not cache_file.is_file():
        return {}
    try:
        data = json.loads(cache_file.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items() if isinstance(v, str) and v}
    except Exception:
        pass
    return {}


def _save_app_name_cache(cache: dict[str, str]) -> None:
    cache_file = default_cache_dir() / "app_names.json"
    try:
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_file.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cache, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(cache_file)
    except Exception:
        pass


def resolve_package_names(
    adb_bin: str,
    packages: Sequence[str],
    serial: str | None = None,
    timeout: float = 5.0,
) -> dict[str, str]:
    """Resolve exact human-readable launcher app names for `packages` with package fallback."""
    names = {pkg: app_name_from_package(pkg) for pkg in packages}
    if not packages:
        return names

    target_set = set(packages)
    pkg_meta = _query_launcher_activity_info(adb_bin, target_set, serial=serial, timeout=timeout)

    dumpsys_out = _run_adb_shell(adb_bin, ["dumpsys", "package", "packages"], serial=serial, timeout=timeout)
    if dumpsys_out:
        current_pkg: str | None = None
        for line in dumpsys_out.splitlines():
            pkg_match = _DUMPSYS_PKG_RE.match(line)
            if pkg_match:
                candidate = pkg_match.group(1).strip()
                current_pkg = candidate if candidate in target_set else None
                continue
            if current_pkg is None:
                continue
            slot = pkg_meta.setdefault(current_pkg, {})
            if "versionCode=" in line and "version_code" not in slot:
                vm = _VERSION_CODE_RE.search(line)
                if vm:
                    slot["version_code"] = vm.group(1)
            lbl = _parse_nonlocalized_label(line)
            if lbl and "app_label" not in slot:
                slot["app_label"] = lbl
            rid = _parse_label_res(line)
            if rid and "app_res" not in slot:
                slot["app_res"] = rid

    unresolved: list[str] = []
    for pkg in packages:
        slot = pkg_meta.get(pkg, {})
        launcher_lbl = slot.get("launcher_label")
        app_lbl = slot.get("app_label")
        launcher_res = slot.get("launcher_res")
        if isinstance(launcher_lbl, str) and launcher_lbl:
            names[pkg] = launcher_lbl
        elif isinstance(app_lbl, str) and app_lbl and not launcher_res:
            names[pkg] = app_lbl
        else:
            unresolved.append(pkg)

    if not unresolved:
        return names

    apk_paths = _list_package_apk_paths(adb_bin, set(unresolved), serial=serial, timeout=max(timeout, 8.0))
    if not apk_paths:
        return names

    cache = _load_app_name_cache()
    cache_updated = False
    to_fetch: list[tuple[str, str, tuple[int | None, int | None], str]] = []

    for pkg in unresolved:
        apk_path = apk_paths.get(pkg)
        if not apk_path:
            continue
        slot = pkg_meta.get(pkg, {})
        ver = str(slot.get("version_code") or "")
        cache_key = f"{pkg}|{ver}|{apk_path}"
        cached = cache.get(cache_key)
        if cached:
            names[pkg] = cached
            continue
        l_res = slot.get("launcher_res")
        a_res = slot.get("app_res")
        known_ids = (
            l_res if isinstance(l_res, int) else None,
            a_res if isinstance(a_res, int) else None,
        )
        to_fetch.append((pkg, apk_path, known_ids, cache_key))

    if to_fetch:
        def _worker(item: tuple[str, str, tuple[int | None, int | None], str]) -> tuple[str, str, str | None]:
            pkg, apk_p, known_ids, c_key = item
            lbl = extract_app_label_from_remote_apk(
                adb_bin,
                apk_p,
                known_res_ids=known_ids,
                serial=serial,
                timeout=max(timeout, 6.0),
            )
            return pkg, c_key, lbl

        workers = min(6, len(to_fetch))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for pkg, c_key, lbl in pool.map(_worker, to_fetch):
                if lbl:
                    names[pkg] = lbl
                    cache[c_key] = lbl
                    cache_updated = True

    if cache_updated:
        _save_app_name_cache(cache)

    return names


def resolve_package_pids(
    adb_bin: str,
    package: str,
    serial: str | None = None,
    timeout: float = 5.0,
) -> set[int]:
    """Resolve active PID(s) for `package` via `pidof` with `ps` fallback."""
    pkg = canonical_package_name(package)
    base_cmd = [adb_bin]
    if serial:
        base_cmd.extend(["-s", serial])

    pids: set[int] = set()
    try:
        proc = subprocess.run(
            [*base_cmd, "shell", "pidof", pkg],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return pids

    if proc.returncode == 0 and proc.stdout.strip():
        for token in proc.stdout.strip().split():
            if token.isdigit():
                pids.add(int(token))
        if pids:
            return pids

    # Fallback: parse `ps -A` (API 26+) or `ps`
    for ps_cmd in (["shell", "ps", "-A"], ["shell", "ps"]):
        try:
            ps_proc = subprocess.run(
                [*base_cmd, *ps_cmd],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return pids
        if ps_proc.returncode != 0 or not ps_proc.stdout.strip():
            continue
        for line in ps_proc.stdout.splitlines():
            cols = line.split()
            if len(cols) < 2:
                continue
            proc_name = cols[-1]
            if package_matches(proc_name, pkg):
                for col in cols[1:3]:
                    if col.isdigit():
                        pids.add(int(col))
                        break
        if pids:
            return pids

    return pids


def launch_app(
    adb_bin: str,
    package: str,
    serial: str | None = None,
    *,
    wait_seconds: float = 3.0,
    timeout: float = 15.0,
) -> tuple[bool, set[int]]:
    """Spawn the target Android application on device and return (launched, pids)."""
    pkg = canonical_package_name(package)
    base_cmd = [adb_bin]
    if serial:
        base_cmd.extend(["-s", serial])

    proc = subprocess.run(
        [*base_cmd, "shell", "monkey", "-p", pkg, "-c", "android.intent.category.LAUNCHER", "1"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    launched = proc.returncode == 0 and "No activities found" not in (proc.stdout + proc.stderr)

    if not launched:
        res_proc = subprocess.run(
            [*base_cmd, "shell", "cmd", "package", "resolve-activity", "--brief", pkg],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        comp = next(
            (ln.strip() for ln in reversed(res_proc.stdout.splitlines()) if "/" in ln.strip()),
            None,
        )
        if comp:
            start_proc = subprocess.run(
                [*base_cmd, "shell", "am", "start", "-n", comp],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            launched = start_proc.returncode == 0 and "Error" not in start_proc.stderr

    pids = resolve_package_pids(adb_bin, pkg, serial=serial)
    deadline = time.monotonic() + wait_seconds
    while not pids and launched and time.monotonic() < deadline:
        time.sleep(0.5)
        pids = resolve_package_pids(adb_bin, pkg, serial=serial)
    return launched or bool(pids), pids


def get_device_timestamp(
    adb_bin: str,
    serial: str | None = None,
    timeout: float = 5.0,
) -> datetime | None:
    """Query the target Android device's current local wall-clock timestamp."""
    cmd = [adb_bin]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(["shell", "date", "+%Y-%m-%d %H:%M:%S"])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    if not raw:
        return None
    try:
        return datetime.strptime(raw.splitlines()[-1].strip(), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _normalize_buffers(buffers: str | list[str] | None) -> list[str]:
    if not buffers:
        return ["all"]
    if isinstance(buffers, str):
        items = [b.strip() for b in buffers.split(",") if b.strip()]
    else:
        items = [b.strip() for b in buffers if b.strip()]
    return items or ["all"]


class AdbLiveSource:
    """Streams live `adb logcat` entries with dynamic app restart PID tracking."""

    def __init__(
        self,
        package: str | None = None,
        serial: str | None = None,
        buffers: str | list[str] = "all",
        duration: float | None = None,
        adb_path: str | None = None,
        default_year: int | None = None,
        max_line_bytes: int = 65536,
        strict_package: bool = False,
        pid_refresh_interval: float = 5.0,
        tail_lines: int | None = 1,
        reconnect_on_eof: bool = True,
        max_reconnects: int = 20,
    ) -> None:
        self.package = canonical_package_name(package) if package else None
        self.serial = serial
        self.buffers = _normalize_buffers(buffers)
        self.duration = duration
        self.adb_path = adb_path
        self.default_year = default_year
        self.max_line_bytes = max_line_bytes
        self.strict_package = strict_package
        self.pid_refresh_interval = pid_refresh_interval
        self.tail_lines = tail_lines
        self.reconnect_on_eof = reconnect_on_eof
        self.max_reconnects = max_reconnects
        self._stop_event = threading.Event()
        self._proc: subprocess.Popen[bytes] | None = None
        self.resolved_pids: set[int] = set()
        self.stop_reason: str | None = None

    def stop(self) -> None:
        """Signal the live logcat stream to stop cleanly and terminate child adb process."""
        if self.stop_reason is None:
            self.stop_reason = "manual_stop"
        self._stop_event.set()
        proc = self._proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    def build_logcat_command(self, adb_bin: str, *, use_tail: bool = True) -> list[str]:
        """Build the `adb logcat` subprocess command list."""
        cmd = [adb_bin]
        if self.serial:
            cmd.extend(["-s", self.serial])
        cmd.extend(["logcat", "-v", "threadtime"])
        if use_tail and self.tail_lines is not None and self.tail_lines > 0:
            cmd.extend(["-T", str(self.tail_lines)])
        for buf in self.buffers:
            cmd.extend(["-b", buf])
        return cmd

    def read_entries(self, mapper: PidPackageMapper | None = None) -> Iterator[LogEntry]:
        """Launch `adb logcat` and yield parsed, PID-enriched LogEntry records."""
        self.stop_reason = None
        adb_bin = discover_adb(self.adb_path)
        pid_mapper = mapper or PidPackageMapper(target_package=self.package)

        if self.package:
            initial_pids = resolve_package_pids(adb_bin, self.package, serial=self.serial)
            if initial_pids:
                pid_mapper.seed_many(initial_pids, self.package)
                self.resolved_pids.update(initial_pids)

        popen_kwargs: dict[str, object] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "bufsize": 0,
        }
        if sys.platform == "win32":
            create_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            if create_group:
                popen_kwargs["creationflags"] = create_group

        parser = LogcatParser(
            log_format=LogFormat.THREADTIME,
            source_file=f"adb://{self.serial or 'default'}",
            default_year=self.default_year,
            max_line_bytes=self.max_line_bytes,
            fold_continuations=False,
        )

        start_mono = time.monotonic()
        last_pid_refresh = start_mono
        restart_hint_re = (
            re.compile(re.escape(self.package), re.IGNORECASE) if self.package else None
        )
        allow_tail = True
        active_threads: list[threading.Thread] = []

        def _spawn_logcat(use_tail: bool) -> tuple[
            subprocess.Popen[bytes],
            queue.Queue[bytes | None],
            list[str],
            threading.Thread,
            threading.Thread,
        ]:
            cmd = self.build_logcat_command(adb_bin, use_tail=use_tail)
            p = subprocess.Popen(cmd, **popen_kwargs)  # type: ignore[call-overload]
            self._proc = p
            assert p.stdout is not None
            q: queue.Queue[bytes | None] = queue.Queue(maxsize=4096)
            err_chunks: list[str] = []

            def _reader() -> None:
                try:
                    assert p.stdout is not None
                    for raw in p.stdout:
                        if self._stop_event.is_set():
                            break
                        q.put(raw)
                finally:
                    q.put(None)

            def _err_reader() -> None:
                if p.stderr is None:
                    return
                try:
                    for raw_err in p.stderr:
                        if len(err_chunks) < 20:
                            err_chunks.append(raw_err.decode("utf-8", errors="replace"))
                except Exception:
                    pass

            rt = threading.Thread(target=_reader, daemon=True, name="logviper-adb-reader")
            et = threading.Thread(target=_err_reader, daemon=True, name="logviper-adb-stderr")
            rt.start()
            et.start()
            return p, q, err_chunks, rt, et

        def _cleanup_proc(
            p: subprocess.Popen[bytes] | None,
            rt: threading.Thread | None,
            et: threading.Thread | None,
        ) -> None:
            if p is not None and p.poll() is None:
                try:
                    p.terminate()
                    p.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    p.kill()
                except OSError:
                    pass
            if rt is not None:
                rt.join(timeout=1.0)
            if et is not None:
                et.join(timeout=0.5)

        def _raw_stream() -> Iterator[bytes]:
            nonlocal last_pid_refresh, allow_tail
            consecutive_failures = 0
            proc, line_queue, err_chunks, reader_t, err_t = _spawn_logcat(use_tail=allow_tail)
            active_threads[:] = [reader_t, err_t]

            try:
                while not self._stop_event.is_set():
                    if self.duration is not None and (time.monotonic() - start_mono) >= self.duration:
                        self.stop_reason = "duration_reached"
                        self.stop()
                        break

                    lines_this_conn = 0
                    stream_ended = False
                    while not self._stop_event.is_set():
                        if self.duration is not None and (time.monotonic() - start_mono) >= self.duration:
                            self.stop_reason = "duration_reached"
                            self.stop()
                            stream_ended = True
                            break

                        try:
                            item = line_queue.get(timeout=0.25)
                        except queue.Empty:
                            if proc.poll() is not None and line_queue.empty():
                                break
                            if (
                                self.package
                                and (time.monotonic() - last_pid_refresh) >= self.pid_refresh_interval
                            ):
                                refreshed = resolve_package_pids(adb_bin, self.package, serial=self.serial)
                                if refreshed:
                                    pid_mapper.seed_many(refreshed, self.package)
                                    self.resolved_pids.update(refreshed)
                                last_pid_refresh = time.monotonic()
                            continue

                        if item is None:
                            break
                        lines_this_conn += 1
                        consecutive_failures = 0
                        yield item

                    if stream_ended or self._stop_event.is_set():
                        break

                    rc = proc.poll()
                    err_t.join(timeout=0.2)
                    stderr_text = "".join(err_chunks).strip()

                    if not self.reconnect_on_eof:
                        self.stop_reason = "eof"
                        break
                    # Clean exit with no stderr (e.g., finite mock streams in tests) terminates normally
                    if (rc is None or rc == 0) and not stderr_text:
                        self.stop_reason = "eof"
                        break

                    if lines_this_conn == 0:
                        consecutive_failures += 1
                        if consecutive_failures > self.max_reconnects:
                            self.stop_reason = "max_reconnects"
                            break
                    else:
                        consecutive_failures = 0

                    low_err = stderr_text.lower()
                    if allow_tail and any(
                        tok in low_err for tok in ("unrecognized option", "invalid option", "unknown option")
                    ):
                        allow_tail = False

                    _cleanup_proc(proc, reader_t, err_t)
                    time.sleep(min(0.4 * max(1, consecutive_failures), 2.0))
                    if self._stop_event.is_set():
                        break
                    if self.duration is not None and (time.monotonic() - start_mono) >= self.duration:
                        self.stop_reason = "duration_reached"
                        self.stop()
                        break

                    if self.package:
                        refreshed = resolve_package_pids(adb_bin, self.package, serial=self.serial)
                        if refreshed:
                            pid_mapper.seed_many(refreshed, self.package)
                            self.resolved_pids.update(refreshed)
                        last_pid_refresh = time.monotonic()

                    # On reconnect after stream interruption, keep -T 1 if supported to avoid full-buffer replay
                    proc, line_queue, err_chunks, reader_t, err_t = _spawn_logcat(use_tail=allow_tail)
                    active_threads[:] = [reader_t, err_t]
            finally:
                _cleanup_proc(proc, reader_t, err_t)
                self._proc = None

        try:
            for entry in parser.parse_lines(_raw_stream()):
                pid_mapper.enrich(entry)

                if self.package and restart_hint_re is not None:
                    if (
                        entry.tag in ("ActivityManager", "ActivityTaskManager", "am_proc_start")
                        and restart_hint_re.search(entry.message)
                    ):
                        # Re-resolve via pidof to catch multi-process or restarted PIDs
                        refreshed = resolve_package_pids(adb_bin, self.package, serial=self.serial)
                        if refreshed:
                            pid_mapper.seed_many(refreshed, self.package)
                            self.resolved_pids.update(refreshed)
                        last_pid_refresh = time.monotonic()
                        if entry.package is None and entry.pid is not None:
                            entry.package = pid_mapper.resolve(entry.pid)

                if self.strict_package and self.package:
                    if not package_matches(entry.package, self.package):
                        continue

                yield entry
        finally:
            self.stop()
            for th in active_threads:
                th.join(timeout=1.0)
            self._proc = None
