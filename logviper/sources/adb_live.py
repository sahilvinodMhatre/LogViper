"""Live `adb logcat` streaming source with dynamic PID resolution."""

from __future__ import annotations

import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator

from logviper.enrich.pid_map import PidPackageMapper, canonical_package_name, package_matches
from logviper.models import LogEntry, LogFormat
from logviper.parsing.parser import LogcatParser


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

    proc = subprocess.run(
        [*base_cmd, "shell", "pidof", pkg],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    pids: set[int] = set()
    if proc.returncode == 0 and proc.stdout.strip():
        for token in proc.stdout.strip().split():
            if token.isdigit():
                pids.add(int(token))
        if pids:
            return pids

    # Fallback: parse `ps -A` (API 26+) or `ps`
    for ps_cmd in (["shell", "ps", "-A"], ["shell", "ps"]):
        ps_proc = subprocess.run(
            [*base_cmd, *ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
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
        self._stop_event = threading.Event()
        self._proc: subprocess.Popen[bytes] | None = None
        self.resolved_pids: set[int] = set()

    def stop(self) -> None:
        """Signal the live logcat stream to stop cleanly and terminate child adb process."""
        self._stop_event.set()
        proc = self._proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    def build_logcat_command(self, adb_bin: str) -> list[str]:
        """Build the `adb logcat` subprocess command list."""
        cmd = [adb_bin]
        if self.serial:
            cmd.extend(["-s", self.serial])
        cmd.extend(["logcat", "-v", "threadtime"])
        for buf in self.buffers:
            cmd.extend(["-b", buf])
        return cmd

    def read_entries(self, mapper: PidPackageMapper | None = None) -> Iterator[LogEntry]:
        """Launch `adb logcat` and yield parsed, PID-enriched LogEntry records."""
        adb_bin = discover_adb(self.adb_path)
        pid_mapper = mapper or PidPackageMapper(target_package=self.package)

        if self.package:
            initial_pids = resolve_package_pids(adb_bin, self.package, serial=self.serial)
            if initial_pids:
                pid_mapper.seed_many(initial_pids, self.package)
                self.resolved_pids.update(initial_pids)

        cmd = self.build_logcat_command(adb_bin)
        popen_kwargs: dict[str, object] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "bufsize": 0,
        }
        if sys.platform == "win32":
            create_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            if create_group:
                popen_kwargs["creationflags"] = create_group
        proc = subprocess.Popen(cmd, **popen_kwargs)  # type: ignore[call-overload]
        self._proc = proc
        assert proc.stdout is not None

        line_queue: queue.Queue[bytes | None] = queue.Queue(maxsize=4096)

        def _reader() -> None:
            try:
                assert proc.stdout is not None
                for raw in proc.stdout:
                    if self._stop_event.is_set():
                        break
                    line_queue.put(raw)
            finally:
                line_queue.put(None)

        reader_thread = threading.Thread(target=_reader, daemon=True, name="logviper-adb-reader")
        reader_thread.start()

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

        def _raw_stream() -> Iterator[bytes]:
            nonlocal last_pid_refresh
            while not self._stop_event.is_set():
                if self.duration is not None and (time.monotonic() - start_mono) >= self.duration:
                    self.stop()
                    break

                try:
                    item = line_queue.get(timeout=0.25)
                except queue.Empty:
                    if proc.poll() is not None and line_queue.empty():
                        break
                    if (
                        self.package
                        and (time.monotonic() - last_pid_refresh) >= self.pid_refresh_interval
                        and not pid_mapper.pids_for_package(self.package)
                    ):
                        refreshed = resolve_package_pids(adb_bin, self.package, serial=self.serial)
                        if refreshed:
                            pid_mapper.seed_many(refreshed, self.package)
                            self.resolved_pids.update(refreshed)
                        last_pid_refresh = time.monotonic()
                    continue

                if item is None:
                    break
                yield item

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
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
            self._proc = None
            reader_thread.join(timeout=1.0)
