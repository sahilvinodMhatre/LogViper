"""PID-to-package mapping and process ownership enrichment."""

from __future__ import annotations

import re
from typing import Literal

from logviper.models import LogEntry

# ActivityManager: Start proc 12345:com.example.app/u0a234 for activity ...
START_PROC_NEW_RE = re.compile(
    r"Start proc\s+(?P<pid>\d+):(?P<proc>[^\s/]+)/\S+"
)
# Older Android: Start proc com.example.app for activity ...: pid=12345 uid=10234
START_PROC_OLD_RE = re.compile(
    r"Start proc\s+(?P<proc>\S+)\s+for\s+.+?:\s*pid=(?P<pid>\d+)"
)
# Event buffer am_proc_start: [UserId,PID,UID,ProcessName,HostingType,HostingName]
AM_PROC_START_RE = re.compile(
    r"^\[\s*\d+\s*,\s*(?P<pid>\d+)\s*,\s*\d+\s*,\s*(?P<proc>[^,\]]+)"
)
# Event buffer am_proc_bound: [UserId,PID,ProcessName]
AM_PROC_BOUND_RE = re.compile(
    r"^\[\s*\d+\s*,\s*(?P<pid>\d+)\s*,\s*(?P<proc>[^,\]]+)"
)
# AndroidRuntime crash line: Process: com.example.app, PID: 12345
ANDROID_RUNTIME_PROC_RE = re.compile(
    r"Process:\s*(?P<proc>[A-Za-z0-9_.:-]+),\s*PID:\s*(?P<pid>\d+)"
)
# Dumpsys ProcessRecord{abcdef 12345:com.example.app/u0a234}
PROCESS_RECORD_RE = re.compile(
    r"ProcessRecord\{[0-9a-fA-F]+\s+(?P<pid>\d+):(?P<proc>[^\s/}]+)/"
)
# Generic `ps` / `ps -A` output line ending in package name
PS_LINE_RE = re.compile(
    r"^\S+\s+(?P<pid>\d+)\s+\d+\s+\d+\s+\d+\s+\S+\s+\S+\s+\S+\s+(?P<proc>[a-zA-Z][a-zA-Z0-9_.:-]+)\s*$"
)


def canonical_package_name(process_or_package: str) -> str:
    """Strip Android `:process` suffix to return the base application package name."""
    cleaned = process_or_package.strip().strip("'\"")
    if ":" in cleaned:
        return cleaned.split(":", 1)[0]
    return cleaned


def package_matches(candidate: str | None, target_package: str) -> bool:
    """Return True if candidate package/process belongs to target_package."""
    if not candidate:
        return False
    return canonical_package_name(candidate).lower() == canonical_package_name(target_package).lower()


class PidPackageMapper:
    """Maintains a live PID -> Android package mapping from logcat and system metadata."""

    def __init__(self, target_package: str | None = None) -> None:
        self.target_package = canonical_package_name(target_package) if target_package else None
        self._target_pkg_lower = self.target_package.lower() if self.target_package else None
        self._pid_to_pkg: dict[int, str] = {}
        self._pkg_to_pids: dict[str, set[int]] = {}

    def seed(self, pid: int | None, package: str | None) -> None:
        """Record or update a PID -> package mapping."""
        if pid is None or not package:
            return
        pkg = canonical_package_name(package)
        if not pkg or pkg in ("?", "pid-tid"):
            return

        old_pkg = self._pid_to_pkg.get(pid)
        if old_pkg and old_pkg != pkg and old_pkg in self._pkg_to_pids:
            self._pkg_to_pids[old_pkg].discard(pid)

        self._pid_to_pkg[pid] = pkg
        self._pkg_to_pids.setdefault(pkg, set()).add(pid)

    def seed_many(self, pids: set[int] | list[int], package: str) -> None:
        """Record multiple PIDs for a package."""
        for pid in pids:
            self.seed(pid, package)

    def resolve(self, pid: int | None) -> str | None:
        """Look up the package name currently associated with `pid`."""
        if pid is None:
            return None
        return self._pid_to_pkg.get(pid)

    def pids_for_package(self, package: str) -> set[int]:
        """Return all known PIDs currently mapped to `package`."""
        pkg = canonical_package_name(package)
        return set(self._pkg_to_pids.get(pkg, set()))

    def has_pids_for_package(self, package: str) -> bool:
        """Return True if at least one PID is currently mapped to `package`."""
        pkg = (
            self.target_package
            if self.target_package and package == self.target_package
            else canonical_package_name(package)
        )
        return bool(self._pkg_to_pids.get(pkg))

    def all_mappings(self) -> dict[int, str]:
        """Return a shallow copy of all PID -> package mappings."""
        return dict(self._pid_to_pkg)

    def observe_entry(self, entry: LogEntry) -> None:
        """Extract any PID -> package bindings announced by this LogEntry."""
        if entry.package and entry.pid is not None:
            self.seed(entry.pid, entry.package)

        msg = entry.message
        tag = entry.tag

        if tag in ("ActivityManager", "ActivityTaskManager", "") or "Start proc" in msg:
            m_new = START_PROC_NEW_RE.search(msg)
            if m_new:
                self.seed(int(m_new.group("pid")), m_new.group("proc"))
            else:
                m_old = START_PROC_OLD_RE.search(msg)
                if m_old:
                    self.seed(int(m_old.group("pid")), m_old.group("proc"))

        if tag == "am_proc_start" or "am_proc_start:" in msg:
            payload = msg.split("am_proc_start:", 1)[-1].strip() if "am_proc_start:" in msg else msg
            m_ev = AM_PROC_START_RE.match(payload)
            if m_ev:
                self.seed(int(m_ev.group("pid")), m_ev.group("proc"))

        if tag == "am_proc_bound" or "am_proc_bound:" in msg:
            payload = msg.split("am_proc_bound:", 1)[-1].strip() if "am_proc_bound:" in msg else msg
            m_bd = AM_PROC_BOUND_RE.match(payload)
            if m_bd:
                self.seed(int(m_bd.group("pid")), m_bd.group("proc"))

        if tag == "AndroidRuntime" or "PID:" in msg:
            m_rt = ANDROID_RUNTIME_PROC_RE.search(msg)
            if m_rt:
                self.seed(int(m_rt.group("pid")), m_rt.group("proc"))

        if tag.startswith("DUMPSYS"):
            m_pr = PROCESS_RECORD_RE.search(msg)
            if m_pr:
                self.seed(int(m_pr.group("pid")), m_pr.group("proc"))
            else:
                m_ps = PS_LINE_RE.match(msg.strip())
                if m_ps:
                    self.seed(int(m_ps.group("pid")), m_ps.group("proc"))

    def enrich(self, entry: LogEntry) -> LogEntry:
        """Observe bindings from `entry` and populate `entry.package` if resolved."""
        self.observe_entry(entry)
        if entry.package is None and entry.pid is not None:
            resolved = self.resolve(entry.pid)
            if resolved is not None:
                entry.package = resolved
        return entry

    def ownership(
        self,
        entry: LogEntry,
        target_package: str | None = None,
    ) -> Literal["target", "other", "unknown"]:
        """Classify whether an entry belongs to the target package, another process, or unknown."""
        target = target_package or self.target_package
        if not target:
            return "unknown"
        pkg = entry.package or self.resolve(entry.pid)
        if not pkg:
            return "unknown"
        return "target" if package_matches(pkg, target) else "other"
