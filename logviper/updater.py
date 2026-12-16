"""Self-update helpers for LogViper across editable git checkouts and pip installs."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from logviper import __version__

DEFAULT_REPO_URL = "https://github.com/sahilvinodMhatre/LogViper.git"
DEFAULT_ARCHIVE_URL = "https://github.com/sahilvinodMhatre/LogViper/archive/refs/heads/main.zip"
DEFAULT_GITHUB_COMMITS_API = "https://api.github.com/repos/sahilvinodMhatre/LogViper/commits/main"


@dataclass(frozen=True, slots=True)
class InstallInfo:
    """Detected installation layout and provenance for LogViper."""

    mode: str  # "editable-git" | "pip-git" | "pip-other"
    version: str
    repo_root: Path | None = None
    repo_url: str = DEFAULT_REPO_URL
    installed_commit: str | None = None
    editable: bool = False


@dataclass(slots=True)
class UpdateResult:
    """Outcome of a `logviper update` check or execution."""

    install_info: InstallInfo
    updated: bool
    up_to_date: bool
    old_commit: str | None = None
    new_commit: str | None = None
    remote_commit: str | None = None
    commands_run: list[list[str]] = field(default_factory=list)
    message: str = ""


def _read_direct_url_metadata() -> dict[str, object] | None:
    try:
        dist = importlib.metadata.distribution("logviper")
        raw = dist.read_text("direct_url.json")
        if raw:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
    except Exception:
        pass
    return None


def detect_install_info(repo_url_override: str | None = None) -> InstallInfo:
    """Detect whether LogViper is running from a git checkout or a pip installation."""
    pkg_parent = Path(__file__).resolve().parent.parent
    has_git = (pkg_parent / ".git").exists()
    direct = _read_direct_url_metadata()

    detected_url = DEFAULT_REPO_URL
    installed_commit: str | None = None
    editable = has_git

    if direct:
        dir_info = direct.get("dir_info")
        if isinstance(dir_info, dict) and dir_info.get("editable"):
            editable = True
        vcs_info = direct.get("vcs_info")
        if isinstance(vcs_info, dict):
            c_id = vcs_info.get("commit_id")
            if isinstance(c_id, str) and c_id:
                installed_commit = c_id[:12]
        raw_url = direct.get("url")
        if isinstance(raw_url, str) and raw_url.startswith(("http://", "https://", "git+")):
            detected_url = raw_url.removeprefix("git+")

    if has_git:
        if shutil.which("git"):
            proc = subprocess.run(
                ["git", "-C", str(pkg_parent), "rev-parse", "--short=12", "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                installed_commit = proc.stdout.strip()
        return InstallInfo(
            mode="editable-git",
            version=__version__,
            repo_root=pkg_parent,
            repo_url=repo_url_override or detected_url,
            installed_commit=installed_commit,
            editable=True,
        )

    mode = "pip-git" if direct and "vcs_info" in direct else "pip-other"
    return InstallInfo(
        mode=mode,
        version=__version__,
        repo_root=None,
        repo_url=repo_url_override or detected_url,
        installed_commit=installed_commit,
        editable=editable,
    )


def fetch_remote_head_commit(repo_url: str = DEFAULT_REPO_URL, timeout: float = 10.0) -> str | None:
    """Resolve the latest remote commit hash using `git ls-remote` or GitHub API fallback."""
    if shutil.which("git"):
        try:
            proc = subprocess.run(
                ["git", "ls-remote", repo_url, "HEAD"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                sha = proc.stdout.strip().split()[0]
                return sha[:12]
        except (OSError, subprocess.SubprocessError):
            pass

    if "github.com/sahilvinodMhatre/LogViper" in repo_url:
        try:
            req = urllib.request.Request(
                DEFAULT_GITHUB_COMMITS_API,
                headers={"Accept": "application/vnd.github+json", "User-Agent": f"LogViper/{__version__}"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            sha = data.get("sha")
            if isinstance(sha, str) and sha:
                return sha[:12]
        except Exception:
            pass
    return None


def _file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cleanup_stale_windows_exe_backup() -> None:
    """Remove leftover `logviper.exe.old` created during a prior Windows self-update."""
    if sys.platform != "win32":
        return
    candidates: list[Path] = []
    if sys.argv and sys.argv[0]:
        p = Path(sys.argv[0])
        if p.name.lower().startswith("logviper"):
            candidates.append(p.with_name("logviper.exe.old"))
    scripts_dir = Path(sys.executable).resolve().parent / "Scripts"
    candidates.append(scripts_dir / "logviper.exe.old")
    for cand in candidates:
        try:
            if cand.is_file():
                cand.unlink()
        except OSError:
            pass


def _prepare_windows_exe_for_replace() -> None:
    """Rename a currently running `logviper.exe` on Windows so `pip` can write the new one."""
    if sys.platform != "win32" or not sys.argv or not sys.argv[0]:
        return
    exe_path = Path(sys.argv[0])
    if exe_path.suffix.lower() != ".exe" or exe_path.stem.lower() != "logviper":
        return
    if not exe_path.is_file():
        return
    backup = exe_path.with_name("logviper.exe.old")
    try:
        if backup.is_file():
            backup.unlink()
        os.replace(exe_path, backup)
    except OSError:
        pass


def _pip_target_spec(repo_url: str, extras: str | None) -> str:
    has_git = bool(shutil.which("git"))
    base = f"git+{repo_url}" if has_git else DEFAULT_ARCHIVE_URL
    if extras:
        cleaned = ",".join(part.strip() for part in extras.split(",") if part.strip())
        if cleaned:
            return f"logviper[{cleaned}] @ {base}"
    return base


def perform_update(
    *,
    check_only: bool = False,
    dry_run: bool = False,
    repo_url: str | None = None,
    extras: str | None = None,
    reinstall: bool = False,
    force: bool = False,
) -> UpdateResult:
    """Check for updates or update LogViper in-place."""
    info = detect_install_info(repo_url_override=repo_url)
    target_url = info.repo_url

    if check_only:
        remote = fetch_remote_head_commit(target_url)
        if remote is None:
            return UpdateResult(
                install_info=info,
                updated=False,
                up_to_date=False,
                old_commit=info.installed_commit,
                remote_commit=None,
                message="Could not reach remote repository to check latest commit.",
            )
        same = bool(info.installed_commit and remote.startswith(info.installed_commit[:8]))
        return UpdateResult(
            install_info=info,
            updated=False,
            up_to_date=same,
            old_commit=info.installed_commit,
            remote_commit=remote,
            message="Already up to date." if same else f"Update available ({info.installed_commit or 'unknown'} -> {remote}).",
        )

    commands_run: list[list[str]] = []

    if info.mode == "editable-git" and info.repo_root is not None and shutil.which("git"):
        repo_root = info.repo_root
        pull_cmd = ["git", "-C", str(repo_root), "pull", "--ff-only"]
        spec = f".[{extras}]" if extras else "."
        pip_cmd = [sys.executable, "-m", "pip", "install", "-e", spec]

        if dry_run:
            return UpdateResult(
                install_info=info,
                updated=False,
                up_to_date=False,
                old_commit=info.installed_commit,
                commands_run=[pull_cmd, pip_cmd],
                message="Dry-run: would pull latest commits and update editable installation if dependencies changed.",
            )

        if not force:
            status_proc = subprocess.run(
                ["git", "-C", str(repo_root), "status", "--porcelain"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if status_proc.returncode == 0 and status_proc.stdout.strip():
                raise RuntimeError(
                    f"Local git checkout has uncommitted changes in {repo_root}. "
                    "Commit/stash them first or pass --force."
                )

        old_pyproject = _file_sha256(repo_root / "pyproject.toml")
        commands_run.append(pull_cmd)
        pull_proc = subprocess.run(
            pull_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if pull_proc.returncode != 0:
            err = pull_proc.stderr.strip() or pull_proc.stdout.strip() or f"exit {pull_proc.returncode}"
            raise RuntimeError(f"git pull failed: {err}")

        rev_proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        new_commit = rev_proc.stdout.strip() if rev_proc.returncode == 0 else info.installed_commit
        changed = bool(info.installed_commit and new_commit and info.installed_commit != new_commit)
        new_pyproject = _file_sha256(repo_root / "pyproject.toml")

        if reinstall or (changed and old_pyproject != new_pyproject):
            _prepare_windows_exe_for_replace()
            commands_run.append(pip_cmd)
            pip_proc = subprocess.run(
                pip_cmd,
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if pip_proc.returncode != 0:
                err = pip_proc.stderr.strip() or pip_proc.stdout.strip() or f"exit {pip_proc.returncode}"
                raise RuntimeError(f"pip editable reinstall failed: {err}")

        return UpdateResult(
            install_info=info,
            updated=changed or reinstall,
            up_to_date=not changed,
            old_commit=info.installed_commit,
            new_commit=new_commit,
            commands_run=commands_run,
            message=pull_proc.stdout.strip() or ("Already up to date." if not changed else "Updated git checkout."),
        )

    # Non-editable pip install (Windows .exe, Linux, macOS)
    target_spec = _pip_target_spec(target_url, extras)
    pip_cmd = [
        sys.executable,
        "-m",
        "pip",
        "install",
        "--upgrade",
        "--force-reinstall",
        "--no-cache-dir",
        target_spec,
    ]
    if dry_run:
        return UpdateResult(
            install_info=info,
            updated=False,
            up_to_date=False,
            old_commit=info.installed_commit,
            commands_run=[pip_cmd],
            message=f"Dry-run: would reinstall LogViper from {target_spec}.",
        )

    remote_before = fetch_remote_head_commit(target_url)
    if (
        not force
        and not reinstall
        and info.installed_commit
        and remote_before
        and remote_before.startswith(info.installed_commit[:8])
    ):
        return UpdateResult(
            install_info=info,
            updated=False,
            up_to_date=True,
            old_commit=info.installed_commit,
            new_commit=info.installed_commit,
            remote_commit=remote_before,
            commands_run=[],
            message="Already up to date.",
        )

    _prepare_windows_exe_for_replace()
    commands_run.append(pip_cmd)
    pip_proc = subprocess.run(
        pip_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if pip_proc.returncode != 0:
        err = pip_proc.stderr.strip() or pip_proc.stdout.strip() or f"exit {pip_proc.returncode}"
        raise RuntimeError(f"pip update failed: {err}")

    refreshed = detect_install_info(repo_url_override=repo_url)
    return UpdateResult(
        install_info=refreshed,
        updated=True,
        up_to_date=False,
        old_commit=info.installed_commit,
        new_commit=refreshed.installed_commit or remote_before,
        remote_commit=remote_before,
        commands_run=commands_run,
        message=f"Successfully updated LogViper from {target_spec}.",
    )
