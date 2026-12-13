"""Python plugin API for extending LogViper detection, enrichment, and post-processing."""

from __future__ import annotations

import importlib.util
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from logviper.engine.detectors import DetectorHit
from logviper.models import Finding, LogEntry, Rule

OnEntryHook = Callable[[LogEntry], LogEntry | None]
OnFindingHook = Callable[[Finding], Finding | None]
PostAnalysisHook = Callable[[list[Finding]], list[Finding]]


@dataclass(slots=True)
class PluginRegistry:
    """Holds hooks, custom validators, and custom detectors registered by plugins."""

    loaded_plugins: list[str] = field(default_factory=list)
    on_entry_hooks: list[OnEntryHook] = field(default_factory=list)
    on_finding_hooks: list[OnFindingHook] = field(default_factory=list)
    post_analysis_hooks: list[PostAnalysisHook] = field(default_factory=list)
    validators: dict[str, Callable[[str], bool]] = field(default_factory=dict)
    detectors: dict[str, Callable[[LogEntry, Rule], list[DetectorHit]]] = field(default_factory=dict)

    def register_on_entry(self, fn: OnEntryHook) -> None:
        self.on_entry_hooks.append(fn)

    def register_on_finding(self, fn: OnFindingHook) -> None:
        self.on_finding_hooks.append(fn)

    def register_post_analysis(self, fn: PostAnalysisHook) -> None:
        self.post_analysis_hooks.append(fn)

    def register_validator(self, name: str, fn: Callable[[str], bool]) -> None:
        self.validators[name] = fn

    def register_detector(
        self,
        name: str,
        fn: Callable[[LogEntry, Rule], list[DetectorHit]],
    ) -> None:
        self.detectors[name] = fn

    def register_object(self, plugin_obj: Any) -> None:
        """Register an object exposing any of on_entry, on_finding, post_analysis methods."""
        if callable(getattr(plugin_obj, "on_entry", None)):
            self.on_entry_hooks.append(plugin_obj.on_entry)
        if callable(getattr(plugin_obj, "on_finding", None)):
            self.on_finding_hooks.append(plugin_obj.on_finding)
        if callable(getattr(plugin_obj, "post_analysis", None)):
            self.post_analysis_hooks.append(plugin_obj.post_analysis)


class PluginManager:
    """Discovers and executes LogViper plugins from configured directories."""

    BUILTIN_PLUGINS_DIR = Path(__file__).resolve().parent.parent / "plugins"

    def __init__(self, plugins_dirs: list[str | Path] | None = None) -> None:
        self.registry = PluginRegistry()
        self.load_directories(plugins_dirs or [])

    def load_directories(self, extra_dirs: list[str | Path]) -> None:
        """Discover and load `.py` plugins exposing `register(engine)`."""
        dirs: list[Path] = []
        if self.BUILTIN_PLUGINS_DIR.is_dir():
            dirs.append(self.BUILTIN_PLUGINS_DIR)
        dirs.extend(Path(d) for d in extra_dirs)

        seen_paths: set[Path] = set()
        for directory in dirs:
            if not directory.is_dir():
                continue
            for py_file in sorted(directory.glob("*.py")):
                resolved = py_file.resolve()
                if resolved in seen_paths or py_file.name.startswith("_"):
                    continue
                seen_paths.add(resolved)
                self._load_plugin_file(resolved)

    def _load_plugin_file(self, path: Path) -> None:
        mod_name = f"logviper_plugin_{path.stem}"
        spec = importlib.util.spec_from_file_location(mod_name, path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load plugin spec: {path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        register_fn = getattr(module, "register", None)
        if callable(register_fn):
            result = register_fn(self.registry)
            if result is not None:
                self.registry.register_object(result)
        else:
            # Also allow top-level hook functions directly in the module
            self.registry.register_object(module)

        self.registry.loaded_plugins.append(str(path))

    def run_on_entry(self, entry: LogEntry) -> LogEntry | None:
        """Pass `entry` through all registered `on_entry` hooks."""
        current: LogEntry | None = entry
        for hook in self.registry.on_entry_hooks:
            if current is None:
                return None
            current = hook(current)
        return current

    def run_on_finding(self, finding: Finding) -> Finding | None:
        """Pass `finding` through all registered `on_finding` hooks."""
        current: Finding | None = finding
        for hook in self.registry.on_finding_hooks:
            if current is None:
                return None
            current = hook(current)
        return current

    def run_post_analysis(self, findings: list[Finding]) -> list[Finding]:
        """Pass finalized findings list through all `post_analysis` hooks."""
        current = findings
        for hook in self.registry.post_analysis_hooks:
            current = hook(current)
        return current
