"""End-to-end streaming analysis pipeline with plugin hooks and multiprocessing batch mode."""

from __future__ import annotations

import re
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterable, Iterator

from logviper.config import LogViperConfig
from logviper.correlate.chains import correlate_chains, evaluate_sequence_rules
from logviper.correlate.session import SessionSummary, reconstruct_sessions
from logviper.correlate.timeline import (
    DebugBurstAnomaly,
    TagNoiseStat,
    TimelineBuilder,
    TimelineEvent,
)
from logviper.engine.matcher import RuleEngine
from logviper.engine.plugin_api import PluginManager
from logviper.engine.rule_loader import load_rules
from logviper.enrich.flow_tagger import FlowTagger
from logviper.enrich.pid_map import PidPackageMapper
from logviper.models import Finding, LogEntry, Rule
from logviper.scoring.cvss import enrich_standards_and_cvss
from logviper.scoring.dedupe import deduplicate_findings
from logviper.scoring.severity import adjust_finding_severity
from logviper.sources.file_source import FileLogSource

_CHAIN_HINT_RE = re.compile(
    r"(?i)(?:/auth/token|/oauth/token|/otp/verify|/2fa/verify|\b(?:login|signin|authenticate|verify_?otp|otp_?verify|validate_?otp)\b)"
)
_CRASH_MSG_RE = re.compile(
    r"(?i)(?:FATAL EXCEPTION:|Fatal signal \d+\s*\(|ANR in\s+)"
)
_OS_DAEMON_TAGS: frozenset[str] = frozenset(
    {
        "init",
        "auditd",
        "servicemanager",
        "hwservicemanager",
        "vold",
        "wificond",
        "pps_core",
        "wireguard",
        "dvm_lock_sample",
        "jank_cuj_events_begin_request",
        "DisplayDeviceRepository",
        "DisplayPowerController2",
        "LogicalDisplayMapper",
        "SystemServerTiming",
        "SystemServerTimingAsync",
        "ActivityManagerTiming",
        "SystemServiceManager",
        "BiometricService",
        "BiometricService/Sensor",
        "NotificationListeners",
        "NotificationAssistants",
        "ConditionProviders",
        "AppOps",
        "GrantPermissionsViewModel",
    }
)


def is_entry_in_target_scope(
    entry: LogEntry,
    mapper: PidPackageMapper,
    target_package: str | None,
    *,
    include_all_processes: bool = False,
) -> bool:
    """Determine whether an entry should be scanned when a target package is specified."""
    if not target_package or include_all_processes:
        return True

    pkg_lower = target_package.lower()
    if pkg_lower in entry.message.lower() or pkg_lower in entry.tag.lower():
        return True

    ownership = mapper.ownership(entry, target_package)
    if ownership == "target":
        return True
    if ownership == "other":
        return False

    # Unknown ownership: skip known kernel/OS daemon tags and unmapped PIDs once target PIDs are known
    base_tag = entry.tag.split("[", 1)[0] if entry.tag else ""
    if entry.pid == 0 or entry.tag in _OS_DAEMON_TAGS or base_tag in _OS_DAEMON_TAGS:
        return False
    if mapper.has_pids_for_package(target_package):
        return False
    return True


def is_target_crash_entry(
    entry: LogEntry,
    mapper: PidPackageMapper,
    target_package: str | None,
    *,
    crash_after: datetime | None = None,
) -> bool:
    """Return True when `entry` indicates a live crash/ANR of `target_package`."""
    if crash_after is not None and entry.timestamp is not None and entry.timestamp < crash_after:
        return False
    msg = entry.message
    if not _CRASH_MSG_RE.search(msg):
        return False
    if target_package:
        pkg_low = target_package.lower()
        if pkg_low in msg.lower() or pkg_low in (entry.package or "").lower():
            return True
        if mapper.ownership(entry, target_package) == "target":
            return True
        return False
    return True


@dataclass(slots=True)
class PipelineTelemetry:
    """Streaming telemetry collected during an AnalysisPipeline run."""

    total_entries: int = 0
    multiline_count: int = 0
    truncated_count: int = 0
    level_counts: Counter[str] = field(default_factory=Counter)
    buffer_counts: Counter[str] = field(default_factory=Counter)
    tag_counts: Counter[str] = field(default_factory=Counter)
    ownership_counts: Counter[str] = field(default_factory=Counter)
    preview_entries: list[LogEntry] = field(default_factory=list)


@dataclass(slots=True)
class AnalysisResult:
    """Complete output of the LogViper analysis pipeline."""

    findings: list[Finding]
    raw_finding_count: int
    chain_findings: list[Finding]
    sessions: list[SessionSummary]
    timeline_events: list[TimelineEvent]
    noisy_leakers: list[TagNoiseStat]
    debug_bursts: list[DebugBurstAnomaly]
    pid_mappings: dict[int, str]
    telemetry: PipelineTelemetry


@dataclass
class _WorkerPartialResult:
    file_path: str
    detected_format: str
    raw_findings: list[Finding]
    hint_entries: list[LogEntry]
    timeline_events: list[TimelineEvent]
    tag_totals: Counter[str]
    tag_debug_totals: Counter[str]
    bursts: list[DebugBurstAnomaly]
    pid_mappings: dict[int, str]
    telemetry: PipelineTelemetry


def _scan_file_worker(task: tuple[str, dict[str, object], str | None, str | int | None, int]) -> _WorkerPartialResult:
    """Picklable worker executing single-file parsing, detection, and flow/timeline tracking."""
    file_str, cfg_dict, target_package, log_format, preview_limit = task
    cfg = LogViperConfig.model_validate(cfg_dict)
    src = FileLogSource(
        path=file_str,
        log_format=log_format if isinstance(log_format, str) else None,
        default_year=cfg.default_year,
        max_line_bytes=cfg.max_line_bytes,
    )
    mapper = PidPackageMapper(target_package=target_package)
    plugin_mgr = PluginManager(cfg.plugins_dirs)

    loaded_rules = load_rules(
        extra_dirs=cfg.rules_dirs,
        only_categories=cfg.only_categories,
        exclude_categories=cfg.exclude_categories,
    )
    non_seq = [r for r in loaded_rules if r.match.type != "sequence"]
    seq_rules = [r for r in loaded_rules if r.match.type == "sequence"]

    engine = RuleEngine(
        rules=non_seq,
        config=cfg,
        extra_validators=plugin_mgr.registry.validators,
        extra_detectors=plugin_mgr.registry.detectors,
    )
    flow_tagger = FlowTagger()
    timeline = TimelineBuilder(
        burst_window_seconds=cfg.thresholds.burst_window_seconds,
        burst_min_lines=cfg.thresholds.burst_min_lines,
    )
    telemetry = PipelineTelemetry()
    hint_entries: list[LogEntry] = []

    seq_keywords = {
        str(kw).lower()
        for r in seq_rules
        for step in r.match.sequence_steps
        for kw in (step.get("keywords") or [])
    }
    has_seq_without_kw = any(
        not any(step.get("keywords") for step in r.match.sequence_steps)
        for r in seq_rules
    )

    def _observed() -> Iterator[LogEntry]:
        for entry in src.read_entries():
            if plugin_mgr.registry.on_entry_hooks:
                hooked = plugin_mgr.run_on_entry(entry)
                if hooked is None:
                    continue
                entry = hooked
            mapper.enrich(entry)
            flow = flow_tagger.observe(entry)
            timeline.observe(entry, flow=flow)

            telemetry.total_entries += 1
            lvl_key = entry.level.value if entry.level else "?"
            telemetry.level_counts[lvl_key] += 1
            telemetry.buffer_counts[entry.buffer] += 1
            telemetry.tag_counts[entry.tag or "<untagged>"] += 1
            if target_package:
                telemetry.ownership_counts[mapper.ownership(entry, target_package)] += 1
            if "\n" in entry.message or entry.is_continuation:
                telemetry.multiline_count += 1
            if entry.truncated:
                telemetry.truncated_count += 1
            if len(telemetry.preview_entries) < preview_limit:
                telemetry.preview_entries.append(entry)

            keep_for_seq = has_seq_without_kw or (
                bool(seq_keywords)
                and any(kw in entry.message.lower() for kw in seq_keywords)
            )
            in_scope = is_entry_in_target_scope(
                entry,
                mapper,
                target_package,
                include_all_processes=cfg.include_all_processes,
            )
            if in_scope and (keep_for_seq or _CHAIN_HINT_RE.search(entry.message)):
                hint_entries.append(entry)
            yield entry

    raw_findings: list[Finding] = []
    for finding in engine.scan(
        _observed(),
        should_evaluate=lambda e: is_entry_in_target_scope(
            e, mapper, target_package, include_all_processes=cfg.include_all_processes
        ),
    ):
        if finding.evidence_lines:
            ev_entry = finding.evidence_lines[0].entry
            finding.flow_context = flow_tagger.flow_at(
                ev_entry.line_no,
                ev_entry.pid,
                source_file=ev_entry.source_file,
            )
        if plugin_mgr.registry.on_finding_hooks:
            hooked_f = plugin_mgr.run_on_finding(finding)
            if hooked_f is None:
                continue
            finding = hooked_f
        raw_findings.append(finding)

    return _WorkerPartialResult(
        file_path=file_str,
        detected_format=src.detected_format,
        raw_findings=raw_findings,
        hint_entries=hint_entries,
        timeline_events=timeline.events,
        tag_totals=timeline.tag_totals,
        tag_debug_totals=timeline.tag_debug_totals,
        bursts=timeline.bursts,
        pid_mappings=mapper.all_mappings(),
        telemetry=telemetry,
    )


class AnalysisPipeline:
    """Coordinates detection, enrichment, plugins, correlation, deduplication, and scoring."""

    def __init__(
        self,
        config: LogViperConfig | None = None,
        target_package: str | None = None,
        rules: list[Rule] | None = None,
        mapper: PidPackageMapper | None = None,
        plugin_manager: PluginManager | None = None,
    ) -> None:
        self.config = config or LogViperConfig()
        self.target_package = target_package
        self.mapper = mapper or PidPackageMapper(target_package=target_package)
        self.plugin_manager = plugin_manager or PluginManager(self.config.plugins_dirs)

        loaded_rules = (
            rules
            if rules is not None
            else load_rules(
                extra_dirs=self.config.rules_dirs,
                only_categories=self.config.only_categories,
                exclude_categories=self.config.exclude_categories,
            )
        )
        self.sequence_rules = [r for r in loaded_rules if r.match.type == "sequence"]
        self.non_sequence_rules = [r for r in loaded_rules if r.match.type != "sequence"]
        self.engine = RuleEngine(
            rules=self.non_sequence_rules,
            config=self.config,
            extra_validators=self.plugin_manager.registry.validators,
            extra_detectors=self.plugin_manager.registry.detectors,
        )

    def run(
        self,
        entries: Iterable[LogEntry],
        *,
        preview_limit: int = 0,
        on_finding: Callable[[Finding], None] | None = None,
        on_crash: Callable[[AnalysisResult], None] | None = None,
        crash_after: datetime | None = None,
        on_entry: Callable[[LogEntry], None] | None = None,
    ) -> AnalysisResult:
        """Execute the full streaming detection, correlation, and scoring pipeline."""
        flow_tagger = FlowTagger()
        timeline = TimelineBuilder(
            burst_window_seconds=self.config.thresholds.burst_window_seconds,
            burst_min_lines=self.config.thresholds.burst_min_lines,
        )
        telemetry = PipelineTelemetry()
        hint_entries: list[LogEntry] = []
        raw_findings: list[Finding] = []
        crash_state: dict[str, object] = {"pending": False, "countdown": 0, "last_line": -100}
        scope_cache: dict[str, object] = {"entry_id": None, "in_scope": True}
        has_finding_hooks = bool(self.plugin_manager.registry.on_finding_hooks)

        seq_keywords = tuple(
            {
                str(kw).lower()
                for r in self.sequence_rules
                for step in r.match.sequence_steps
                for kw in (step.get("keywords") or [])
            }
        )
        has_seq_without_kw = any(
            not any(step.get("keywords") for step in r.match.sequence_steps)
            for r in self.sequence_rules
        )

        def _emit_crash_checkpoint() -> None:
            if on_crash is None:
                return
            crash_state["pending"] = False
            crash_state["countdown"] = 0
            crash_state["last_line"] = telemetry.total_entries
            snapshot = self._finalize_results(
                raw_findings=[f.model_copy(deep=True) for f in raw_findings],
                hint_entries=list(hint_entries),
                timeline=timeline,
                telemetry=telemetry,
            )
            on_crash(snapshot)

        def _should_evaluate(entry: LogEntry) -> bool:
            if scope_cache["entry_id"] == id(entry):
                return bool(scope_cache["in_scope"])
            return is_entry_in_target_scope(
                entry,
                self.mapper,
                self.target_package,
                include_all_processes=self.config.include_all_processes,
            )

        def _handle_immediate_match(finding: Finding) -> None:
            if on_finding is None:
                return
            if finding.evidence_lines:
                ev_entry = finding.evidence_lines[0].entry
                finding.flow_context = flow_tagger.flow_at(
                    ev_entry.line_no,
                    ev_entry.pid,
                    source_file=ev_entry.source_file,
                )
            if has_finding_hooks:
                hooked_f = self.plugin_manager.run_on_finding(finding)
                if hooked_f is None:
                    return
                finding = hooked_f
            on_finding(finding)

        def _observed_entries() -> Iterator[LogEntry]:
            for entry in entries:
                if self.plugin_manager.registry.on_entry_hooks:
                    hooked = self.plugin_manager.run_on_entry(entry)
                    if hooked is None:
                        continue
                    entry = hooked

                if on_entry is not None:
                    on_entry(entry)

                self.mapper.enrich(entry)

                in_scope = is_entry_in_target_scope(
                    entry,
                    self.mapper,
                    self.target_package,
                    include_all_processes=self.config.include_all_processes,
                )
                scope_cache["entry_id"] = id(entry)
                scope_cache["in_scope"] = in_scope

                flow = flow_tagger.observe(entry) if in_scope else None
                timeline.observe(entry, flow=flow)

                telemetry.total_entries += 1
                lvl_key = entry.level.value if entry.level else "?"
                telemetry.level_counts[lvl_key] += 1
                telemetry.buffer_counts[entry.buffer] += 1
                telemetry.tag_counts[entry.tag or "<untagged>"] += 1
                if self.target_package:
                    telemetry.ownership_counts[self.mapper.ownership(entry, self.target_package)] += 1
                if "\n" in entry.message or entry.is_continuation:
                    telemetry.multiline_count += 1
                if entry.truncated:
                    telemetry.truncated_count += 1
                if len(telemetry.preview_entries) < preview_limit:
                    telemetry.preview_entries.append(entry)

                if in_scope:
                    msg_lower = entry.message.lower()
                    keep_for_seq = has_seq_without_kw or (
                        bool(seq_keywords)
                        and any(kw in msg_lower for kw in seq_keywords)
                    )
                    if keep_for_seq or _CHAIN_HINT_RE.search(entry.message):
                        hint_entries.append(entry)

                if on_crash is not None:
                    if is_target_crash_entry(
                        entry,
                        self.mapper,
                        self.target_package,
                        crash_after=crash_after,
                    ):
                        if not crash_state["pending"] and (telemetry.total_entries - int(crash_state["last_line"])) > 15:  # type: ignore[arg-type]
                            crash_state["pending"] = True
                            crash_state["countdown"] = 8
                    elif crash_state["pending"]:
                        crash_state["countdown"] = int(crash_state["countdown"]) - 1  # type: ignore[arg-type]
                        if int(crash_state["countdown"]) <= 0:  # type: ignore[arg-type]
                            _emit_crash_checkpoint()

                yield entry

        try:
            for finding in self.engine.scan(
                _observed_entries(),
                should_evaluate=_should_evaluate,
                on_match=_handle_immediate_match if on_finding is not None else None,
            ):
                if finding.evidence_lines:
                    ev_entry = finding.evidence_lines[0].entry
                    finding.flow_context = flow_tagger.flow_at(
                        ev_entry.line_no,
                        ev_entry.pid,
                        source_file=ev_entry.source_file,
                    )
                if has_finding_hooks:
                    hooked_f = self.plugin_manager.run_on_finding(finding)
                    if hooked_f is None:
                        continue
                    finding = hooked_f
                raw_findings.append(finding)
                if (
                    on_crash is not None
                    and finding.rule_id in {"LH-CRASH-001", "LH-CRASH-002", "LH-CRASH-003"}
                    and (telemetry.total_entries - int(crash_state["last_line"])) > 5  # type: ignore[arg-type]
                ):
                    ev_entry = finding.evidence_lines[0].entry if finding.evidence_lines else None
                    ev_recent = (
                        crash_after is None
                        or ev_entry is None
                        or ev_entry.timestamp is None
                        or ev_entry.timestamp >= crash_after
                    )
                    if ev_recent:
                        _emit_crash_checkpoint()
        except KeyboardInterrupt:
            pass

        if on_crash is not None and crash_state["pending"]:
            _emit_crash_checkpoint()

        return self._finalize_results(
            raw_findings=raw_findings,
            hint_entries=hint_entries,
            timeline=timeline,
            telemetry=telemetry,
        )

    def run_files_parallel(
        self,
        files: list[Path],
        *,
        log_format: str | None = None,
        workers: int | None = None,
        preview_limit: int = 0,
    ) -> tuple[AnalysisResult, dict[str, str]]:
        """Analyze a list of log files using multiprocessing when `workers > 1`."""
        worker_count = max(1, workers if workers is not None else self.config.workers)
        detected_formats: dict[str, str] = {}

        if worker_count <= 1 or len(files) <= 1:
            def _stream_all() -> Iterator[LogEntry]:
                for fpath in files:
                    src = FileLogSource(
                        path=fpath,
                        log_format=log_format,
                        default_year=self.config.default_year,
                        max_line_bytes=self.config.max_line_bytes,
                    )
                    yield from src.read_entries()
                    detected_formats[fpath.name] = src.detected_format

            return self.run(_stream_all(), preview_limit=preview_limit), detected_formats

        cfg_dump = self.config.model_dump(mode="json")
        tasks = [
            (str(fpath), cfg_dump, self.target_package, log_format, preview_limit)
            for fpath in files
        ]
        with ProcessPoolExecutor(max_workers=min(worker_count, len(files))) as pool:
            partials = list(pool.map(_scan_file_worker, tasks))

        raw_findings: list[Finding] = []
        hint_entries: list[LogEntry] = []
        timeline = TimelineBuilder(
            burst_window_seconds=self.config.thresholds.burst_window_seconds,
            burst_min_lines=self.config.thresholds.burst_min_lines,
        )
        telemetry = PipelineTelemetry()

        for part in partials:
            detected_formats[Path(part.file_path).name] = part.detected_format
            raw_findings.extend(part.raw_findings)
            hint_entries.extend(part.hint_entries)
            timeline.events.extend(part.timeline_events)
            timeline.tag_totals.update(part.tag_totals)
            timeline.tag_debug_totals.update(part.tag_debug_totals)
            timeline.bursts.extend(part.bursts)
            for pid, pkg in part.pid_mappings.items():
                self.mapper.seed(pid, pkg)
            telemetry.total_entries += part.telemetry.total_entries
            telemetry.multiline_count += part.telemetry.multiline_count
            telemetry.truncated_count += part.telemetry.truncated_count
            telemetry.level_counts.update(part.telemetry.level_counts)
            telemetry.buffer_counts.update(part.telemetry.buffer_counts)
            telemetry.tag_counts.update(part.telemetry.tag_counts)
            telemetry.ownership_counts.update(part.telemetry.ownership_counts)
            for ev in part.telemetry.preview_entries:
                if len(telemetry.preview_entries) < preview_limit:
                    telemetry.preview_entries.append(ev)

        result = self._finalize_results(
            raw_findings=raw_findings,
            hint_entries=hint_entries,
            timeline=timeline,
            telemetry=telemetry,
        )
        return result, detected_formats

    def _finalize_results(
        self,
        *,
        raw_findings: list[Finding],
        hint_entries: list[LogEntry],
        timeline: TimelineBuilder,
        telemetry: PipelineTelemetry,
    ) -> AnalysisResult:
        if self.target_package and not self.config.include_all_processes:
            raw_findings = [
                f
                for f in raw_findings
                if not f.evidence_lines
                or is_entry_in_target_scope(
                    f.evidence_lines[0].entry,
                    self.mapper,
                    self.target_package,
                    include_all_processes=False,
                )
            ]
            hint_entries = [
                e
                for e in hint_entries
                if is_entry_in_target_scope(
                    e,
                    self.mapper,
                    self.target_package,
                    include_all_processes=False,
                )
            ]

        seq_findings = (
            evaluate_sequence_rules(
                self.sequence_rules,
                hint_entries,
                unmask=self.config.unmask,
            )
            if self.sequence_rules and hint_entries
            else []
        )

        chain_findings = correlate_chains(
            raw_findings,
            entries=hint_entries,
            mapper=self.mapper,
            target_package=self.target_package,
        )

        combined = [*raw_findings, *seq_findings, *chain_findings]
        deduped = deduplicate_findings(combined)

        scored: list[Finding] = []
        for finding in deduped:
            finding.severity = adjust_finding_severity(finding)
            enrich_standards_and_cvss(finding, attack_vector=self.config.attack_vector)
            if finding.severity.rank >= self.config.min_severity.rank:
                scored.append(finding)

        if self.plugin_manager.registry.post_analysis_hooks:
            scored = self.plugin_manager.run_post_analysis(scored)

        scored.sort(
            key=lambda f: (
                -f.severity.rank,
                -f.confidence,
                f.rule_id,
                f.evidence_lines[0].entry.line_no if f.evidence_lines else 0,
            )
        )
        for idx, f in enumerate(scored, start=1):
            f.id = f"LV-{idx:05d}"

        sessions = reconstruct_sessions(scored)
        noisy_leakers = timeline.build_noisy_leakers(scored)

        return AnalysisResult(
            findings=scored,
            raw_finding_count=len(raw_findings),
            chain_findings=[f for f in scored if f.category == "correlation_chain"],
            sessions=sessions,
            timeline_events=timeline.events,
            noisy_leakers=noisy_leakers,
            debug_bursts=timeline.bursts,
            pid_mappings=self.mapper.all_mappings(),
            telemetry=telemetry,
        )
