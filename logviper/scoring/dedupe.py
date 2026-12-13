"""Finding deduplication, instance sublisting, and cross-session merging."""

from __future__ import annotations

from datetime import datetime
from typing import Iterable

from logviper.models import EvidenceContext, Finding, FindingInstance


def _extract_item_timestamps(finding: Finding) -> list[datetime]:
    if finding.occurrence_timestamps:
        return list(finding.occurrence_timestamps)
    out: list[datetime] = []
    if finding.first_seen is not None:
        out.append(finding.first_seen)
    if finding.last_seen is not None and finding.last_seen != finding.first_seen:
        out.append(finding.last_seen)
    return out


def _collect_unique_evidence(
    existing: list[EvidenceContext],
    incoming: Iterable[EvidenceContext],
    seen_lines: set[tuple[str, int]],
    line_numbers: set[int],
    limit: int,
) -> None:
    for ev in incoming:
        line_key = (ev.entry.source_file, ev.entry.line_no)
        line_numbers.add(ev.entry.line_no)
        if line_key not in seen_lines:
            seen_lines.add(line_key)
            if len(existing) < limit:
                existing.append(ev)


def deduplicate_findings(
    findings: Iterable[Finding],
    *,
    max_evidence_contexts: int = 20,
    max_timestamps: int = 200,
) -> list[Finding]:
    """Group findings by rule_id, collapse exact duplicates with counts/timestamps, and sublist distinct instances."""
    by_rule: dict[str, list[Finding]] = {}
    for item in findings:
        by_rule.setdefault(item.rule_id, []).append(item)

    deduped: list[Finding] = []
    for _, rule_group in by_rule.items():
        primary = rule_group[0].model_copy(deep=True)
        # Bucket distinct instances under this rule_id by value_hash / value
        inst_buckets: dict[str, list[FindingInstance]] = {}

        for f in rule_group:
            if f.instances:
                for inst in f.instances:
                    ikey = inst.value_hash or inst.value or "__empty__"
                    inst_buckets.setdefault(ikey, []).append(inst.model_copy(deep=True))
            else:
                ikey = f.matched_value_hash or f.matched_value or "__empty__"
                flows = [p.strip() for p in (f.flow_context or "").split(",") if p.strip()]
                ev_lines = list(f.evidence_lines)
                line_nums = sorted(
                    {
                        *(int(n) for n in (f.metadata.get("line_numbers") or []) if isinstance(n, int)),
                        *(ev.entry.line_no for ev in ev_lines),
                    }
                )
                inst_ts = _extract_item_timestamps(f)
                inst_buckets.setdefault(ikey, []).append(
                    FindingInstance(
                        value=f.matched_value,
                        value_masked=f.matched_value_masked,
                        value_hash=f.matched_value_hash,
                        occurrences=f.occurrences,
                        first_seen=f.first_seen,
                        last_seen=f.last_seen,
                        timestamps=inst_ts,
                        affected_tags=list(f.affected_tags),
                        affected_pids=list(f.affected_pids),
                        flow_contexts=flows,
                        line_numbers=line_nums,
                        evidence_lines=ev_lines,
                    )
                )

        merged_instances: list[FindingInstance] = []
        for _, igroup in inst_buckets.items():
            rep = igroup[0]
            occ = sum(i.occurrences for i in igroup)
            ts_list: list[datetime] = []
            for i in igroup:
                if i.timestamps:
                    ts_list.extend(i.timestamps)
                else:
                    if i.first_seen is not None:
                        ts_list.append(i.first_seen)
                    if i.last_seen is not None and i.last_seen != i.first_seen:
                        ts_list.append(i.last_seen)
            ts_list.sort()
            if len(ts_list) > max_timestamps:
                ts_list = ts_list[-max_timestamps:]

            all_seens = [ts for i in igroup for ts in (i.first_seen, i.last_seen) if ts is not None]
            all_seens.extend(ts_list)

            tags = sorted({t for i in igroup for t in i.affected_tags if t})
            pids = sorted({p for i in igroup for p in i.affected_pids})
            flows_seen: list[str] = []
            for i in igroup:
                for fl in i.flow_contexts:
                    if fl and fl not in flows_seen:
                        flows_seen.append(fl)

            ev_accum: list[EvidenceContext] = []
            seen_lines: set[tuple[str, int]] = set()
            line_nums_set: set[int] = set()
            for i in igroup:
                line_nums_set.update(i.line_numbers)
                _collect_unique_evidence(
                    ev_accum, i.evidence_lines, seen_lines, line_nums_set, max_evidence_contexts
                )

            merged_instances.append(
                FindingInstance(
                    value=rep.value,
                    value_masked=rep.value_masked,
                    value_hash=rep.value_hash,
                    occurrences=occ,
                    first_seen=min(all_seens) if all_seens else rep.first_seen,
                    last_seen=max(all_seens) if all_seens else rep.last_seen,
                    timestamps=ts_list,
                    affected_tags=tags,
                    affected_pids=pids,
                    flow_contexts=flows_seen,
                    line_numbers=sorted(line_nums_set),
                    evidence_lines=ev_accum,
                )
            )

        merged_instances.sort(
            key=lambda i: (
                -i.occurrences,
                i.line_numbers[0] if i.line_numbers else 0,
                i.value_hash,
            )
        )

        top_inst = merged_instances[0]
        primary.matched_value = top_inst.value
        primary.matched_value_masked = top_inst.value_masked
        primary.matched_value_hash = top_inst.value_hash
        primary.instances = merged_instances
        primary.occurrences = sum(i.occurrences for i in merged_instances)

        all_ts = sorted(ts for i in merged_instances for ts in i.timestamps)
        if len(all_ts) > max_timestamps:
            all_ts = all_ts[-max_timestamps:]
        primary.occurrence_timestamps = all_ts

        all_rule_seens = [
            ts for i in merged_instances for ts in (i.first_seen, i.last_seen) if ts is not None
        ]
        primary.first_seen = min(all_rule_seens) if all_rule_seens else primary.first_seen
        primary.last_seen = max(all_rule_seens) if all_rule_seens else primary.last_seen
        primary.affected_tags = sorted({t for i in merged_instances for t in i.affected_tags if t})
        primary.affected_pids = sorted({p for i in merged_instances for p in i.affected_pids})

        all_flows: list[str] = []
        for i in merged_instances:
            for fl in i.flow_contexts:
                if fl and fl not in all_flows:
                    all_flows.append(fl)
        if all_flows:
            primary.flow_context = all_flows[0] if len(all_flows) == 1 else ", ".join(all_flows)
        elif primary.flow_context and len(all_flows) == 0:
            pass

        combined_ev: list[EvidenceContext] = []
        combined_seen: set[tuple[str, int]] = set()
        combined_lines: set[int] = set()
        for i in merged_instances:
            combined_lines.update(i.line_numbers)
            _collect_unique_evidence(
                combined_ev, i.evidence_lines, combined_seen, combined_lines, max_evidence_contexts
            )
        primary.evidence_lines = combined_ev
        primary.confidence = max(f.confidence for f in rule_group)
        primary.metadata["line_numbers"] = sorted(combined_lines)
        primary.metadata["instance_count"] = len(merged_instances)
        if len(all_flows) > 1:
            primary.metadata["flows_observed"] = all_flows

        deduped.append(primary)

    deduped.sort(
        key=lambda f: (
            -f.severity.rank,
            -f.confidence,
            f.rule_id,
            f.evidence_lines[0].entry.line_no if f.evidence_lines else 0,
            f.matched_value_hash,
        )
    )
    for idx, f in enumerate(deduped, start=1):
        f.id = f"LV-{idx:05d}"
    return deduped


def merge_findings(
    existing: Iterable[Finding],
    incoming: Iterable[Finding],
    *,
    max_evidence_contexts: int = 20,
    max_timestamps: int = 200,
) -> list[Finding]:
    """Merge findings from previous sessions with newly discovered findings without duplicates."""
    return deduplicate_findings(
        [*existing, *incoming],
        max_evidence_contexts=max_evidence_contexts,
        max_timestamps=max_timestamps,
    )
