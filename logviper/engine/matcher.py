"""Prefiltered streaming rule matching engine (regex, keyword, multi, JSON, URL, detectors, entropy)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator
from urllib.parse import parse_qs, urlparse

from logviper.config import LogViperConfig
from logviper.engine.context import PendingEvidence, StreamingContextTracker
from logviper.engine.detectors import DetectorHit, build_detector_registry, detect_high_entropy_secret
from logviper.engine.rule_loader import compile_regex_flags, load_rules
from logviper.engine.validators import adjust_confidence, build_validator_registry
from logviper.enrich.decoder import decode_recursive
from logviper.evidence.masker import mask_value, redact_line, sha256_hash
from logviper.models import EvidenceContext, Finding, LogEntry, Rule
from logviper.scoring.suppress import Allowlist, load_default_allowlist

try:
    import ahocorasick  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional acceleration dependency
    ahocorasick = None

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_URL_RE = re.compile(r"(?:https?|ftp|[a-zA-Z][a-zA-Z0-9+.-]{1,15})://[^\s\"'<>()]+")
_PLACEHOLDER_WORDS: frozenset[str] = frozenset(
    {
        "null",
        "none",
        "nil",
        "undefined",
        "n/a",
        "na",
        "example",
        "sample",
        "placeholder",
        "changeme",
        "change_me",
        "your_password",
        "your_token",
        "your_api_key",
        "your_secret",
        "dummy",
        "redacted",
        "masked",
        "hidden",
        "true",
        "false",
        "<password>",
        "<secret>",
        "<token>",
        "<redacted>",
        "[redacted]",
        "[masked]",
    }
)


def _builtin_not_placeholder(value: str) -> bool:
    cleaned = value.strip().strip("\"'`")
    if not cleaned:
        return False
    lower = cleaned.lower()
    if lower in _PLACEHOLDER_WORDS:
        return False
    if lower.startswith("<") and lower.endswith(">"):
        return False
    if lower.startswith("${") and lower.endswith("}"):
        return False
    if lower.startswith("{{") and lower.endswith("}}"):
        return False
    if lower.startswith("your_") or lower.startswith("replace_"):
        return False
    return True


def _builtin_not_masked(value: str) -> bool:
    cleaned = value.strip()
    if not cleaned:
        return False
    mask_chars = sum(1 for c in cleaned if c in "*•#")
    if mask_chars >= 3 and (mask_chars / len(cleaned)) >= 0.4:
        return False
    if re.fullmatch(r"[xX*#•._-]{4,}", cleaned):
        return False
    return True


def _builtin_not_uuid(value: str) -> bool:
    return not bool(_UUID_RE.match(value.strip()))


BUILTIN_VALIDATORS: dict[str, Callable[[str], bool]] = {
    "not_placeholder": _builtin_not_placeholder,
    "not_masked": _builtin_not_masked,
    "not_uuid": _builtin_not_uuid,
    **build_validator_registry(),
}


def extract_json_values(text: str, target_keys: set[str]) -> list[tuple[str, str]]:
    """Extract (key_path, string_value) pairs for matching keys inside JSON substrings."""
    if "{" not in text and "[" not in text:
        return []

    results: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    decoder = json.JSONDecoder()

    idx = 0
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch == '"':
            try:
                val, end = decoder.raw_decode(text, idx)
                if isinstance(val, str) and (
                    val.lstrip().startswith("{") or val.lstrip().startswith("[")
                ):
                    nested = json.loads(val)
                    _walk_json(nested, target_keys, "", results, seen_pairs, depth=0)
                    idx = max(end, idx + 1)
                    continue
            except json.JSONDecodeError:
                pass
            idx += 1
            continue
        if ch not in "{[":
            idx += 1
            continue
        try:
            obj, end = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            if text.startswith('{\\"', idx) or text.startswith('[\\"', idx):
                unescaped = text[idx:].replace('\\"', '"')
                try:
                    obj, _ = decoder.raw_decode(unescaped, 0)
                    _walk_json(obj, target_keys, "", results, seen_pairs, depth=0)
                    break
                except json.JSONDecodeError:
                    pass
            idx += 1
            continue

        _walk_json(obj, target_keys, "", results, seen_pairs, depth=0)
        idx = max(end, idx + 1)

    return results


def _walk_json(
    node: Any,
    target_keys: set[str],
    prefix: str,
    results: list[tuple[str, str]],
    seen_pairs: set[tuple[str, str]],
    depth: int,
) -> None:
    if depth > 8:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            key_str = str(k)
            key_lower = key_str.lower()
            path = f"{prefix}.{key_str}" if prefix else key_str
            if key_lower in target_keys:
                if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                    val_str = str(v)
                    if val_str and (path, val_str) not in seen_pairs:
                        seen_pairs.add((path, val_str))
                        results.append((path, val_str))
            if isinstance(v, (dict, list)):
                _walk_json(v, target_keys, path, results, seen_pairs, depth + 1)
            elif isinstance(v, str) and (v.lstrip().startswith("{") or v.lstrip().startswith("[")):
                try:
                    nested = json.loads(v)
                    _walk_json(nested, target_keys, path, results, seen_pairs, depth + 1)
                except json.JSONDecodeError:
                    pass
    elif isinstance(node, list):
        for idx, item in enumerate(node[:50]):
            _walk_json(item, target_keys, f"{prefix}[{idx}]", results, seen_pairs, depth + 1)


def extract_url_query_params(text: str) -> list[tuple[str, str, str]]:
    """Extract (url, param_name, param_value) tuples from URLs found in `text`."""
    if "://" not in text:
        return []
    found: list[tuple[str, str, str]] = []
    for m in _URL_RE.finditer(text):
        raw_url = m.group(0).rstrip(".,;)]}")
        parsed = urlparse(raw_url)
        if not parsed.query:
            continue
        params = parse_qs(parsed.query, keep_blank_values=False)
        for key, values in params.items():
            for val in values:
                found.append((raw_url, key, val))
    return found


def _build_trie_pattern(words: Iterable[str]) -> str:
    """Build a compact prefix-trie regex pattern from lowercase keywords."""
    root: dict[str, Any] = {}
    for word in words:
        if not word:
            continue
        node = root
        for ch in word:
            node = node.setdefault(ch, {})
        node[""] = True

    def _emit(node: dict[str, Any]) -> str:
        if "" in node and len(node) == 1:
            return ""
        alts: list[str] = []
        char_keys = sorted(k for k in node if k != "")
        leaf_chars = [k for k in char_keys if len(node[k]) == 1 and "" in node[k]]
        branch_chars = [k for k in char_keys if k not in leaf_chars]
        for k in branch_chars:
            alts.append(re.escape(k) + _emit(node[k]))
        if len(leaf_chars) > 1:
            alts.append("[" + "".join(re.escape(c) for c in leaf_chars) + "]")
        elif len(leaf_chars) == 1:
            alts.append(re.escape(leaf_chars[0]))
        body = alts[0] if len(alts) == 1 else "(?:" + "|".join(alts) + ")"
        if "" in node:
            return f"(?:{body})?"
        return body

    return _emit(root)


class KeywordPrefilter:
    """Fast multi-keyword prefilter using pyahocorasick when present, else prefix-trie regex."""

    def __init__(self, keyword_to_rule_indices: dict[str, set[int]]) -> None:
        self._keyword_map = {k.lower(): set(v) for k, v in keyword_to_rule_indices.items() if k}
        self._expanded_map: dict[str, set[int]] = {}
        self._automaton: Any = None
        self._fast_re: re.Pattern[str] | None = None
        self._overlap_re: re.Pattern[str] | None = None

        if not self._keyword_map:
            return

        if ahocorasick is not None:  # pragma: no cover - optional C extension
            auto = ahocorasick.Automaton()
            for kw, idxs in self._keyword_map.items():
                auto.add_word(kw, idxs)
            auto.make_automaton()
            self._automaton = auto
        else:
            keys = list(self._keyword_map.keys())
            for k in keys:
                merged = set(self._keyword_map[k])
                for other in keys:
                    if other != k and other in k:
                        merged.update(self._keyword_map[other])
                self._expanded_map[k] = merged
            trie_pat = _build_trie_pattern(keys)
            escaped = sorted((re.escape(k) for k in keys), key=len, reverse=True)
            self._fast_re = re.compile(trie_pat)
            self._overlap_re = re.compile(f"(?=({'|'.join(escaped)}))")

    def match_rule_indices(self, haystack_lower: str) -> set[int]:
        """Return candidate rule indices whose anchor keyword appears in `haystack_lower`."""
        if not self._keyword_map:
            return set()

        matched: set[int] = set()
        if self._automaton is not None:  # pragma: no cover
            for _, idxs in self._automaton.iter(haystack_lower):
                matched.update(idxs)
            return matched

        assert self._fast_re is not None
        for m in self._fast_re.finditer(haystack_lower):
            idxs = self._expanded_map.get(m.group(0))
            if idxs:
                matched.update(idxs)
        return matched


@dataclass(slots=True)
class CompiledRule:
    """Precompiled representation of a YAML Rule."""

    rule: Rule
    severity_rank: int
    compiled_patterns: list[re.Pattern[str]] = field(default_factory=list)
    keywords_lower: list[str] = field(default_factory=list)
    json_keys_lower: set[str] = field(default_factory=set)
    levels_set: set[str] = field(default_factory=set)
    tags_include_lower: set[str] = field(default_factory=set)
    tags_exclude_lower: set[str] = field(default_factory=set)
    buffers_lower: set[str] = field(default_factory=set)
    packages_include_lower: set[str] = field(default_factory=set)
    packages_exclude_lower: set[str] = field(default_factory=set)

    @classmethod
    def compile(cls, rule: Rule) -> CompiledRule:
        flags = compile_regex_flags(rule.match.flags)
        patterns: list[re.Pattern[str]] = []
        if rule.match.pattern:
            patterns.append(re.compile(rule.match.pattern, flags))
        for pat in rule.match.patterns:
            patterns.append(re.compile(pat, flags))

        keywords_lower = [k.lower() for k in rule.match.keywords if k]
        json_keys_lower = {k.lower() for k in rule.match.json_keys if k}

        return cls(
            rule=rule,
            severity_rank=rule.severity.rank,
            compiled_patterns=patterns,
            keywords_lower=keywords_lower,
            json_keys_lower=json_keys_lower,
            levels_set={lvl.value for lvl in rule.where.levels},
            tags_include_lower={t.lower() for t in rule.where.tags_include},
            tags_exclude_lower={t.lower() for t in rule.where.tags_exclude},
            buffers_lower={b.lower() for b in rule.where.buffers},
            packages_include_lower={p.lower() for p in rule.where.packages_include},
            packages_exclude_lower={p.lower() for p in rule.where.packages_exclude},
        )


class RuleEngine:
    """Streaming rule-evaluation engine with prefiltering, validators, detectors, and recursion."""

    def __init__(
        self,
        rules: list[Rule],
        config: LogViperConfig | None = None,
        allowlist: Allowlist | None = None,
        extra_validators: dict[str, Callable[[str], bool]] | None = None,
        extra_detectors: dict[str, Callable[[LogEntry, Rule], list[DetectorHit]]] | None = None,
    ) -> None:
        self.config = config or LogViperConfig()
        self.allowlist = allowlist if allowlist is not None else load_default_allowlist(
            self.config.allowlist_path
        )
        self.validators: dict[str, Callable[[str], bool]] = dict(BUILTIN_VALIDATORS)
        if extra_validators:
            self.validators.update(extra_validators)

        self.detectors: dict[str, Callable[[LogEntry, Rule], list[DetectorHit]]] = (
            build_detector_registry()
        )
        if extra_detectors:
            self.detectors.update(extra_detectors)

        self.compiled_rules: list[CompiledRule] = [CompiledRule.compile(r) for r in rules]
        always_list: list[int] = []
        keyword_index: dict[str, set[int]] = {}

        for idx, cr in enumerate(self.compiled_rules):
            anchors: list[str] = list(cr.keywords_lower)
            if cr.rule.match.type == "json_path" and not anchors:
                anchors.extend(cr.json_keys_lower)
            if anchors:
                for kw in anchors:
                    keyword_index.setdefault(kw, set()).add(idx)
            else:
                always_list.append(idx)

        self._always_indices: tuple[int, ...] = tuple(always_list)
        self._always_set: frozenset[int] = frozenset(always_list)
        self._prefilter = KeywordPrefilter(keyword_index)

    @classmethod
    def from_config(cls, config: LogViperConfig) -> RuleEngine:
        """Build a RuleEngine using rules and allowlist paths from `config`."""
        rules = load_rules(
            extra_dirs=config.rules_dirs,
            only_categories=config.only_categories,
            exclude_categories=config.exclude_categories,
        )
        allowlist = load_default_allowlist(config.allowlist_path)
        return cls(rules=rules, config=config, allowlist=allowlist)

    def scan(
        self,
        entries: Iterable[LogEntry],
        *,
        should_evaluate: Callable[[LogEntry], bool] | None = None,
        on_match: Callable[[Finding], None] | None = None,
    ) -> Iterator[Finding]:
        """Stream LogEntry objects and yield validated, context-enriched Findings."""
        tracker = StreamingContextTracker(context_lines=self.config.context_lines)
        finding_seq = 0
        max_decode_depth = self.config.thresholds.max_decode_depth

        def _build_finding(pending: PendingEvidence, *, assign_seq: bool = True) -> Finding:
            nonlocal finding_seq
            if assign_seq:
                finding_seq += 1
                fid = f"LV-{finding_seq:05d}"
            else:
                fid = f"LV-{finding_seq + 1:05d}"
            meta = pending.metadata
            rule: Rule = meta["rule"]  # type: ignore[assignment]
            raw_val: str = str(meta["raw_value"])
            masked_val: str = str(meta["masked_value"])
            val_hash: str = str(meta["value_hash"])
            confidence: int = int(meta["confidence"])  # type: ignore[arg-type]
            extra_meta: dict[str, Any] = dict(meta.get("extra_meta") or {})  # type: ignore[arg-type]
            display_val = raw_val if self.config.unmask else masked_val

            ev_ctx = pending.context
            if not self.config.unmask:
                ev_ctx = self._mask_evidence_context(ev_ctx, raw_val, rule)

            entry = ev_ctx.entry
            return Finding(
                id=fid,
                rule_id=rule.id,
                title=rule.title,
                category=rule.category,
                severity=rule.severity,
                confidence=confidence,
                cwe=list(rule.cwe),
                owasp_masvs=list(rule.masvs),
                owasp_mastg_ref=list(rule.mastg_ref),
                matched_value=display_val,
                matched_value_masked=masked_val,
                matched_value_hash=val_hash,
                evidence_lines=[ev_ctx],
                first_seen=entry.timestamp,
                last_seen=entry.timestamp,
                occurrences=1,
                affected_tags=[entry.tag] if entry.tag else [],
                affected_pids=[entry.pid] if entry.pid is not None else [],
                description=rule.description,
                impact=rule.impact,
                remediation=rule.remediation,
                attack_scenario=rule.attack_scenario,
                references=list(rule.references),
                tags=list(rule.tags),
                metadata=extra_meta,
            )

        def _notify_immediate(pending: PendingEvidence) -> None:
            if on_match is not None:
                on_match(_build_finding(pending, assign_seq=False))

        try:
            for entry in entries:
                for done_pending in tracker.advance(entry):
                    yield _build_finding(done_pending)

                if should_evaluate is None or should_evaluate(entry):
                    emitted_keys: set[tuple[str, str]] = set()

                    for done_imm in self._evaluate_entry(
                        entry=entry,
                        original_entry=entry,
                        tracker=tracker,
                        emitted_keys=emitted_keys,
                        extra_context_meta=None,
                        on_registered=_notify_immediate if on_match is not None else None,
                    ):
                        yield _build_finding(done_imm)

                    if max_decode_depth > 0 and len(entry.message) >= 16:
                        decoded_payloads = decode_recursive(entry.message, max_depth=max_decode_depth)
                        for payload in decoded_payloads:
                            virtual_entry = entry.model_copy(update={"message": payload.decoded_text})
                            decode_meta = {
                                "decoded_from": {
                                    "encoding": payload.encoding,
                                    "depth": payload.depth,
                                }
                            }
                            for done_imm in self._evaluate_entry(
                                entry=virtual_entry,
                                original_entry=entry,
                                tracker=tracker,
                                emitted_keys=emitted_keys,
                                extra_context_meta=decode_meta,
                                on_registered=_notify_immediate if on_match is not None else None,
                            ):
                                yield _build_finding(done_imm)

                tracker.record_entry(entry)
        except KeyboardInterrupt:
            pass

        for remaining in tracker.flush():
            yield _build_finding(remaining)

    def _evaluate_entry(
        self,
        *,
        entry: LogEntry,
        original_entry: LogEntry,
        tracker: StreamingContextTracker,
        emitted_keys: set[tuple[str, str]],
        extra_context_meta: dict[str, Any] | None,
        on_registered: Callable[[PendingEvidence], None] | None = None,
    ) -> list[PendingEvidence]:
        immediate_list: list[PendingEvidence] = []
        haystack = f"{entry.tag}\n{entry.message}" if entry.tag else entry.message
        haystack_lower = haystack.lower()

        kw_hits = self._prefilter.match_rule_indices(haystack_lower)
        if not kw_hits:
            candidate_iter: Iterable[int] = self._always_indices
        else:
            kw_hits.update(self._always_indices)
            candidate_iter = sorted(kw_hits)

        min_sev_rank = self.config.min_severity.rank
        compiled_rules = self.compiled_rules
        context_before: list[LogEntry] | None = None
        for idx in candidate_iter:
            cr = compiled_rules[idx]
            rule = cr.rule
            if cr.severity_rank < min_sev_rank:
                continue
            if not self._passes_where(cr, entry):
                continue

            hits = self._evaluate_match(cr, entry, haystack_lower)
            for hit in hits:
                raw_val = hit.matched_value
                if rule.where.min_length is not None and len(raw_val) < rule.where.min_length:
                    continue
                if rule.where.max_length is not None and len(raw_val) > rule.where.max_length:
                    continue
                if not self._passes_validators(rule, raw_val):
                    continue

                val_hash = sha256_hash(raw_val)
                dedupe_key = (rule.id, val_hash)
                if dedupe_key in emitted_keys:
                    continue

                suppressed, _ = self.allowlist.is_suppressed(
                    rule.id, original_entry, raw_val, val_hash
                )
                if suppressed:
                    continue

                emitted_keys.add(dedupe_key)
                masked_val = mask_value(raw_val, rule.mask)
                confidence = adjust_confidence(
                    rule.confidence + hit.confidence_delta,
                    original_entry,
                    rule,
                    raw_val,
                )
                merged_meta = dict(hit.metadata)
                if extra_context_meta:
                    merged_meta.update(extra_context_meta)

                ctx_win = (
                    rule.context_lines
                    if rule.context_lines is not None
                    else self.config.context_lines
                )
                if context_before is None:
                    context_before = tracker.snapshot_before()
                immediate = tracker.register_match(
                    entry=original_entry,
                    context_before=list(context_before),
                    window_size=ctx_win,
                    metadata={
                        "rule": rule,
                        "raw_value": raw_val,
                        "masked_value": masked_val,
                        "value_hash": val_hash,
                        "confidence": confidence,
                        "extra_meta": merged_meta,
                    },
                )
                if immediate is not None:
                    if on_registered is not None:
                        on_registered(immediate)
                    immediate_list.append(immediate)
                elif on_registered is not None:
                    on_registered(tracker._pending[-1])

        return immediate_list

    def _passes_where(self, cr: CompiledRule, entry: LogEntry) -> bool:
        if cr.levels_set:
            if entry.level is None or entry.level.value not in cr.levels_set:
                return False
        if cr.tags_include_lower or cr.tags_exclude_lower:
            tag_lower = entry.tag.lower()
            if cr.tags_include_lower and tag_lower not in cr.tags_include_lower:
                return False
            if cr.tags_exclude_lower and tag_lower in cr.tags_exclude_lower:
                return False
        if cr.buffers_lower and entry.buffer.lower() not in cr.buffers_lower:
            return False
        if cr.packages_include_lower:
            pkg_lower = (entry.package or "").lower()
            if pkg_lower not in cr.packages_include_lower:
                return False
        if cr.packages_exclude_lower and entry.package:
            if entry.package.lower() in cr.packages_exclude_lower:
                return False
        return True

    def _evaluate_match(
        self,
        cr: CompiledRule,
        entry: LogEntry,
        haystack_lower: str,
    ) -> list[DetectorHit]:
        mtype = cr.rule.match.type
        text = entry.message
        seen: set[str] = set()
        hits: list[DetectorHit] = []

        def _add(val: str, meta: dict[str, Any] | None = None, delta: int = 0) -> None:
            if val and val not in seen:
                seen.add(val)
                hits.append(DetectorHit(matched_value=val, metadata=meta or {}, confidence_delta=delta))

        if mtype == "regex":
            pattern = cr.compiled_patterns[0]
            group_idx = cr.rule.match.capture_group
            for m in pattern.finditer(text):
                try:
                    val = m.group(group_idx)
                except IndexError:
                    val = m.group(0)
                if val is not None:
                    _add(val)
            return hits

        if mtype == "keyword":
            for kw in cr.rule.match.keywords:
                if kw.lower() in haystack_lower:
                    _add(kw)
                    break
            return hits

        if mtype == "multi":
            if not cr.compiled_patterns:
                for kw in cr.keywords_lower:
                    if kw not in haystack_lower:
                        return []
                if cr.rule.match.keywords:
                    _add(cr.rule.match.keywords[0])
                return hits
            extracted: str | None = None
            for idx, pat in enumerate(cr.compiled_patterns):
                m = pat.search(text)
                if m is None:
                    return []
                if idx == 0:
                    try:
                        extracted = m.group(cr.rule.match.capture_group)
                    except IndexError:
                        extracted = m.group(0)
            if extracted:
                _add(extracted)
            return hits

        if mtype == "json_path":
            for path, val in extract_json_values(text, cr.json_keys_lower):
                _add(val, meta={"json_path": path})
            return hits

        if mtype == "detector":
            det_name = cr.rule.match.detector or ""
            det_fn = self.detectors.get(det_name)
            if det_fn is None:
                return hits
            for dhit in det_fn(entry, cr.rule):
                if dhit.matched_value and dhit.matched_value not in seen:
                    seen.add(dhit.matched_value)
                    hits.append(dhit)
            return hits

        if mtype == "entropy":
            for dhit in detect_high_entropy_secret(entry, cr.rule):
                if dhit.matched_value and dhit.matched_value not in seen:
                    seen.add(dhit.matched_value)
                    hits.append(dhit)
            return hits

        return hits

    def _passes_validators(self, rule: Rule, value: str) -> bool:
        for vname in rule.validators:
            fn = self.validators.get(vname)
            if fn is not None and not fn(value):
                return False
        return True

    @staticmethod
    def _mask_evidence_context(
        ev_ctx: EvidenceContext,
        raw_val: str,
        rule: Rule,
    ) -> EvidenceContext:
        masked_entry = ev_ctx.entry.model_copy(
            update={
                "message": redact_line(ev_ctx.entry.message, [(raw_val, rule.mask)]),
                "raw_line": redact_line(ev_ctx.entry.raw_line, [(raw_val, rule.mask)]),
            }
        )
        return EvidenceContext(
            entry=masked_entry,
            context_before=list(ev_ctx.context_before),
            context_after=list(ev_ctx.context_after),
        )
