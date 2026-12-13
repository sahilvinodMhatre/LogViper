"""Multi-event correlation chains and YAML sequence rule evaluation."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from logviper.enrich.pid_map import PidPackageMapper
from logviper.engine.rule_loader import compile_regex_flags
from logviper.evidence.masker import mask_value, sha256_hash
from logviper.models import EvidenceContext, Finding, LogEntry, Rule, Severity

_LOGIN_HINT_RE = re.compile(r"(?i)(?:/auth/token|/oauth/token|\b(?:login|signin|authenticate)\b)")
_OTP_VERIFY_RE = re.compile(r"(?i)(?:/otp/verify|/2fa/verify|\b(?:verify_?otp|otp_?verify|validate_?otp)\b)")
_TRUST_BYPASS_RE = re.compile(
    r"(?i)\b(?:TrustAllCerts|AllowAllHostnameVerifier|SslErrorHandler\.proceed|fallback)\b"
)

_TOKEN_RULE_IDS: frozenset[str] = frozenset(
    {"LH-AUTH-004", "LH-AUTH-005", "LH-AUTH-010", "LH-AUTH-011", "LH-AUTH-019"}
)
_CRYPTO_KEY_RULE_IDS: frozenset[str] = frozenset(
    {"LH-CRYPTO-001", "LH-CRYPTO-003", "LH-CRYPTO-004"}
)


def _ev_entry(finding: Finding) -> LogEntry | None:
    if finding.evidence_lines:
        return finding.evidence_lines[0].entry
    return None


def _within_window(a: LogEntry, b: LogEntry, max_seconds: float = 120.0, max_lines: int = 500) -> bool:
    if a.source_file == b.source_file:
        if b.line_no <= a.line_no or (b.line_no - a.line_no) > max_lines:
            return False
    elif a.timestamp is None or b.timestamp is None:
        return False
    if a.timestamp is not None and b.timestamp is not None:
        return 0.0 <= (b.timestamp - a.timestamp).total_seconds() <= max_seconds
    return True


def _make_chain_finding(
    *,
    chain_id: str,
    title: str,
    severity: Severity,
    confidence: int,
    cwe: list[str],
    masvs: list[str],
    mastg_ref: list[str],
    evidence_contexts: list[EvidenceContext],
    matched_value: str,
    matched_value_masked: str,
    matched_value_hash: str,
    description: str,
    impact: str,
    remediation: str,
    attack_scenario: str,
    tags: list[str],
    flow_context: str | None = None,
    metadata: dict[str, object] | None = None,
) -> Finding:
    timestamps = [ev.entry.timestamp for ev in evidence_contexts if ev.entry.timestamp is not None]
    affected_tags = sorted({ev.entry.tag for ev in evidence_contexts if ev.entry.tag})
    affected_pids = sorted({ev.entry.pid for ev in evidence_contexts if ev.entry.pid is not None})
    return Finding(
        id=chain_id,
        rule_id=chain_id,
        title=title,
        category="correlation_chain",
        severity=severity,
        confidence=confidence,
        cwe=cwe,
        owasp_masvs=masvs,
        owasp_mastg_ref=mastg_ref,
        matched_value=matched_value,
        matched_value_masked=matched_value_masked,
        matched_value_hash=matched_value_hash,
        evidence_lines=evidence_contexts,
        first_seen=min(timestamps) if timestamps else None,
        last_seen=max(timestamps) if timestamps else None,
        occurrences=1,
        affected_tags=affected_tags,
        affected_pids=affected_pids,
        flow_context=flow_context,
        description=description,
        impact=impact,
        remediation=remediation,
        attack_scenario=attack_scenario,
        tags=["correlation", *tags],
        metadata=metadata or {},
    )


def correlate_chains(
    findings: list[Finding],
    entries: list[LogEntry] | None = None,
    mapper: PidPackageMapper | None = None,
    target_package: str | None = None,
) -> list[Finding]:
    """Synthesize composite higher-severity findings from correlated events and findings."""
    chains: list[Finding] = []
    ordered = sorted(
        findings,
        key=lambda f: (_ev_entry(f).line_no if _ev_entry(f) else 0),
    )

    # 1. Login -> Token Issued -> Token Reused
    token_findings = [f for f in ordered if f.rule_id in _TOKEN_RULE_IDS and f.matched_value_hash]
    tokens_by_hash: dict[str, list[Finding]] = {}
    for tf in token_findings:
        tokens_by_hash.setdefault(tf.matched_value_hash, []).append(tf)

    login_entries = (
        [e for e in entries if _LOGIN_HINT_RE.search(e.message)] if entries else []
    )
    for tok_hash, tlist in tokens_by_hash.items():
        if len(tlist) >= 2:
            first_ev = _ev_entry(tlist[0])
            last_ev = _ev_entry(tlist[-1])
            has_prior_login = any(
                first_ev is not None and _within_window(le, first_ev, max_seconds=120.0, max_lines=300)
                for le in login_entries
            ) or any(f.flow_context == "login" for f in tlist)
            if has_prior_login and first_ev and last_ev:
                evs = [f.evidence_lines[0] for f in (tlist[0], tlist[-1]) if f.evidence_lines]
                chains.append(
                    _make_chain_finding(
                        chain_id="LH-CHAIN-001",
                        title="Authentication token issued and reused in cleartext logs",
                        severity=Severity.CRITICAL,
                        confidence=92,
                        cwe=["CWE-532", "CWE-522"],
                        masvs=["MASVS-STORAGE-2", "MASVS-AUTH-1"],
                        mastg_ref=["MASTG-TEST-0006"],
                        evidence_contexts=evs,
                        matched_value=tlist[0].matched_value,
                        matched_value_masked=tlist[0].matched_value_masked,
                        matched_value_hash=tok_hash,
                        flow_context=tlist[0].flow_context or "login",
                        description=(
                            f"Login activity was followed by token exposure and {len(tlist)} "
                            "subsequent reuses of the same token across logcat."
                        ),
                        impact="Complete session hijack chain observable directly from device logs.",
                        remediation="Redact auth responses and Authorization headers across all interceptors.",
                        attack_scenario="Attacker correlates login flow, captures token, and replays active session.",
                        tags=["auth-chain", "session-hijack"],
                        metadata={"token_occurrences": len(tlist)},
                    )
                )
                break

    # 2. OTP Logged -> OTP Verify Call
    otp_findings = [f for f in ordered if f.rule_id == "LH-AUTH-013"]
    if otp_findings and entries:
        verify_entries = [e for e in entries if _OTP_VERIFY_RE.search(e.message)]
        for otpf in otp_findings:
            otp_ev = _ev_entry(otpf)
            if otp_ev is None:
                continue
            matched_verify = next(
                (ve for ve in verify_entries if _within_window(otp_ev, ve, max_seconds=180.0, max_lines=400)),
                None,
            )
            if matched_verify is not None:
                evs = [*otpf.evidence_lines[:1], EvidenceContext(entry=matched_verify)]
                chains.append(
                    _make_chain_finding(
                        chain_id="LH-CHAIN-002",
                        title="OTP code logged prior to OTP verification request",
                        severity=Severity.CRITICAL,
                        confidence=94,
                        cwe=["CWE-532", "CWE-287"],
                        masvs=["MASVS-AUTH-1", "MASVS-STORAGE-2"],
                        mastg_ref=["MASTG-TEST-0006"],
                        evidence_contexts=evs,
                        matched_value=otpf.matched_value,
                        matched_value_masked=otpf.matched_value_masked,
                        matched_value_hash=otpf.matched_value_hash,
                        flow_context="otp",
                        description="An OTP code was exposed in logs immediately prior to an OTP verification call.",
                        impact="Local attacker or malicious app can intercept the OTP and bypass 2FA.",
                        remediation="Never log OTP values in SMS receivers, state stores, or network logs.",
                        attack_scenario="App logs generated/received OTP and then submits it to verification endpoint.",
                        tags=["otp-chain", "2fa-bypass"],
                    )
                )
                break

    # 3. Pinning Failure -> Fallback to Trust-All or Cleartext
    pin_fail_findings = [
        f
        for f in ordered
        if f.rule_id in ("LH-NET-006", "LH-NET-007")
    ]
    cleartext_or_bypass = [
        f
        for f in ordered
        if f.rule_id in ("LH-NET-001", "LH-IPC-011")
        or (f.evidence_lines and _TRUST_BYPASS_RE.search(f.evidence_lines[0].entry.message))
    ]
    if pin_fail_findings and cleartext_or_bypass:
        first_pin = pin_fail_findings[0]
        pin_ev = _ev_entry(first_pin)
        if pin_ev is not None:
            for fb in cleartext_or_bypass:
                fb_ev = _ev_entry(fb)
                if fb_ev and _within_window(pin_ev, fb_ev, max_seconds=60.0, max_lines=200):
                    chains.append(
                        _make_chain_finding(
                            chain_id="LH-CHAIN-003",
                            title="TLS/pinning failure followed by trust-bypass or cleartext fallback",
                            severity=Severity.CRITICAL,
                            confidence=90,
                            cwe=["CWE-295", "CWE-319"],
                            masvs=["MASVS-NETWORK-1", "MASVS-NETWORK-2"],
                            mastg_ref=["MASTG-TEST-0021"],
                            evidence_contexts=[*first_pin.evidence_lines[:1], *fb.evidence_lines[:1]],
                            matched_value=fb.matched_value,
                            matched_value_masked=fb.matched_value_masked,
                            matched_value_hash=sha256_hash(f"{first_pin.matched_value_hash}:{fb.matched_value_hash}"),
                            flow_context=fb.flow_context or first_pin.flow_context,
                            description="A certificate pinning or TLS validation failure was followed by cleartext HTTP or TrustManager bypass.",
                            impact="Attackers on the network can force downgrade/MitM by triggering pinning failure.",
                            remediation="Fail closed on all TLS and pinning errors; forbid cleartext or trust-all fallbacks.",
                            attack_scenario="Pinning failure triggers fallback to unencrypted HTTP or TrustAllCerts.",
                            tags=["tls-downgrade", "pinning-bypass"],
                        )
                    )
                    break

    # 4. Root/Tamper Detection -> Bypass-Relevant Check Details
    resilience_findings = [f for f in ordered if f.rule_id in ("LH-INT-010", "LH-INT-011", "LH-INT-012")]
    if len(resilience_findings) >= 2:
        distinct_rules = {f.rule_id for f in resilience_findings}
        if len(distinct_rules) >= 2 or len(resilience_findings) >= 3:
            sample_evs = [f.evidence_lines[0] for f in resilience_findings[:3] if f.evidence_lines]
            summary = ", ".join(sorted({f.matched_value for f in resilience_findings[:4]}))
            chains.append(
                _make_chain_finding(
                    chain_id="LH-CHAIN-004",
                    title="Multiple anti-tamper/root checks disclose bypass roadmap",
                    severity=Severity.MEDIUM,
                    confidence=85,
                    cwe=["CWE-200", "CWE-532"],
                    masvs=["MASVS-RESILIENCE-1", "MASVS-RESILIENCE-2"],
                    mastg_ref=["MASTG-TEST-0045"],
                    evidence_contexts=sample_evs,
                    matched_value=summary,
                    matched_value_masked=mask_value(summary),
                    matched_value_hash=sha256_hash("chain-004:" + summary),
                    description="Repeated root, Frida, or emulator detection diagnostics reveal exact check indicators.",
                    impact="Provides reverse engineers a complete checklist of indicators to hook or spoof.",
                    remediation="Remove all anti-tamper diagnostic logs from production builds.",
                    attack_scenario="Analyst reads logcat to enumerate every root/Frida check sequentially.",
                    tags=["resilience-leak", "bypass-aid"],
                )
            )

    # 5. Crypto Key Generation/Exposure -> Encrypt/Decrypt Data in Same Log
    key_findings = [f for f in ordered if f.rule_id in _CRYPTO_KEY_RULE_IDS]
    plaintext_findings = [f for f in ordered if f.rule_id == "LH-CRYPTO-005"]
    if key_findings and plaintext_findings:
        kf = key_findings[0]
        pf = plaintext_findings[0]
        chains.append(
            _make_chain_finding(
                chain_id="LH-CHAIN-005",
                title="Full cryptographic break: key/IV and plaintext/cipher logged together",
                severity=Severity.CRITICAL,
                confidence=95,
                cwe=["CWE-321", "CWE-532"],
                masvs=["MASVS-CRYPTO-1", "MASVS-STORAGE-2"],
                mastg_ref=["MASTG-TEST-0006"],
                evidence_contexts=[*kf.evidence_lines[:1], *pf.evidence_lines[:1]],
                matched_value=kf.matched_value,
                matched_value_masked=kf.matched_value_masked,
                matched_value_hash=sha256_hash(f"{kf.matched_value_hash}:{pf.matched_value_hash}"),
                flow_context=pf.flow_context or kf.flow_context,
                description="Both cryptographic key/IV material and plaintext/ciphertext buffers were exposed in logs.",
                impact="Completely compromises confidentiality and integrity of encrypted data.",
                remediation="Remove all logging of keys, IVs, and plaintext/ciphertext buffers.",
                attack_scenario="Logcat contains both the AES key/IV and encrypted payload plaintext.",
                tags=["crypto-break"],
            )
        )

    # 6. Same secret appearing in multiple tags or processes
    _SECRET_CHAIN_CATEGORIES = {"authentication", "crypto", "pii", "sdk"}
    by_hash: dict[str, list[Finding]] = {}
    for f in ordered:
        if (
            f.matched_value_hash
            and f.severity in (Severity.CRITICAL, Severity.HIGH)
            and f.category in _SECRET_CHAIN_CATEGORIES
            and len((f.matched_value or "").strip()) >= 8
        ):
            by_hash.setdefault(f.matched_value_hash, []).append(f)

    for secret_hash, group in by_hash.items():
        tags_set = {t for f in group for t in f.affected_tags if t}
        pids_set = {p for f in group for p in f.affected_pids}
        if len(tags_set) >= 2 or len(pids_set) >= 2:
            evs = [f.evidence_lines[0] for f in group[:3] if f.evidence_lines]
            chains.append(
                _make_chain_finding(
                    chain_id="LH-CHAIN-006",
                    title="Same secret leaked across multiple tags or processes",
                    severity=Severity.HIGH,
                    confidence=90,
                    cwe=["CWE-532", "CWE-200"],
                    masvs=["MASVS-STORAGE-2"],
                    mastg_ref=["MASTG-TEST-0006"],
                    evidence_contexts=evs,
                    matched_value=group[0].matched_value,
                    matched_value_masked=group[0].matched_value_masked,
                    matched_value_hash=secret_hash,
                    flow_context=group[0].flow_context,
                    description=(
                        f"Identical secret appeared across {len(tags_set)} tag(s) "
                        f"({', '.join(sorted(tags_set))}) and {len(pids_set)} PID(s)."
                    ),
                    impact="Indicates systemic secret propagation across components/SDKs, expanding blast radius.",
                    remediation="Trace and redact the secret at its origin before IPC, SDK, or network dispatch.",
                    attack_scenario="Secret generated in auth module leaks across HTTP, analytics, and IPC logs.",
                    tags=["cross-component-leak"],
                    metadata={"tags": sorted(tags_set), "pids": sorted(pids_set)},
                )
            )

    # 7. Cross-app leakage when --package is set
    if mapper and target_package:
        target_secret_hashes = {
            f.matched_value_hash
            for f in ordered
            if f.matched_value_hash
            and f.category in {"authentication", "crypto", "pii", "sdk"}
            and (_ev_entry(f) is not None and mapper.ownership(_ev_entry(f), target_package) == "target")
        }
        cross_app_hits: list[Finding] = []
        for f in ordered:
            ev = _ev_entry(f)
            if ev and mapper.ownership(ev, target_package) == "other":
                msg_low = ev.message.lower()
                # Ignore standard OS launcher/window transitions from SystemUI/WM
                if (
                    "android.intent.action.main" in msg_low
                    or "android.intent.category.launcher" in msg_low
                ):
                    continue
                if (
                    target_package.lower() in msg_low
                    or (f.matched_value_hash and f.matched_value_hash in target_secret_hashes)
                ):
                    cross_app_hits.append(f)
        if cross_app_hits:
            rep = cross_app_hits[0]
            chains.append(
                _make_chain_finding(
                    chain_id="LH-CHAIN-007",
                    title=f"Cross-app leakage involving {target_package}",
                    severity=Severity.HIGH,
                    confidence=85,
                    cwe=["CWE-200", "CWE-927"],
                    masvs=["MASVS-PLATFORM-1", "MASVS-STORAGE-2"],
                    mastg_ref=["MASTG-TEST-0024"],
                    evidence_contexts=[f.evidence_lines[0] for f in cross_app_hits[:3] if f.evidence_lines],
                    matched_value=rep.matched_value,
                    matched_value_masked=rep.matched_value_masked,
                    matched_value_hash=sha256_hash(f"crossapp:{target_package}:{rep.matched_value_hash}"),
                    description=f"Another application process logged sensitive data referencing {target_package}.",
                    impact="Data crossing app boundaries into third-party processes expands exposure outside app sandbox.",
                    remediation="Restrict IPC broadcasts/intents to explicit trusted packages and strip sensitive extras.",
                    attack_scenario="Unprotected IPC or shared broadcast exposes target app tokens to a separate process.",
                    tags=["cross-app-leak"],
                )
            )

    return chains


@dataclass(slots=True)
class _CompiledStep:
    pattern: re.Pattern[str] | None
    keywords: list[str]
    tag_filter: str | None


def evaluate_sequence_rules(
    sequence_rules: list[Rule],
    entries: list[LogEntry],
    *,
    unmask: bool = True,
) -> list[Finding]:
    """Evaluate YAML rules with `match.type == 'sequence'` over an ordered entry stream."""
    findings: list[Finding] = []
    for rule in sequence_rules:
        if rule.match.type != "sequence" or len(rule.match.sequence_steps) < 2:
            continue
        flags = compile_regex_flags(rule.match.flags)
        steps: list[_CompiledStep] = []
        for step_dict in rule.match.sequence_steps:
            pat_str = step_dict.get("pattern")
            kws = [str(k).lower() for k in (step_dict.get("keywords") or [])]
            tag_f = step_dict.get("tag")
            steps.append(
                _CompiledStep(
                    pattern=re.compile(str(pat_str), flags) if pat_str else None,
                    keywords=kws,
                    tag_filter=str(tag_f).lower() if tag_f else None,
                )
            )

        within_sec = rule.match.within_seconds or 60.0
        within_lines = rule.match.within_lines or 200
        matched_steps: list[tuple[LogEntry, str]] = []

        for entry in entries:
            step = steps[len(matched_steps)]
            if step.tag_filter and entry.tag.lower() != step.tag_filter:
                continue
            msg_lower = entry.message.lower()
            if step.keywords and not any(kw in msg_lower for kw in step.keywords):
                continue
            extracted = entry.message[:60]
            if step.pattern is not None:
                m = step.pattern.search(entry.message)
                if m is None:
                    continue
                extracted = m.group(0)

            if matched_steps:
                anchor_entry = matched_steps[0][0]
                if not _within_window(anchor_entry, entry, max_seconds=within_sec, max_lines=within_lines):
                    matched_steps = []
                    # Check if current entry starts step 0
                    first_step = steps[0]
                    if first_step.pattern and first_step.pattern.search(entry.message):
                        matched_steps.append((entry, extracted))
                    continue

            matched_steps.append((entry, extracted))
            if len(matched_steps) == len(steps):
                raw_val = " -> ".join(val for _, val in matched_steps)
                masked_val = mask_value(raw_val, rule.mask)
                evs = [EvidenceContext(entry=e) for e, _ in matched_steps]
                findings.append(
                    _make_chain_finding(
                        chain_id=rule.id,
                        title=rule.title,
                        severity=rule.severity,
                        confidence=rule.confidence,
                        cwe=list(rule.cwe),
                        masvs=list(rule.masvs),
                        mastg_ref=list(rule.mastg_ref),
                        evidence_contexts=evs,
                        matched_value=raw_val if unmask else masked_val,
                        matched_value_masked=masked_val,
                        matched_value_hash=sha256_hash(raw_val),
                        description=rule.description,
                        impact=rule.impact,
                        remediation=rule.remediation,
                        attack_scenario=rule.attack_scenario,
                        tags=list(rule.tags),
                    )
                )
                matched_steps = []

    return findings
