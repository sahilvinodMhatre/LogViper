"""Shared report helpers: executive summary, steps to reproduce, and remediation pack."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from datetime import date

from logviper.config import LogViperConfig
from logviper.models import Finding, Severity
from logviper.pipeline import AnalysisResult


@dataclass(frozen=True, slots=True)
class RemediationSnippet:
    """Actionable engineering fix included in the consolidated remediation pack."""

    id: str
    title: str
    language: str
    description: str
    code: str


REMEDIATION_PACK: tuple[RemediationSnippet, ...] = (
    RemediationSnippet(
        id="r8-strip-logs",
        title="ProGuard / R8 Release Log Stripping",
        language="proguard",
        description="Strip android.util.Log verbose, debug, info, and warn calls from release bytecode.",
        code=(
            "-assumenosideeffects class android.util.Log {\n"
            "    public static boolean isLoggable(java.lang.String, int);\n"
            "    public static int v(...);\n"
            "    public static int d(...);\n"
            "    public static int i(...);\n"
            "    public static int w(...);\n"
            "    public static int wtf(...);\n"
            "}"
        ),
    ),
    RemediationSnippet(
        id="timber-release-tree",
        title="Timber Safe Release Logging Tree",
        language="kotlin",
        description="Plant a ReleaseTree that suppresses verbose/debug logs and prevents PII/exception leakage.",
        code=(
            "class ReleaseLogTree : Timber.Tree() {\n"
            "    override fun isLoggable(tag: String?, priority: Int): Boolean {\n"
            "        return priority >= Log.ERROR\n"
            "    }\n\n"
            "    override fun log(priority: Int, tag: String?, message: String, t: Throwable?) {\n"
            "        if (priority < Log.ERROR) return\n"
            "        // Forward sanitized error codes only to crash reporter; never print raw payloads to logcat\n"
            "    }\n"
            "}\n\n"
            "// In Application.onCreate():\n"
            "if (BuildConfig.DEBUG) Timber.plant(Timber.DebugTree()) else Timber.plant(ReleaseLogTree())"
        ),
    ),
    RemediationSnippet(
        id="okhttp-debug-guard",
        title="OkHttp Logging Interceptor Guard & Header Redaction",
        language="kotlin",
        description="Restrict HttpLoggingInterceptor to debug builds and always redact Authorization and Cookie headers.",
        code=(
            "val clientBuilder = OkHttpClient.Builder()\n"
            "if (BuildConfig.DEBUG) {\n"
            "    val logging = HttpLoggingInterceptor().apply {\n"
            "        level = HttpLoggingInterceptor.Level.BODY\n"
            "        redactHeader(\"Authorization\")\n"
            "        redactHeader(\"Cookie\")\n"
            "        redactHeader(\"Set-Cookie\")\n"
            "        redactHeader(\"X-Api-Key\")\n"
            "    }\n"
            "    clientBuilder.addInterceptor(logging)\n"
            "}"
        ),
    ),
    RemediationSnippet(
        id="android-lint",
        title="Android Lint Rule for Unwrapped Log Calls",
        language="xml",
        description="Enforce build failures when raw android.util.Log or printStackTrace calls remain in source.",
        code=(
            "<lint>\n"
            "    <issue id=\"LogNotTimber\" severity=\"error\" />\n"
            "    <issue id=\"PrintStackTrace\" severity=\"error\" />\n"
            "</lint>"
        ),
    ),
    RemediationSnippet(
        id="ci-grep-gate",
        title="CI Security Gate for Sensitive Logging Regressions",
        language="bash",
        description="Fail CI builds if unguarded HttpLoggingInterceptor.Level.BODY or Log.d/Log.v calls appear.",
        code=(
            "rg -n \"HttpLoggingInterceptor\\.Level\\.(BODY|HEADERS)|Log\\.(v|d|i)\\(|printStackTrace\\(\" app/src/main \\\n"
            "  && echo \"ERROR: Unguarded logging detected\" && exit 1 || true"
        ),
    ),
)


def build_executive_summary(result: AnalysisResult, config: LogViperConfig) -> str:
    """Generate a non-technical executive summary from analysis statistics."""
    findings = result.findings
    sev_counts = Counter(f.severity for f in findings)
    crit = sev_counts[Severity.CRITICAL]
    high = sev_counts[Severity.HIGH]
    med = sev_counts[Severity.MEDIUM]
    low = sev_counts[Severity.LOW]
    info = sev_counts[Severity.INFO]

    top_cats = Counter(f.category for f in findings).most_common(3)
    cat_phrase = ", ".join(f"{cat.replace('_', ' ')} ({cnt})" for cat, cnt in top_cats) or "none"

    assessment_date = config.branding.assessment_date or date.today().isoformat()
    client = config.branding.client_name
    engagement = config.branding.engagement_name

    if not findings:
        return (
            f"LogViper analyzed {result.telemetry.total_entries:,} Android logcat entries for "
            f"{client} ({engagement}) on {assessment_date} under the '{config.attack_vector}' "
            "threat profile and identified no security findings matching the active ruleset."
        )

    risk_posture = (
        "Immediate remediation is required"
        if (crit + high) > 0
        else "Targeted hardening is recommended"
    )
    return (
        f"During the {engagement} for {client} ({assessment_date}), LogViper passively analyzed "
        f"{result.telemetry.total_entries:,} Android logcat entries under the '{config.attack_vector}' "
        f"attack profile. Analysis identified {len(findings)} unique security findings "
        f"({crit} Critical, {high} High, {med} Medium, {low} Low, {info} Info), including "
        f"{len(result.chain_findings)} correlated multi-event attack chain(s) and "
        f"{len(result.sessions)} exposed authentication session(s). "
        f"The primary exposure categories are {cat_phrase}. {risk_posture} to prevent local "
        "applications, USB debugging sessions, or device bugreports from harvesting sensitive data."
    )


def build_steps_to_reproduce(finding: Finding, target_package: str | None = None) -> list[str]:
    """Generate actionable steps to reproduce from the finding's flow, timestamp, and tag."""
    steps: list[str] = []
    ev = finding.evidence_lines[0].entry if finding.evidence_lines else None
    pkg = (ev.package if ev and ev.package else None) or target_package or "<target.package>"
    buf = ev.buffer if ev else "main"
    tag = ev.tag if ev and ev.tag else "<tag>"

    steps.append(f"1. Connect the Android test device over USB debugging and clear logcat buffers: `adb logcat -c`")
    if finding.flow_context:
        steps.append(
            f"2. Launch `{pkg}` and exercise the **{finding.flow_context}** user flow."
        )
    else:
        steps.append(f"2. Launch `{pkg}` and exercise the functionality associated with tag `{tag}`.")

    if ev and ev.tag:
        steps.append(
            f"3. Capture logs from the `{buf}` buffer filtering on tag `{tag}`: "
            f"`adb logcat -d -b {buf} -v threadtime -s {tag}:*`"
        )
    else:
        steps.append(f"3. Dump device logs: `adb logcat -d -b {buf} -v threadtime`")

    ts_hint = ev.timestamp.isoformat(sep=" ", timespec="milliseconds") if ev and ev.timestamp else "N/A"
    line_hint = ev.line_no if ev else "N/A"
    steps.append(
        f"4. Observe `{finding.rule_id}` ({finding.title}) at line {line_hint} "
        f"(timestamp `{ts_hint}`)."
    )
    return steps


def compute_report_hash(payload: dict[str, object]) -> str:
    """Compute deterministic SHA-256 hash for a JSON-serializable report dictionary."""
    canonical = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
