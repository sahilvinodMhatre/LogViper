"""CVSS v3.1 vector generation, base score calculation, and CWE/MASVS enrichment."""

from __future__ import annotations

import math
from typing import Literal

from logviper.models import Finding, Severity

AttackVectorProfile = Literal["physical", "local-malware", "bugreport", "mdm"]

_AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC_WEIGHTS = {"L": 0.77, "H": 0.44}
_UI_WEIGHTS = {"N": 0.85, "R": 0.62}
_CIA_WEIGHTS = {"N": 0.00, "L": 0.22, "H": 0.56}

_PR_WEIGHTS_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_WEIGHTS_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}

_PROFILE_EXPLOITABILITY: dict[AttackVectorProfile, tuple[str, str, str, str]] = {
    "physical": ("P", "L", "N", "N"),
    "local-malware": ("L", "L", "L", "N"),
    "bugreport": ("L", "L", "N", "R"),
    "mdm": ("N", "L", "H", "N"),
}

_DEFAULT_CWE_BY_CATEGORY: dict[str, list[str]] = {
    "authentication": ["CWE-532", "CWE-522"],
    "pii": ["CWE-532", "CWE-359"],
    "crypto": ["CWE-532", "CWE-312"],
    "network": ["CWE-319", "CWE-532"],
    "internals": ["CWE-532", "CWE-200"],
    "ipc": ["CWE-927", "CWE-532"],
    "crash": ["CWE-209", "CWE-532"],
    "sdk": ["CWE-532", "CWE-200"],
    "business_logic": ["CWE-840", "CWE-209"],
    "system": ["CWE-532", "CWE-284"],
    "correlation_chain": ["CWE-532", "CWE-200"],
}

_DEFAULT_MASVS_BY_CATEGORY: dict[str, tuple[list[str], list[str]]] = {
    "authentication": (["MASVS-STORAGE-2", "MASVS-AUTH-1"], ["MASTG-TEST-0006"]),
    "pii": (["MASVS-STORAGE-2"], ["MASTG-TEST-0006"]),
    "crypto": (["MASVS-CRYPTO-1", "MASVS-STORAGE-2"], ["MASTG-TEST-0006"]),
    "network": (["MASVS-NETWORK-1", "MASVS-STORAGE-2"], ["MASTG-TEST-0019"]),
    "internals": (["MASVS-STORAGE-2", "MASVS-RESILIENCE-1"], ["MASTG-TEST-0006"]),
    "ipc": (["MASVS-PLATFORM-1", "MASVS-PLATFORM-2"], ["MASTG-TEST-0024"]),
    "crash": (["MASVS-CODE-2", "MASVS-STORAGE-2"], ["MASTG-TEST-0006"]),
    "sdk": (["MASVS-STORAGE-2"], ["MASTG-TEST-0006"]),
    "business_logic": (["MASVS-AUTH-1", "MASVS-STORAGE-2"], ["MASTG-TEST-0006"]),
    "system": (["MASVS-PLATFORM-1", "MASVS-STORAGE-1"], ["MASTG-TEST-0006"]),
    "correlation_chain": (["MASVS-STORAGE-2", "MASVS-AUTH-1"], ["MASTG-TEST-0006"]),
}


def _roundup(val: float) -> float:
    int_input = round(val * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def compute_cvss31_score(vector: str) -> float:
    """Compute the exact CVSS v3.1 Base Score from a vector string."""
    parts = vector.strip().split("/")
    metrics: dict[str, str] = {}
    for p in parts:
        if ":" in p and not p.startswith("CVSS"):
            k, v = p.split(":", 1)
            metrics[k] = v

    av = _AV_WEIGHTS[metrics["AV"]]
    ac = _AC_WEIGHTS[metrics["AC"]]
    scope = metrics["S"]
    pr = (_PR_WEIGHTS_CHANGED if scope == "C" else _PR_WEIGHTS_UNCHANGED)[metrics["PR"]]
    ui = _UI_WEIGHTS[metrics["UI"]]

    c = _CIA_WEIGHTS[metrics["C"]]
    i = _CIA_WEIGHTS[metrics["I"]]
    a = _CIA_WEIGHTS[metrics["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        return 0.0

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0.0:
        return 0.0

    if scope == "U":
        base = min(impact + exploitability, 10.0)
    else:
        base = min(1.08 * (impact + exploitability), 10.0)
    return _roundup(base)


def build_cvss_vector(
    finding: Finding,
    attack_vector: AttackVectorProfile = "physical",
) -> tuple[str, float]:
    """Generate a CVSS v3.1 vector string and base score for `finding`."""
    av, ac, pr, ui = _PROFILE_EXPLOITABILITY.get(
        attack_vector, _PROFILE_EXPLOITABILITY["physical"]
    )
    scope = "U"

    sev = finding.severity
    cat = finding.category.lower()

    if sev == Severity.CRITICAL:
        c, i, a = ("H", "H", "N") if cat in ("authentication", "crypto", "correlation_chain") else ("H", "L", "N")
    elif sev == Severity.HIGH:
        c, i, a = ("H", "L", "N") if cat in ("authentication", "crypto", "pii") else ("H", "N", "N")
    elif sev == Severity.MEDIUM:
        c, i, a = ("L", "L", "N") if cat in ("network", "ipc", "business_logic") else ("L", "N", "N")
    elif sev == Severity.LOW:
        c, i, a = ("L", "N", "N")
    else:
        c, i, a = ("N", "N", "N")

    if cat == "crash" and sev in (Severity.HIGH, Severity.CRITICAL):
        a = "H"

    vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{scope}/C:{c}/I:{i}/A:{a}"
    return vector, compute_cvss31_score(vector)


def enrich_standards_and_cvss(
    finding: Finding,
    attack_vector: AttackVectorProfile = "physical",
) -> Finding:
    """Populate missing CWE, OWASP MASVS/MASTG mappings, and CVSS v3.1 vector/score."""
    cat = finding.category.lower()
    if not finding.cwe and cat in _DEFAULT_CWE_BY_CATEGORY:
        finding.cwe = list(_DEFAULT_CWE_BY_CATEGORY[cat])

    if (not finding.owasp_masvs or not finding.owasp_mastg_ref) and cat in _DEFAULT_MASVS_BY_CATEGORY:
        default_masvs, default_mastg = _DEFAULT_MASVS_BY_CATEGORY[cat]
        if not finding.owasp_masvs:
            finding.owasp_masvs = list(default_masvs)
        if not finding.owasp_mastg_ref:
            finding.owasp_mastg_ref = list(default_mastg)

    if not finding.cvss_vector:
        vector, score = build_cvss_vector(finding, attack_vector=attack_vector)
        finding.cvss_vector = vector
        finding.cvss_score = score
    elif finding.cvss_score is None:
        finding.cvss_score = compute_cvss31_score(finding.cvss_vector)

    return finding
