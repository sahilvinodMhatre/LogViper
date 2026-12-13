"""Contextual severity scoring based on sensitivity class, confidence, and exposure."""

from __future__ import annotations

from logviper.models import Finding, Severity

_ORDERED_SEVERITIES: tuple[Severity, ...] = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)

# Sensitivity tiers: credential > financial > pii > technical
_SENSITIVITY_BY_CATEGORY: dict[str, int] = {
    "correlation_chain": 4,
    "authentication": 4,
    "crypto": 4,
    "pii": 3,
    "business_logic": 2,
    "ipc": 2,
    "network": 2,
    "crash": 2,
    "internals": 1,
    "sdk": 1,
    "system": 1,
}


def data_sensitivity_class(finding: Finding) -> str:
    """Classify finding data sensitivity: credential, financial, pii, or technical."""
    tags_lower = {t.lower() for t in finding.tags}
    if tags_lower & {"credentials", "password", "secrets", "private-key", "otp", "mpin", "pin", "token", "jwt"}:
        return "credential"
    if tags_lower & {"pci", "financial", "card", "banking", "iban", "upi", "ifsc"}:
        return "financial"
    if finding.category == "pii" or "pii" in tags_lower:
        return "pii"
    if finding.category in ("authentication", "crypto"):
        return "credential"
    return "technical"


def adjust_finding_severity(finding: Finding) -> Severity:
    """Compute final severity from rule severity, confidence, sensitivity class, and repetition."""
    idx = _ORDERED_SEVERITIES.index(finding.severity)
    sens_class = data_sensitivity_class(finding)

    # Very low confidence (< 45) steps down non-critical findings one level
    if finding.confidence < 45 and idx > 0 and finding.severity != Severity.CRITICAL:
        idx -= 1

    # Repeated high-confidence credential/financial exposure can escalate one tier
    if (
        finding.occurrences >= 5
        and finding.confidence >= 85
        and sens_class in ("credential", "financial")
        and idx < len(_ORDERED_SEVERITIES) - 1
    ):
        idx += 1

    # Repeated exposure across multiple distinct tags or processes boosts technical -> medium max
    if (
        len(finding.affected_tags) >= 3
        and finding.confidence >= 80
        and idx == 1  # low -> medium
    ):
        idx += 1

    return _ORDERED_SEVERITIES[idx]
