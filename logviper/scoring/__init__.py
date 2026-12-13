"""Severity scoring, CVSS vector generation, deduplication, and suppression."""

from logviper.scoring.cvss import (
    AttackVectorProfile,
    build_cvss_vector,
    compute_cvss31_score,
    enrich_standards_and_cvss,
)
from logviper.scoring.dedupe import deduplicate_findings
from logviper.scoring.severity import adjust_finding_severity, data_sensitivity_class
from logviper.scoring.suppress import Allowlist, AllowlistRule, load_default_allowlist

__all__ = [
    "Allowlist",
    "AllowlistRule",
    "AttackVectorProfile",
    "adjust_finding_severity",
    "build_cvss_vector",
    "compute_cvss31_score",
    "data_sensitivity_class",
    "deduplicate_findings",
    "enrich_standards_and_cvss",
    "load_default_allowlist",
]
