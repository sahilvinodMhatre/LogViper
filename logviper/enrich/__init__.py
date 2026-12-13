"""Enrichment utilities (PID-to-package mapping, flow tagging, payload decoding)."""

from logviper.enrich.decoder import (
    DecodedPayload,
    decode_basic_auth,
    decode_recursive,
    try_decode_base64,
    try_decode_hex,
)
from logviper.enrich.flow_tagger import FlowTagger, infer_flow_from_text
from logviper.enrich.pid_map import (
    PidPackageMapper,
    canonical_package_name,
    package_matches,
)

__all__ = [
    "DecodedPayload",
    "FlowTagger",
    "PidPackageMapper",
    "canonical_package_name",
    "decode_basic_auth",
    "decode_recursive",
    "infer_flow_from_text",
    "package_matches",
    "try_decode_base64",
    "try_decode_hex",
]
