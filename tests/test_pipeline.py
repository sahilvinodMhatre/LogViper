"""End-to-end integration test for the Phase 5 AnalysisPipeline."""

from __future__ import annotations

from logviper.config import LogViperConfig
from logviper.parsing.parser import LogcatParser
from logviper.pipeline import AnalysisPipeline


def test_end_to_end_pipeline_correlation_flows_sessions_and_scoring() -> None:
    raw_lines = [
        "12-13 15:00:00.100   900   900 I ActivityManager: Start proc 4200:com.shop.app/u0a120 for activity {com.shop.app/.LoginActivity}",
        "12-13 15:00:00.200   900   900 I ActivityTaskManager: Displayed com.shop.app/.LoginActivity: +90ms",
        '12-13 15:00:01.000  4200  4210 D AuthMgr : POST /auth/token {"username":"bob","password":"SecretLoginPass99"}',
        "12-13 15:00:01.500  4200  4210 D AuthMgr : access_token=JwtOrOpaqueTokenValue98765",
        "12-13 15:00:02.000   900   900 I ActivityTaskManager: Displayed com.shop.app/.PaymentActivity: +45ms",
        "12-13 15:00:02.500  4200  4210 D OkHttp  : Authorization: Bearer JwtOrOpaqueTokenValue98765",
        "12-13 15:00:03.000  4200  4210 D OkHttp  : Authorization: Bearer JwtOrOpaqueTokenValue98765",
    ]
    parser = LogcatParser(source_file="e2e.log", default_year=2026)
    entries = list(parser.parse_lines(raw_lines))

    cfg = LogViperConfig(attack_vector="local-malware")
    pipeline = AnalysisPipeline(config=cfg, target_package="com.shop.app")
    result = pipeline.run(entries, preview_limit=3)

    assert result.telemetry.total_entries == 7
    assert result.pid_mappings[4200] == "com.shop.app"
    assert result.telemetry.ownership_counts["target"] == 4
    assert len(result.findings) >= 4
    assert any(f.flow_context == "login" for f in result.findings)
    assert any(f.flow_context and "payment" in f.flow_context for f in result.findings)
    assert any(f.rule_id == "LH-CHAIN-001" for f in result.chain_findings)
    assert len(result.sessions) >= 1
    assert result.sessions[0].occurrences >= 2
    assert all(f.cvss_vector and "AV:L" in f.cvss_vector for f in result.findings)
    assert result.noisy_leakers
