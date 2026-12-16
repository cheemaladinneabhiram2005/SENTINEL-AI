"""Unit tests for security tools and integration connector registries."""

from integrations.registry import CONNECTOR_REGISTRY, get_connector
from security_tools.registry import TOOL_REGISTRY, get_tool


def test_all_security_tool_domains_execute_cleanly():
    expected_domains = {
        "soc",
        "network",
        "vapt",
        "web_security",
        "cloud_security",
        "endpoint",
        "malware",
        "threat_intelligence",
        "forensics",
    }
    assert expected_domains.issubset(set(TOOL_REGISTRY.keys()))
    for domain in expected_domains:
        result = get_tool(domain).run(target="prod-host-01")
        assert result.domain
        assert len(result.findings) >= 1


def test_all_ten_integrations_sync_and_health_check():
    expected_providers = {
        "wazuh",
        "splunk",
        "qradar",
        "defender",
        "crowdstrike",
        "fortigate",
        "nmap",
        "zap",
        "prowler",
        "virustotal",
    }
    assert set(CONNECTOR_REGISTRY.keys()) == expected_providers
    for provider in expected_providers:
        connector = get_connector(provider)
        assert connector.health_check()["reachable"] is True
        sync_res = connector.sync()
        assert sync_res.events_ingested >= 1
