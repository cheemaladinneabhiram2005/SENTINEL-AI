"""Wazuh SIEM & XDR connector."""

from typing import Any

from integrations.base import BaseConnector


class WazuhConnector(BaseConnector):
    provider = "wazuh"
    display_name = "Wazuh SIEM/XDR"
    category = "siem"
    default_endpoint = "https://wazuh-manager.local:55000"

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "soc",
                "title": "Wazuh Rule 5710: SSH brute-force attempt blocked",
                "severity": "high",
                "source_tool": self.provider,
                "description": "Multiple failed SSH logins from 185.220.101.45 within 30s.",
                "cvss_score": 7.4,
                "evidence": {"log_excerpt": "rule.id=5710 srcip=185.220.101.45", "ioc": "185.220.101.45"},
            }
        ]
