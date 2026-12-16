"""Fortinet FortiGate firewall connector."""

from typing import Any

from integrations.base import BaseConnector


class FortiGateConnector(BaseConnector):
    provider = "fortigate"
    display_name = "FortiGate NGFW"
    category = "network"
    default_endpoint = "https://fortigate.local/api/v2"

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "network",
                "title": "FortiGate IPS: Outbound connection to known botnet C2",
                "severity": "high",
                "source_tool": self.provider,
                "description": "IPS signature triggered on egress flow to 91.215.85.14.",
                "cvss_score": 7.9,
                "evidence": {"ioc": "91.215.85.14", "log_excerpt": "action=detected dstip=91.215.85.14"},
            }
        ]
