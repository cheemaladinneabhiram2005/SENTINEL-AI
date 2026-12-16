"""Nmap network discovery and port scanner connector."""

from typing import Any

from integrations.base import BaseConnector


class NmapConnector(BaseConnector):
    provider = "nmap"
    display_name = "Nmap Scanner"
    category = "vapt"
    default_endpoint = "local://nmap"

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "vapt",
                "title": "Nmap: Unencrypted management service exposed on TCP/23",
                "severity": "high",
                "source_tool": self.provider,
                "description": "Telnet daemon banner detected on staging subnet host.",
                "cvss_score": 7.5,
                "evidence": {"port_banner": "23/tcp open telnet Linux telnetd"},
            }
        ]
