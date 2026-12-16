"""Splunk Enterprise Security connector."""

from typing import Any

from integrations.base import BaseConnector


class SplunkConnector(BaseConnector):
    provider = "splunk"
    display_name = "Splunk SIEM"
    category = "siem"
    default_endpoint = "https://splunk.local:8089"

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "soc",
                "title": "Splunk Correlation: Anomalous DNS TXT exfiltration spike",
                "severity": "high",
                "source_tool": self.provider,
                "description": "High-entropy DNS TXT query volume detected on egress resolver.",
                "cvss_score": 7.8,
                "evidence": {"log_excerpt": "index=dns query_type=TXT entropy=4.9", "ioc": "c2-sync.example.net"},
            }
        ]
