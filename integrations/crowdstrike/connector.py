"""CrowdStrike Falcon EDR connector."""

from typing import Any

from integrations.base import BaseConnector


class CrowdStrikeConnector(BaseConnector):
    provider = "crowdstrike"
    display_name = "CrowdStrike Falcon"
    category = "edr"
    default_endpoint = "https://api.crowdstrike.com"

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "endpoint",
                "title": "Falcon Detection: Suspicious WMI remote execution",
                "severity": "high",
                "source_tool": self.provider,
                "description": "wmiprvse.exe launched cmd.exe to stage encoded payload.",
                "cvss_score": 8.1,
                "evidence": {"process_hash": "4a44dc15364204a80fe80e9039455cc1", "log_excerpt": "parent=wmiprvse.exe"},
            }
        ]
