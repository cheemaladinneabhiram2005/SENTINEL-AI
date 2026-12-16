"""IBM QRadar SIEM connector."""

from typing import Any

from integrations.base import BaseConnector


class QRadarConnector(BaseConnector):
    provider = "qradar"
    display_name = "IBM QRadar"
    category = "siem"
    default_endpoint = "https://qradar.local/api"

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "soc",
                "title": "QRadar Offense #408: Lateral SMB enumeration detected",
                "severity": "high",
                "source_tool": self.provider,
                "description": "Internal workstation scanned TCP/445 across 18 subnet hosts.",
                "cvss_score": 7.6,
                "evidence": {"log_excerpt": "offense=408 dst_port=445 targets=18"},
            }
        ]
