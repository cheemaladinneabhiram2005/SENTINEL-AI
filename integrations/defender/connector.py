"""Microsoft Defender for Endpoint connector."""

from typing import Any

from integrations.base import BaseConnector


class DefenderConnector(BaseConnector):
    provider = "defender"
    display_name = "Microsoft Defender"
    category = "edr"
    default_endpoint = "https://api.securitycenter.microsoft.com"

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "endpoint",
                "title": "Defender EDR: LSASS credential dumping attempt",
                "severity": "critical",
                "source_tool": self.provider,
                "description": "Untrusted process attempted memory read handle on lsass.exe.",
                "cvss_score": 9.0,
                "evidence": {"process_hash": "9f86d081884c7d659a2feaa0c55ad015", "log_excerpt": "target=lsass.exe"},
            }
        ]
