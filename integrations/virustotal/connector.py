"""VirusTotal threat intelligence & file reputation connector."""

from typing import Any

from integrations.base import BaseConnector


class VirusTotalConnector(BaseConnector):
    provider = "virustotal"
    display_name = "VirusTotal Intel"
    category = "threat_intelligence"
    default_endpoint = "https://www.virustotal.com/api/v3"

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "threat_intelligence",
                "title": "VirusTotal: 42/72 engines flagged SHA256 payload as Trojan.Dropper",
                "severity": "critical",
                "source_tool": self.provider,
                "description": "Submitted sample hash matched known loader family.",
                "cvss_score": 8.9,
                "evidence": {"ioc": "44d88612fea8a8f36de82e1278abb02f", "process_hash": "44d88612fea8a8f36de82e1278abb02f"},
            }
        ]
