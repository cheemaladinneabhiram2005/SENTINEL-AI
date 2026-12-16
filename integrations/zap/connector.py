"""OWASP ZAP dynamic web application security connector."""

from typing import Any

from integrations.base import BaseConnector


class ZAPConnector(BaseConnector):
    provider = "zap"
    display_name = "OWASP ZAP"
    category = "web_security"
    default_endpoint = "http://localhost:8090"

    def _sample_events(self) -> list[dict[str, Any]]:
        return [
            {
                "domain": "web_security",
                "title": "OWASP ZAP: Reflected XSS candidate in search query parameter",
                "severity": "high",
                "source_tool": self.provider,
                "description": "Unescaped query parameter echoed inside HTML script context.",
                "cvss_score": 7.4,
                "evidence": {"http_trace": "GET /search?q=<svg/onload=1> -> 200 OK"},
            }
        ]
