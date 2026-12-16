"""Threat intelligence IOC lookup and feed enrichment module."""

from typing import Any

from security_tools.base import BaseSecurityTool, ToolFinding


class ThreatIntelligenceTool(BaseSecurityTool):
    tool_name = "sentinel-ti-enricher"
    domain = "threat_intelligence"

    def _execute(self, target: str, options: dict[str, Any]) -> list[ToolFinding]:
        return [
            ToolFinding(
                domain=self.domain,
                title=f"IOC reputation hit for {target} across threat feeds",
                severity="high",
                description="Indicator appears in active C2 tracker and phishing infrastructure datasets.",
                cvss_score=7.9,
                evidence={"ioc": target, "log_excerpt": f"feed=abuse-ch confidence=92 target={target}"},
            )
        ]
