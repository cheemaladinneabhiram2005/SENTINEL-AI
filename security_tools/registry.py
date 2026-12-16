"""Registry mapping security domain names to tool implementations."""

from security_tools.base import BaseSecurityTool
from security_tools.cloud_security.scanner import CloudSecurityTool
from security_tools.endpoint.scanner import EndpointSecurityTool
from security_tools.forensics.scanner import ForensicsTool
from security_tools.malware.scanner import MalwareAnalysisTool
from security_tools.network.scanner import NetworkTool
from security_tools.soc.scanner import SOCTool
from security_tools.threat_intelligence.scanner import ThreatIntelligenceTool
from security_tools.vapt.scanner import VAPTTool
from security_tools.web_security.scanner import WebSecurityTool

TOOL_REGISTRY: dict[str, BaseSecurityTool] = {
    "soc": SOCTool(),
    "network": NetworkTool(),
    "vapt": VAPTTool(),
    "web_security": WebSecurityTool(),
    "cloud_security": CloudSecurityTool(),
    "endpoint": EndpointSecurityTool(),
    "endpoint_security": EndpointSecurityTool(),
    "malware": MalwareAnalysisTool(),
    "malware_analysis": MalwareAnalysisTool(),
    "threat_intelligence": ThreatIntelligenceTool(),
    "forensics": ForensicsTool(),
}


def get_tool(domain: str) -> BaseSecurityTool:
    """Return the security tool registered for a given domain."""
    key = domain.lower().strip()
    if key not in TOOL_REGISTRY:
        raise KeyError(f"Unsupported security tool domain: {domain}")
    return TOOL_REGISTRY[key]
