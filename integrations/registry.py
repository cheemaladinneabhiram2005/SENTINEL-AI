"""Connector registry for all supported external security platforms."""

from integrations.base import BaseConnector
from integrations.crowdstrike.connector import CrowdStrikeConnector
from integrations.defender.connector import DefenderConnector
from integrations.fortigate.connector import FortiGateConnector
from integrations.nmap.connector import NmapConnector
from integrations.prowler.connector import ProwlerConnector
from integrations.qradar.connector import QRadarConnector
from integrations.splunk.connector import SplunkConnector
from integrations.virustotal.connector import VirusTotalConnector
from integrations.wazuh.connector import WazuhConnector
from integrations.zap.connector import ZAPConnector

CONNECTOR_REGISTRY: dict[str, BaseConnector] = {
    "wazuh": WazuhConnector(),
    "splunk": SplunkConnector(),
    "qradar": QRadarConnector(),
    "defender": DefenderConnector(),
    "crowdstrike": CrowdStrikeConnector(),
    "fortigate": FortiGateConnector(),
    "nmap": NmapConnector(),
    "zap": ZAPConnector(),
    "prowler": ProwlerConnector(),
    "virustotal": VirusTotalConnector(),
}


def get_connector(provider: str) -> BaseConnector:
    """Lookup an integration connector by provider key."""
    key = provider.lower().strip()
    if key not in CONNECTOR_REGISTRY:
        raise KeyError(f"Unsupported integration provider: {provider}")
    return CONNECTOR_REGISTRY[key]
