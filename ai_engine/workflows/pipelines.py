"""Predefined multi-agent security workflows."""

WORKFLOW_DEFINITIONS: dict[str, list[str]] = {
    "incident_triage": ["soc", "threat_intelligence", "forensics"],
    "vulnerability_assessment": ["vapt", "threat_intelligence"],
    "threat_hunt": ["threat_intelligence", "soc"],
    "forensic_investigation": ["forensics", "soc"],
}


def resolve_workflow_agents(workflow_name: str) -> list[str]:
    """Return the ordered list of agent keys for a requested workflow."""
    return WORKFLOW_DEFINITIONS.get(workflow_name, WORKFLOW_DEFINITIONS["incident_triage"])
