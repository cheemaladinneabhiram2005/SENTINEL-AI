"""Prompt templates used by SENTINELAI security agents and workflows."""

PROMPT_TEMPLATES: dict[str, str] = {
    "soc_triage": (
        "Analyze alert telemetry for target '{target}'. Correlate IOCs, assess lateral movement "
        "indicators, validate evidence confidence, and recommend containment actions."
    ),
    "vapt_validation": (
        "Validate discovered vulnerability '{title}' on '{target}' (CVSS {cvss}). "
        "Confirm exploitability, eliminate false positives, and outline remediation steps."
    ),
    "threat_hunt": (
        "Execute proactive threat hunt across '{target}' using MITRE ATT&CK hypotheses, "
        "DNS/process anomalies, and threat intelligence enrichment."
    ),
    "incident_response": (
        "Generate an incident response plan for '{title}' ({severity}). "
        "Gate destructive containment actions behind human approval."
    ),
}


def render_prompt(template_name: str, **kwargs: object) -> str:
    """Render a named prompt template safely with fallback formatting."""
    template = PROMPT_TEMPLATES.get(template_name, PROMPT_TEMPLATES["soc_triage"])
    safe_kwargs = {k: str(v) for k, v in kwargs.items()}
    for key in ("target", "title", "cvss", "severity"):
        safe_kwargs.setdefault(key, "unknown")
    return template.format(**safe_kwargs)
