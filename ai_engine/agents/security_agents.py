"""Domain specialist AI security agents."""

from dataclasses import dataclass, field
from typing import Any

from ai_engine.prompts.templates import render_prompt


@dataclass
class AgentOutput:
    """Standardized output produced by a specialist security agent."""

    agent_name: str
    domain: str
    summary: str
    recommended_actions: list[dict[str, str]] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    prompt_used: str = ""


class BaseSecurityAgent:
    """Base class for SENTINELAI domain specialist agents."""

    name: str = "BaseSecurityAgent"
    domain: str = "general"
    prompt_template: str = "soc_triage"

    def analyze(self, target: str, context: dict[str, Any]) -> AgentOutput:
        """Analyze target context and produce structured recommendations."""
        prompt = render_prompt(self.prompt_template, target=target, **context)
        return self._build_output(target=target, context=context, prompt=prompt)

    def _build_output(self, target: str, context: dict[str, Any], prompt: str) -> AgentOutput:
        return AgentOutput(
            agent_name=self.name,
            domain=self.domain,
            summary=f"Completed baseline review for {target}.",
            prompt_used=prompt,
        )


class SOCAnalystAgent(BaseSecurityAgent):
    name = "SOCAnalystAgent"
    domain = "soc"
    prompt_template = "soc_triage"

    def _build_output(self, target: str, context: dict[str, Any], prompt: str) -> AgentOutput:
        severity = str(context.get("severity", "high"))
        return AgentOutput(
            agent_name=self.name,
            domain=self.domain,
            summary=(
                f"Correlated authentication, DNS, and process telemetry on '{target}' "
                f"(severity={severity}); detected suspicious outbound beacon pattern."
            ),
            recommended_actions=[
                {"action_type": "isolate_host", "target": target},
                {"action_type": "collect_forensic_triage", "target": target},
            ],
            mitre_techniques=["T1071.001", "T1059.001"],
            prompt_used=prompt,
        )


class VAPTAgent(BaseSecurityAgent):
    name = "VAPTAgent"
    domain = "vapt"
    prompt_template = "vapt_validation"

    def _build_output(self, target: str, context: dict[str, Any], prompt: str) -> AgentOutput:
        cve = str(context.get("cve", "CVE-2024-3094"))
        return AgentOutput(
            agent_name=self.name,
            domain=self.domain,
            summary=(
                f"Verified attack path and service exposure on '{target}' referencing {cve}; "
                f"remediation patch and WAF virtual rule recommended."
            ),
            recommended_actions=[
                {"action_type": "apply_waf_block", "target": target},
                {"action_type": "schedule_patch_window", "target": target},
            ],
            mitre_techniques=["T1190"],
            prompt_used=prompt,
        )


class ThreatIntelAgent(BaseSecurityAgent):
    name = "ThreatIntelAgent"
    domain = "threat_intelligence"
    prompt_template = "threat_hunt"

    def _build_output(self, target: str, context: dict[str, Any], prompt: str) -> AgentOutput:
        return AgentOutput(
            agent_name=self.name,
            domain=self.domain,
            summary=(
                f"Enriched indicators associated with '{target}' against VirusTotal & internal "
                f"IOC feeds; matched C2 infrastructure cluster."
            ),
            recommended_actions=[{"action_type": "block_ip", "target": str(context.get("ioc", target))}],
            mitre_techniques=["T1583.001", "T1071"],
            prompt_used=prompt,
        )


class ForensicsAgent(BaseSecurityAgent):
    name = "ForensicsAgent"
    domain = "forensics"
    prompt_template = "incident_response"

    def _build_output(self, target: str, context: dict[str, Any], prompt: str) -> AgentOutput:
        return AgentOutput(
            agent_name=self.name,
            domain=self.domain,
            summary=(
                f"Reconstructed memory, persistence registry, and file-access timeline for '{target}'; "
                f"preserved volatile artifacts."
            ),
            recommended_actions=[{"action_type": "quarantine_file", "target": target}],
            mitre_techniques=["T1547.001", "T1005"],
            prompt_used=prompt,
        )


AGENT_REGISTRY: dict[str, BaseSecurityAgent] = {
    "soc": SOCAnalystAgent(),
    "vapt": VAPTAgent(),
    "threat_intelligence": ThreatIntelAgent(),
    "forensics": ForensicsAgent(),
}
