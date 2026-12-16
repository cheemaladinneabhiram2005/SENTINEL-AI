"""AI Orchestrator coordinating agents, evidence validation, risk scoring, and approvals."""

from dataclasses import asdict, dataclass
from typing import Any

from ai_engine.agents.security_agents import AGENT_REGISTRY, AgentOutput
from ai_engine.evidence_validation.validator import EvidenceValidator, ValidationResult
from ai_engine.human_approval.gate import HumanApprovalGate
from ai_engine.risk_assessment.scorer import RiskAssessment, RiskAssessor
from ai_engine.workflows.pipelines import resolve_workflow_agents


@dataclass
class OrchestrationTrace:
    """Complete execution trace of an AI workflow invocation."""

    workflow: str
    target: str
    validation: ValidationResult
    risk: RiskAssessment
    agent_outputs: list[AgentOutput]
    gated_actions: list[dict[str, Any]]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the orchestration trace into a JSON-compatible dictionary."""
        return {
            "workflow": self.workflow,
            "target": self.target,
            "validation": asdict(self.validation),
            "risk": asdict(self.risk),
            "agent_outputs": [asdict(out) for out in self.agent_outputs],
            "gated_actions": self.gated_actions,
            "summary": self.summary,
        }


class AIOrchestrator:
    """Central orchestrator for multi-agent security analysis and response gating."""

    def __init__(self) -> None:
        self.validator = EvidenceValidator()
        self.risk_assessor = RiskAssessor()
        self.approval_gate = HumanApprovalGate()

    def run_workflow(
        self,
        workflow: str,
        target: str,
        context: dict[str, Any] | None = None,
    ) -> OrchestrationTrace:
        """Execute an end-to-end AI workflow with validation, scoring, and approval checks."""
        ctx = dict(context or {})
        severity = str(ctx.get("severity", "high"))
        criticality = str(ctx.get("asset_criticality", "high"))
        cvss = float(ctx.get("cvss_score", 7.5))
        evidence = ctx.get("evidence", {"log_excerpt": "anomalous outbound session", "ioc": target})

        validation = self.validator.validate(evidence=evidence, severity=severity)
        risk = self.risk_assessor.assess(
            severity=severity,
            asset_criticality=criticality,
            confidence=validation.confidence,
            cvss_score=cvss,
        )

        agent_keys = resolve_workflow_agents(workflow)
        agent_outputs = [AGENT_REGISTRY[key].analyze(target=target, context=ctx) for key in agent_keys]

        gated_actions: list[dict[str, Any]] = []
        seen_actions: set[tuple[str, str]] = set()
        for out in agent_outputs:
            for action in out.recommended_actions:
                pair = (action["action_type"], action["target"])
                if pair in seen_actions:
                    continue
                seen_actions.add(pair)
                policy = self.approval_gate.evaluate(
                    action_type=action["action_type"],
                    target=action["target"],
                    risk_score=risk.score,
                )
                gated_actions.append(
                    {
                        "action_type": action["action_type"],
                        "target": action["target"],
                        "requires_approval": policy.requires_approval,
                        "risk_level": policy.risk_level,
                        "reason": policy.reason,
                    }
                )

        summary = (
            f"Workflow '{workflow}' on '{target}' completed across {len(agent_outputs)} agent(s): "
            f"risk={risk.score}/100 ({risk.tier}), confidence={validation.confidence:.2f}, "
            f"approval_gated={sum(1 for a in gated_actions if a['requires_approval'])} action(s)."
        )
        return OrchestrationTrace(
            workflow=workflow,
            target=target,
            validation=validation,
            risk=risk,
            agent_outputs=agent_outputs,
            gated_actions=gated_actions,
            summary=summary,
        )
