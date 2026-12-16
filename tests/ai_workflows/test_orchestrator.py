"""AI workflow tests covering evidence validation, risk scoring, approval gating, and orchestration."""

from ai_engine.evidence_validation.validator import EvidenceValidator
from ai_engine.human_approval.gate import HumanApprovalGate
from ai_engine.orchestrator.engine import AIOrchestrator
from ai_engine.risk_assessment.scorer import RiskAssessor


def test_evidence_validator_scores_and_flags_test_mode():
    validator = EvidenceValidator()
    strong = validator.validate({"ioc": "1.2.3.4", "log_excerpt": "alert", "cve": "CVE-2024-3094"}, severity="critical")
    weak = validator.validate({"scanner_test_mode": True}, severity="high")
    assert strong.is_valid is True
    assert strong.confidence > weak.confidence
    assert weak.is_valid is False


def test_risk_assessor_and_approval_gate():
    assessor = RiskAssessor()
    gate = HumanApprovalGate()
    risk = assessor.assess(severity="critical", asset_criticality="critical", confidence=0.95, cvss_score=9.5)
    assert risk.tier == "critical"
    assert risk.score >= 80.0
    policy = gate.evaluate(action_type="isolate_host", target="prod-api-gw-01", risk_score=risk.score)
    assert policy.requires_approval is True


def test_orchestrator_incident_triage_workflow():
    orchestrator = AIOrchestrator()
    trace = orchestrator.run_workflow(workflow="incident_triage", target="wkst-eng-042")
    assert len(trace.agent_outputs) == 3
    assert any(a["requires_approval"] for a in trace.gated_actions)
