"""Human-in-the-loop approval policy gate for automated response actions."""

from dataclasses import dataclass


@dataclass
class ApprovalPolicyResult:
    """Decision on whether a proposed response action requires human sign-off."""

    requires_approval: bool
    risk_level: str
    reason: str


class HumanApprovalGate:
    """Enforces human approval before destructive or high-impact containment actions."""

    HIGH_IMPACT_ACTIONS: set[str] = {
        "isolate_host",
        "block_ip",
        "disable_user",
        "quarantine_file",
        "terminate_process",
        "revoke_iam_keys",
        "apply_waf_block",
    }

    def evaluate(self, action_type: str, target: str, risk_score: float) -> ApprovalPolicyResult:
        """Evaluate an action and return whether human sign-off is mandatory."""
        normalized = action_type.lower().strip()
        if normalized in self.HIGH_IMPACT_ACTIONS or risk_score >= 70.0:
            risk_level = "critical" if risk_score >= 85.0 else "high"
            return ApprovalPolicyResult(
                requires_approval=True,
                risk_level=risk_level,
                reason=f"Action '{action_type}' on '{target}' impacts production availability and requires analyst approval.",
            )
        return ApprovalPolicyResult(
            requires_approval=False,
            risk_level="low",
            reason=f"Read-only or low-impact action '{action_type}' auto-cleared.",
        )
