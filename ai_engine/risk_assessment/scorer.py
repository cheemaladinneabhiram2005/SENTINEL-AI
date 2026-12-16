"""Composite cybersecurity risk assessment engine."""

from dataclasses import dataclass


@dataclass
class RiskAssessment:
    """Computed composite risk score and priority tier."""

    score: float
    tier: str
    factors: dict[str, float]


class RiskAssessor:
    """Calculates composite 0-100 risk scores from severity, asset criticality, and confidence."""

    SEVERITY_BASE: dict[str, float] = {
        "critical": 90.0,
        "high": 72.0,
        "medium": 48.0,
        "low": 22.0,
        "info": 10.0,
    }

    CRITICALITY_MULTIPLIER: dict[str, float] = {
        "critical": 1.15,
        "high": 1.05,
        "medium": 0.95,
        "low": 0.80,
    }

    def assess(
        self,
        severity: str,
        asset_criticality: str = "high",
        confidence: float = 0.85,
        cvss_score: float = 5.0,
    ) -> RiskAssessment:
        """Compute bounded risk score and categorize into a priority tier."""
        sev_base = self.SEVERITY_BASE.get(severity.lower(), 45.0)
        crit_mult = self.CRITICALITY_MULTIPLIER.get(asset_criticality.lower(), 1.0)
        cvss_component = max(0.0, min(10.0, cvss_score)) * 1.5
        raw = (sev_base * 0.70 + cvss_component) * crit_mult * (0.6 + 0.4 * max(0.0, min(1.0, confidence)))
        bounded = round(max(1.0, min(100.0, raw)), 1)

        if bounded >= 80.0:
            tier = "critical"
        elif bounded >= 60.0:
            tier = "high"
        elif bounded >= 35.0:
            tier = "medium"
        else:
            tier = "low"

        return RiskAssessment(
            score=bounded,
            tier=tier,
            factors={
                "severity_base": sev_base,
                "criticality_multiplier": crit_mult,
                "cvss_component": round(cvss_component, 2),
                "confidence": round(confidence, 2),
            },
        )
