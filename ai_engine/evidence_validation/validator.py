"""Evidence validation engine for AI findings and automated triage."""

from dataclasses import dataclass
from typing import Any


@dataclass
class ValidationResult:
    """Structured outcome from validating finding or alert evidence."""

    is_valid: bool
    confidence: float
    signals_matched: list[str]
    false_positive_flags: list[str]
    notes: str


class EvidenceValidator:
    """Validates telemetry evidence and assigns a normalized confidence score."""

    EVIDENCE_WEIGHTS: dict[str, float] = {
        "ioc": 0.25,
        "cve": 0.20,
        "log_excerpt": 0.20,
        "process_hash": 0.20,
        "http_trace": 0.15,
        "port_banner": 0.15,
        "packet_capture": 0.20,
    }

    def validate(self, evidence: dict[str, Any], severity: str = "medium") -> ValidationResult:
        """Score evidence completeness and flag weak or noisy indicators."""
        matched: list[str] = []
        fp_flags: list[str] = []
        score = 0.35

        for key, weight in self.EVIDENCE_WEIGHTS.items():
            value = evidence.get(key)
            if value:
                matched.append(key)
                score += weight

        if evidence.get("scanner_test_mode") or evidence.get("benign_baseline"):
            fp_flags.append("test_or_baseline_traffic")
            score -= 0.30

        if not matched:
            fp_flags.append("missing_corroborating_artifacts")
            if severity.lower() in {"high", "critical"}:
                score -= 0.10

        confidence = round(max(0.10, min(0.99, score)), 2)
        is_valid = confidence >= 0.50 and "test_or_baseline_traffic" not in fp_flags
        notes = (
            f"Matched {len(matched)} artifact(s); confidence={confidence:.2f}."
            if matched
            else "No corroborating artifacts attached; manual verification advised."
        )
        return ValidationResult(
            is_valid=is_valid,
            confidence=confidence,
            signals_matched=matched,
            false_positive_flags=fp_flags,
            notes=notes,
        )
