"""Integration management and telemetry synchronization service."""

import json
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ai_engine.evidence_validation.validator import EvidenceValidator
from ai_engine.risk_assessment.scorer import RiskAssessor
from database.models import IntegrationConfig, SecurityFinding
from integrations.registry import get_connector


class IntegrationService:
    """Handles connector health checks and normalized telemetry ingestion."""

    def __init__(self) -> None:
        self.validator = EvidenceValidator()
        self.risk_assessor = RiskAssessor()

    def list_integrations(self, db: Session, org_id: int) -> list[IntegrationConfig]:
        return (
            db.query(IntegrationConfig)
            .filter(IntegrationConfig.org_id == org_id)
            .order_by(IntegrationConfig.id.asc())
            .all()
        )

    def sync_provider(self, db: Session, org_id: int, provider: str) -> dict:
        connector = get_connector(provider)
        config = (
            db.query(IntegrationConfig)
            .filter(IntegrationConfig.org_id == org_id, IntegrationConfig.provider == provider)
            .first()
        )
        endpoint = config.endpoint_url if config else ""
        result = connector.sync(endpoint_url=endpoint)

        ingested_ids: list[int] = []
        for item in result.findings:
            validation = self.validator.validate(item["evidence"], severity=item["severity"])
            risk = self.risk_assessor.assess(
                severity=item["severity"],
                asset_criticality="high",
                confidence=validation.confidence,
                cvss_score=float(item.get("cvss_score", 6.0)),
            )
            finding = SecurityFinding(
                org_id=org_id,
                domain=item["domain"],
                title=item["title"],
                severity=item["severity"],
                status="open",
                source_tool=item["source_tool"],
                description=item["description"],
                evidence_json=json.dumps(item["evidence"]),
                cvss_score=float(item.get("cvss_score", 6.0)),
                risk_score=risk.score,
                confidence=validation.confidence,
            )
            db.add(finding)
            db.flush()
            ingested_ids.append(finding.id)

        if config:
            config.last_sync_at = datetime.now(timezone.utc)
            config.status = "connected"
        db.commit()
        return {
            "provider": provider,
            "status": result.status,
            "events_ingested": result.events_ingested,
            "finding_ids": ingested_ids,
            "synced_at": result.synced_at,
        }
