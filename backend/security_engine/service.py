"""Security engine service coordinating domain scans, evidence validation, and risk scoring."""

import json

from sqlalchemy.orm import Session

from ai_engine.evidence_validation.validator import EvidenceValidator
from ai_engine.risk_assessment.scorer import RiskAssessor
from database.models import Asset, SecurityFinding
from security_tools.registry import get_tool


class SecurityEngineService:
    """Executes domain tools and persists risk-scored security findings."""

    def __init__(self) -> None:
        self.validator = EvidenceValidator()
        self.risk_assessor = RiskAssessor()

    def run_domain_scan(
        self,
        db: Session,
        org_id: int,
        domain: str,
        target: str,
        asset_id: int | None = None,
        options: dict | None = None,
    ) -> list[SecurityFinding]:
        tool = get_tool(domain)
        result = tool.run(target=target, options=options)

        asset_criticality = "high"
        if asset_id is not None:
            asset = db.query(Asset).filter(Asset.id == asset_id, Asset.org_id == org_id).first()
            if asset:
                asset_criticality = asset.criticality

        created: list[SecurityFinding] = []
        for item in result.findings:
            validation = self.validator.validate(evidence=item.evidence, severity=item.severity)
            risk = self.risk_assessor.assess(
                severity=item.severity,
                asset_criticality=asset_criticality,
                confidence=validation.confidence,
                cvss_score=item.cvss_score,
            )
            finding = SecurityFinding(
                org_id=org_id,
                asset_id=asset_id,
                domain=domain,
                title=item.title,
                severity=item.severity,
                status="open",
                source_tool=result.tool_name,
                description=item.description,
                evidence_json=json.dumps(item.evidence),
                cvss_score=item.cvss_score,
                risk_score=risk.score,
                confidence=validation.confidence,
                cve_id=item.cve_id,
            )
            db.add(finding)
            created.append(finding)

        db.commit()
        for f in created:
            db.refresh(f)
        return created
