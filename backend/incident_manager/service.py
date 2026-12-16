"""Incident management service with AI orchestrator triage."""

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ai_engine.orchestrator.engine import AIOrchestrator
from database.models import ApprovalRequest, Incident
from database.schemas import IncidentCreate, IncidentUpdate


class IncidentManagerService:
    """Manages incident lifecycle and AI-assisted triage."""

    def __init__(self) -> None:
        self.orchestrator = AIOrchestrator()

    def list_incidents(self, db: Session, org_id: int | None) -> list[Incident]:
        query = db.query(Incident)
        if org_id is not None:
            query = query.filter(Incident.org_id == org_id)
        return query.order_by(Incident.id.desc()).all()

    def create_incident(self, db: Session, org_id: int, payload: IncidentCreate) -> Incident:
        trace = self.orchestrator.run_workflow(
            workflow="incident_triage",
            target=payload.title,
            context={"severity": payload.severity, "summary": payload.summary},
        )
        incident = Incident(
            org_id=org_id,
            title=payload.title,
            severity=payload.severity,
            status="investigating",
            category=payload.category,
            summary=payload.summary,
            ai_analysis=trace.summary,
            assigned_to=payload.assigned_to,
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)

        for action in trace.gated_actions:
            if action["requires_approval"]:
                db.add(
                    ApprovalRequest(
                        org_id=org_id,
                        incident_id=incident.id,
                        action_type=action["action_type"],
                        target=action["target"],
                        risk_level=action["risk_level"],
                        rationale=action["reason"],
                        status="pending",
                    )
                )
        db.commit()
        return incident

    def update_incident(self, db: Session, org_id: int | None, incident_id: int, payload: IncidentUpdate) -> Incident | None:
        query = db.query(Incident).filter(Incident.id == incident_id)
        if org_id is not None:
            query = query.filter(Incident.org_id == org_id)
        incident = query.first()
        if not incident:
            return None
        if payload.status is not None:
            incident.status = payload.status
        if payload.severity is not None:
            incident.severity = payload.severity
        if payload.assigned_to is not None:
            incident.assigned_to = payload.assigned_to
        incident.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(incident)
        return incident
