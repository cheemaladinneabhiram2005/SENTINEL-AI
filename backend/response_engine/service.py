"""Response engine with human-in-the-loop approval execution."""

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from database.models import ApprovalRequest


def list_approvals(db: Session, org_id: int | None) -> list[ApprovalRequest]:
    query = db.query(ApprovalRequest)
    if org_id is not None:
        query = query.filter(ApprovalRequest.org_id == org_id)
    return query.order_by(ApprovalRequest.id.desc()).all()


def decide_approval(
    db: Session,
    org_id: int | None,
    approval_id: int,
    decision: str,
    decided_by: str,
) -> ApprovalRequest | None:
    query = db.query(ApprovalRequest).filter(ApprovalRequest.id == approval_id)
    if org_id is not None:
        query = query.filter(ApprovalRequest.org_id == org_id)
    req = query.first()
    if not req:
        return None
    req.status = decision
    req.decided_by = decided_by
    req.decided_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(req)
    return req
