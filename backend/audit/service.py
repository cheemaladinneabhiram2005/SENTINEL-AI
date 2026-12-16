"""Audit trail service."""

from sqlalchemy.orm import Session

from database.models import AuditLog


def record_audit_event(
    db: Session,
    org_id: int,
    actor_email: str,
    action: str,
    resource_type: str,
    resource_id: str = "-",
    details: str = "",
) -> AuditLog:
    """Persist an immutable audit log record."""
    entry = AuditLog(
        org_id=org_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        details=details,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def list_audit_logs(db: Session, org_id: int | None, limit: int = 100) -> list[AuditLog]:
    """Return recent audit logs ordered newest-first (platform-wide when org_id is None)."""
    query = db.query(AuditLog)
    if org_id is not None:
        query = query.filter(AuditLog.org_id == org_id)
    return query.order_by(AuditLog.id.desc()).limit(limit).all()
