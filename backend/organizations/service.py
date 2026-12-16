"""Organization management service."""

from sqlalchemy.orm import Session

from database.models import Organization
from database.schemas import OrganizationCreate


def list_organizations(db: Session) -> list[Organization]:
    return db.query(Organization).order_by(Organization.id.asc()).all()


def create_organization(db: Session, payload: OrganizationCreate) -> Organization:
    org = Organization(name=payload.name, slug=payload.slug, tier=payload.tier)
    db.add(org)
    db.commit()
    db.refresh(org)
    return org
