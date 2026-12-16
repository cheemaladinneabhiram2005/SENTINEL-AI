"""Asset inventory service."""

from sqlalchemy.orm import Session

from database.models import Asset
from database.schemas import AssetCreate


def list_assets(db: Session, org_id: int | None) -> list[Asset]:
    query = db.query(Asset)
    if org_id is not None:
        query = query.filter(Asset.org_id == org_id)
    return query.order_by(Asset.id.asc()).all()


def create_asset(db: Session, org_id: int, payload: AssetCreate) -> Asset:
    asset = Asset(
        org_id=org_id,
        hostname=payload.hostname,
        ip_address=payload.ip_address,
        asset_type=payload.asset_type,
        environment=payload.environment,
        criticality=payload.criticality,
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset
