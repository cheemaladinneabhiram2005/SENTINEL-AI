"""User management service."""

from sqlalchemy.orm import Session

from backend.authentication.service import hash_password
from database.models import User
from database.schemas import UserCreate


def list_users(db: Session, org_id: int) -> list[User]:
    return db.query(User).filter(User.org_id == org_id).order_by(User.id.asc()).all()


def create_user(db: Session, payload: UserCreate) -> User:
    user = User(
        org_id=payload.org_id,
        email=payload.email.strip().lower(),
        full_name=payload.full_name,
        account_type=payload.account_type,
        role=payload.role,
        hashed_password=hash_password(payload.password),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user
