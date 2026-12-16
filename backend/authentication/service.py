"""Authentication and registration service with separate Owner and Client portals."""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from typing import Any

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from database.database import get_db
from database.models import IntegrationConfig, Organization, User
from integrations.registry import CONNECTOR_REGISTRY

SECRET_KEY = os.getenv("SECRET_KEY", "sentinelai-dev-secret-change-in-production")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "120"))
OWNER_REGISTRATION_KEY = os.getenv("OWNER_REGISTRATION_KEY", "SENTINEL-OWNER-2026")

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    """Hash a plaintext password using PBKDF2-HMAC-SHA256 with a random salt."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"pbkdf2_sha256${salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 hash."""
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2_sha256":
        return False
    _, salt, expected = parts
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return hmac.compare_digest(digest, expected)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def create_access_token(subject: str, role: str, org_id: int, account_type: str = "client") -> str:
    """Create a signed HMAC-SHA256 JWT token carrying account_type and org scope."""
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url_encode(
        json.dumps(
            {
                "sub": subject,
                "role": role,
                "org_id": org_id,
                "account_type": account_type,
                "exp": int(time.time()) + ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            }
        ).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict[str, Any]:
    """Validate and decode an HMAC-SHA256 JWT token."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed token")
    header, payload, signature = parts
    signing_input = f"{header}.{payload}".encode("ascii")
    expected_sig = _b64url_encode(hmac.new(SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(signature, expected_sig):
        raise ValueError("Invalid token signature")
    data = json.loads(_b64url_decode(payload).decode("utf-8"))
    if int(data.get("exp", 0)) < int(time.time()):
        raise ValueError("Token expired")
    return data


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or f"org-{secrets.token_hex(3)}"


def authenticate_user(
    db: Session,
    email: str,
    password: str,
    expected_account_type: str | None = None,
) -> User | None:
    """Verify credentials and optionally enforce owner vs client portal separation."""
    normalized_email = email.strip().lower()
    user = db.query(User).filter(User.email == normalized_email).first()
    if not user or not user.is_active or not verify_password(password, user.hashed_password):
        return None
    if expected_account_type and user.account_type != expected_account_type:
        other_portal = "Owner Login" if user.account_type == "owner" else "Client Login"
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"This account belongs to the {user.account_type} portal. Please use {other_portal}.",
        )
    return user


def register_client_account(
    db: Session,
    full_name: str,
    organization_name: str,
    email: str,
    password: str,
) -> tuple[User, Organization]:
    """Register a new client organization, provision its connectors, and create its admin user."""
    normalized_email = email.strip().lower()
    if db.query(User).filter(User.email == normalized_email).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists")

    base_slug = _slugify(organization_name)
    slug = base_slug
    suffix = 1
    while db.query(Organization).filter((Organization.slug == slug) | (Organization.name == organization_name.strip())).first():
        if suffix == 1 and db.query(Organization).filter(Organization.name == organization_name.strip()).first():
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Organization name is already registered")
        slug = f"{base_slug}-{suffix}"
        suffix += 1

    org = Organization(name=organization_name.strip(), slug=slug, tier="client")
    db.add(org)
    db.flush()

    for provider, connector in CONNECTOR_REGISTRY.items():
        db.add(
            IntegrationConfig(
                org_id=org.id,
                provider=provider,
                name=connector.display_name,
                endpoint_url=connector.default_endpoint,
                status="connected",
                config_json=json.dumps({"category": connector.category, "mode": "simulated"}),
            )
        )

    user = User(
        org_id=org.id,
        email=normalized_email,
        full_name=full_name.strip(),
        account_type="client",
        role="client_admin",
        hashed_password=hash_password(password),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    db.refresh(org)
    return user, org


def register_owner_account(
    db: Session,
    full_name: str,
    email: str,
    password: str,
    owner_key: str,
) -> tuple[User, Organization]:
    """Register a platform owner account after verifying the owner invite key."""
    expected_key = os.getenv("OWNER_REGISTRATION_KEY", OWNER_REGISTRATION_KEY)
    if not hmac.compare_digest(owner_key.strip(), expected_key):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid Owner Access Key")

    normalized_email = email.strip().lower()
    if db.query(User).filter(User.email == normalized_email).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists")

    platform_org = db.query(Organization).order_by(Organization.id.asc()).first()
    if not platform_org:
        platform_org = Organization(name="SENTINELAI Platform", slug="sentinelai-platform", tier="owner")
        db.add(platform_org)
        db.flush()

    user = User(
        org_id=platform_org.id,
        email=normalized_email,
        full_name=full_name.strip(),
        account_type="owner",
        role="admin",
        hashed_password=hash_password(password),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user, platform_org


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve authenticated user from Bearer token."""
    if not credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    try:
        payload = decode_access_token(credentials.credentials)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    user = db.query(User).filter(User.email == payload.get("sub")).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Inactive or unknown user")
    return user
