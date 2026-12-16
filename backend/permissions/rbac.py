"""Role-based access control (RBAC) policy definitions and FastAPI dependencies."""

from collections.abc import Callable

from fastapi import Depends, HTTPException, status

from backend.authentication.service import get_current_user
from database.models import User

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "admin": {"*"},
    "owner": {"*"},
    "client_admin": {
        "read",
        "scan",
        "incident:write",
        "ai:run",
        "approval:decide",
        "report:write",
        "integration:sync",
        "client:manage",
    },
    "analyst": {"read", "scan", "incident:write", "ai:run", "approval:decide", "report:write", "integration:sync"},
    "auditor": {"read", "report:write"},
    "viewer": {"read"},
}


def has_permission(role: str, permission: str) -> bool:
    """Check whether a role grants the requested permission."""
    perms = ROLE_PERMISSIONS.get(role.lower(), set())
    return "*" in perms or permission in perms


def require_permission(permission: str) -> Callable[[User], User]:
    """FastAPI dependency enforcing an RBAC permission on the current user."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if not has_permission(current_user.role, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' lacks permission '{permission}'",
            )
        return current_user

    return _checker


def require_account_type(account_type: str) -> Callable[[User], User]:
    """FastAPI dependency restricting an endpoint to 'owner' or 'client' accounts."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.account_type != account_type:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Endpoint restricted to {account_type} accounts",
            )
        return current_user

    return _checker
