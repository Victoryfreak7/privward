"""SHA-256 hashed API-token authentication and RBAC helpers (T13, T14)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import ApiToken, OrgMembership, User
from app.db.session import get_db

_bearer_scheme = HTTPBearer(auto_error=False)


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    DEVELOPER = "developer"
    VIEWER = "viewer"


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Verified caller identity and tenant scope resolved from a bearer token."""

    user_id: str
    organization_id: str
    role: Role
    token_id: str


def hash_token(raw_token: str) -> str:
    """Return the lowercase SHA-256 hex digest of an API token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_api_token() -> tuple[str, str]:
    """Generate a high-entropy bearer token and its SHA-256 hash.

    Callers should show ``plaintext`` once and persist only ``hashed_token``.
    """
    plaintext = "pw_api_" + secrets.token_urlsafe(32)
    return plaintext, hash_token(plaintext)


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def authenticate_token(db: Session, raw_token: str) -> AuthContext | None:
    """Validate a raw bearer token against hashed DB records.

    Returns ``None`` on any failure without logging or exposing token material.
    """
    cleaned = raw_token.strip()
    if len(cleaned) < 12:
        return None

    digest = hash_token(cleaned)
    stmt = (
        select(ApiToken, User, OrgMembership)
        .join(User, User.id == ApiToken.user_id)
        .join(
            OrgMembership,
            (OrgMembership.organization_id == ApiToken.organization_id)
            & (OrgMembership.user_id == ApiToken.user_id),
        )
        .where(
            ApiToken.hashed_token == digest,
            ApiToken.revoked_at.is_(None),
            User.is_active.is_(True),
        )
    )
    row = db.execute(stmt).first()
    if row is None:
        return None

    token_record, _user, membership = row
    if not hmac.compare_digest(token_record.hashed_token, digest):
        return None

    now = datetime.now(UTC)
    if token_record.expires_at is not None and _as_utc(token_record.expires_at) <= now:
        return None

    try:
        role = Role(membership.role)
    except ValueError:
        return None

    token_record.last_used_at = now
    db.commit()

    return AuthContext(
        user_id=token_record.user_id,
        organization_id=token_record.organization_id,
        role=role,
        token_id=token_record.id,
    )


def get_auth_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> AuthContext:
    """FastAPI dependency enforcing fail-closed bearer token authentication."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    context = authenticate_token(db, credentials.credentials)
    if context is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return context


def require_role(*allowed_roles: Role) -> Callable[..., AuthContext]:
    """Return a dependency restricting access to the specified RBAC roles."""
    allowed = frozenset(allowed_roles)

    def _dependency(
        auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    ) -> AuthContext:
        if auth.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role for this operation.",
            )
        return auth

    return _dependency
