"""SHA-256 hashed API-token authentication and RBAC helpers (T13, T14)."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import ApiToken, OrgMembership, User, UserSession
from app.db.session import get_db

_bearer_scheme = HTTPBearer(auto_error=False)


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    DEVELOPER = "developer"
    VIEWER = "viewer"


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Verified caller identity and tenant scope resolved from an API or session token."""

    user_id: str
    organization_id: str
    role: Role
    token_id: str | None = None
    session_id: str | None = None
    auth_source: str = "api_token"


def hash_token(raw_token: str) -> str:
    """Return the lowercase SHA-256 hex digest of a token or state value."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_api_token() -> tuple[str, str]:
    """Generate a high-entropy bearer token and its SHA-256 hash.

    Callers should show ``plaintext`` once and persist only ``hashed_token``.
    """
    plaintext = "pw_api_" + secrets.token_urlsafe(32)
    return plaintext, hash_token(plaintext)


def generate_session_token() -> tuple[str, str]:
    """Generate a CSPRNG opaque session token and its SHA-256 hash."""
    plaintext = "pw_sess_" + secrets.token_urlsafe(32)
    return plaintext, hash_token(plaintext)


def create_user_session(
    db: Session,
    *,
    user_id: str,
    organization_id: str,
    ttl_hours: int = 24,
    auth_method: str = "session",
) -> tuple[str, UserSession]:
    """Persist a hashed server-side user session and return ``(plaintext, record)``."""
    plaintext, digest = generate_session_token()
    session = UserSession(
        organization_id=organization_id,
        user_id=user_id,
        hashed_token=digest,
        auth_method=auth_method,
        expires_at=datetime.now(UTC) + timedelta(hours=ttl_hours),
    )
    db.add(session)
    db.flush()
    return plaintext, session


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
        session_id=None,
        auth_source="api_token",
    )


def authenticate_session_token(db: Session, raw_token: str) -> AuthContext | None:
    """Validate an opaque session token against SHA-256-hashed ``user_sessions`` rows."""
    cleaned = raw_token.strip()
    if len(cleaned) < 12:
        return None

    digest = hash_token(cleaned)
    stmt = (
        select(UserSession, User, OrgMembership)
        .join(User, User.id == UserSession.user_id)
        .join(
            OrgMembership,
            (OrgMembership.organization_id == UserSession.organization_id)
            & (OrgMembership.user_id == UserSession.user_id),
        )
        .where(
            UserSession.hashed_token == digest,
            UserSession.revoked_at.is_(None),
            User.is_active.is_(True),
        )
    )
    row = db.execute(stmt).first()
    if row is None:
        return None

    session_record, _user, membership = row
    if not hmac.compare_digest(session_record.hashed_token, digest):
        return None

    now = datetime.now(UTC)
    if _as_utc(session_record.expires_at) <= now:
        return None

    try:
        role = Role(membership.role)
    except ValueError:
        return None

    session_record.last_used_at = now
    db.commit()

    return AuthContext(
        user_id=session_record.user_id,
        organization_id=session_record.organization_id,
        role=role,
        token_id=None,
        session_id=session_record.id,
        auth_source="session",
    )


def get_auth_context(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> AuthContext:
    """FastAPI dependency enforcing fail-closed bearer API or session token authentication."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    context = authenticate_token(db, credentials.credentials)
    if context is None:
        context = authenticate_session_token(db, credentials.credentials)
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
