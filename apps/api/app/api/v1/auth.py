"""Session authentication and fail-closed GitHub OAuth foundation endpoints."""

from __future__ import annotations

import hmac
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.auth import AuthContext, get_auth_context, hash_token
from app.core.config import Settings
from app.db.models import OAuthState, User, UserSession
from app.db.session import get_db
from app.schemas.auth import (
    AuthMeResponse,
    GitHubOAuthStartResponse,
    GitHubOAuthStatusResponse,
    LogoutResponse,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

_OAUTH_STATE_TTL_SECONDS = 600
_GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


@router.get("/me", response_model=AuthMeResponse)
def get_current_identity(
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> AuthMeResponse:
    """Return the authenticated caller's profile, organization, and role."""
    user = db.execute(select(User).where(User.id == auth.user_id)).scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired credentials.",
        )
    return AuthMeResponse(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        organization_id=auth.organization_id,
        role=auth.role.value,
        auth_source=auth.auth_source,
        session_id=auth.session_id,
    )


@router.post("/logout", response_model=LogoutResponse)
def logout_session(
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> LogoutResponse:
    """Revoke the caller's server-side opaque session (API tokens are rejected safely)."""
    if auth.auth_source != "session" or auth.session_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only session tokens can be revoked via logout.",
        )

    session_record = db.execute(
        select(UserSession).where(
            UserSession.id == auth.session_id,
            UserSession.organization_id == auth.organization_id,
            UserSession.user_id == auth.user_id,
            UserSession.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    if session_record is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired credentials.",
        )

    session_record.revoked_at = datetime.now(UTC)
    record_audit_event(
        db,
        auth,
        action="auth.logout",
        resource_type="user_session",
        resource_id=session_record.id,
        metadata={"auth_source": "session"},
    )
    db.commit()
    return LogoutResponse(status="logged_out", revoked=True)


@router.get("/github/status", response_model=GitHubOAuthStatusResponse)
def github_oauth_status(request: Request) -> GitHubOAuthStatusResponse:
    """Report whether GitHub OAuth is configured without leaking client credentials."""
    settings: Settings = request.app.state.settings
    configured = settings.github_oauth_configured
    return GitHubOAuthStatusResponse(
        configured=configured,
        provider="github",
        mode="oauth_code_state" if configured else "unconfigured",
    )


@router.get("/github/start", response_model=GitHubOAuthStartResponse)
def github_oauth_start(
    request: Request,
    db: Session = Depends(get_db),  # noqa: B008
) -> GitHubOAuthStartResponse:
    """Start GitHub OAuth with a single-use SHA-256-hashed CSRF ``state`` parameter."""
    settings: Settings = request.app.state.settings
    if (
        not settings.github_oauth_configured
        or settings.github_oauth_client_id is None
        or settings.github_oauth_redirect_uri is None
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub OAuth is not configured on this server.",
        )

    raw_state = secrets.token_urlsafe(32)
    oauth_state = OAuthState(
        hashed_state=hash_token(raw_state),
        provider="github",
        expires_at=datetime.now(UTC) + timedelta(seconds=_OAUTH_STATE_TTL_SECONDS),
    )
    db.add(oauth_state)
    db.commit()

    query = urlencode(
        {
            "client_id": settings.github_oauth_client_id,
            "redirect_uri": settings.github_oauth_redirect_uri,
            "scope": "read:user user:email",
            "state": raw_state,
        }
    )
    return GitHubOAuthStartResponse(
        authorization_url=f"{_GITHUB_AUTHORIZE_URL}?{query}",
        expires_in_seconds=_OAUTH_STATE_TTL_SECONDS,
    )


@router.get("/github/callback")
def github_oauth_callback(
    request: Request,
    code: Annotated[str | None, Query(max_length=512)] = None,
    state: Annotated[str | None, Query(max_length=256)] = None,
    db: Session = Depends(get_db),  # noqa: B008
) -> None:
    """Validate single-use OAuth CSRF ``state`` and fail closed without fake user creation."""
    settings: Settings = request.app.state.settings
    if not settings.github_oauth_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub OAuth is not configured on this server.",
        )

    if not state or len(state.strip()) < 16 or not code or not code.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing or invalid OAuth callback parameters.",
        )

    state_digest = hash_token(state.strip())
    state_record = db.execute(
        select(OAuthState).where(
            OAuthState.hashed_state == state_digest,
            OAuthState.provider == "github",
            OAuthState.used_at.is_(None),
        )
    ).scalar_one_or_none()
    if state_record is None or not hmac.compare_digest(state_record.hashed_state, state_digest):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OAuth state.",
        )

    now = datetime.now(UTC)
    if _as_utc(state_record.expires_at) <= now:
        state_record.used_at = now
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired OAuth state.",
        )

    # Consume CSRF state atomically before any external exchange.
    state_record.used_at = now
    db.commit()

    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail="GitHub OAuth token exchange is not enabled in this deployment.",
    )
