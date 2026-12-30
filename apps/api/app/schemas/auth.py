"""Authentication, session, and GitHub OAuth status schemas."""

from __future__ import annotations

from app.schemas.common import StrictSchema


class AuthMeResponse(StrictSchema):
    user_id: str
    email: str
    full_name: str
    organization_id: str
    role: str
    auth_source: str
    session_id: str | None = None


class LogoutResponse(StrictSchema):
    status: str
    revoked: bool


class GitHubOAuthStatusResponse(StrictSchema):
    configured: bool
    provider: str = "github"
    mode: str


class GitHubOAuthStartResponse(StrictSchema):
    authorization_url: str
    expires_in_seconds: int
