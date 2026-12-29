"""GitHub App webhook receiver (HMAC-verified) and tenant-scoped status endpoints."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.auth import AuthContext, get_auth_context
from app.core.config import Settings
from app.db.models import AuditEvent, GitHubInstallation, PendingGitHubInstallation
from app.db.session import get_db
from app.schemas.integration import (
    GitHubInstallationEvent,
    GitHubInstallationRepositoriesEvent,
    GitHubInstallationStatusResponse,
    GitHubStatusListResponse,
    GitHubWebhookResponse,
)

router = APIRouter(prefix="/api/v1/integrations/github", tags=["integrations"])

_SIG_RE = re.compile(r"^sha256=[0-9a-f]{64}$")
_INSTALLATION_ACTIONS = frozenset({"created", "deleted", "suspended"})
_REPO_ACTIONS = frozenset({"added", "removed"})
_MAX_PERMISSION_KEYS = 32
_MAX_REPO_NAMES = 50


def _verify_github_signature(secret: str, raw_body: bytes, signature_header: str | None) -> bool:
    if signature_header is None or not _SIG_RE.match(signature_header):
        return False
    expected = (
        "sha256="
        + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    )
    return hmac.compare_digest(signature_header, expected)


def _sanitize_permissions(raw: dict[str, str]) -> dict[str, str]:
    sanitized: dict[str, str] = {}
    for key, value in list(raw.items())[:_MAX_PERMISSION_KEYS]:
        if isinstance(key, str) and isinstance(value, str):
            sanitized[key[:64]] = value[:64]
    return sanitized


def _status_for_action(action: str) -> str:
    if action == "created":
        return "active"
    if action == "suspended":
        return "suspended"
    if action == "deleted":
        return "deleted"
    return "pending_link"


def _upsert_pending_installation(
    db: Session,
    *,
    installation_id: int,
    account_login: str | None,
    status_label: str,
    snapshot_update: dict[str, Any],
) -> None:
    pending = db.execute(
        select(PendingGitHubInstallation).where(
            PendingGitHubInstallation.installation_id == installation_id
        )
    ).scalar_one_or_none()
    now_iso = datetime.now(UTC).isoformat()
    if pending is None:
        pending = PendingGitHubInstallation(
            installation_id=installation_id,
            account_login=account_login,
            status=status_label,
            permissions_snapshot={**snapshot_update, "last_webhook_at": now_iso},
        )
        db.add(pending)
    else:
        if account_login is not None:
            pending.account_login = account_login
        pending.status = status_label
        pending.permissions_snapshot = {
            **pending.permissions_snapshot,
            **snapshot_update,
            "last_webhook_at": now_iso,
        }
    db.commit()


@router.get("/status", response_model=GitHubStatusListResponse)
def get_github_integration_status(
    auth: AuthContext = Depends(get_auth_context),  # noqa: B008
    db: Session = Depends(get_db),  # noqa: B008
) -> GitHubStatusListResponse:
    """Return GitHub App installations linked strictly to the caller's organization."""
    rows = (
        db.execute(
            select(GitHubInstallation)
            .where(GitHubInstallation.organization_id == auth.organization_id)
            .order_by(GitHubInstallation.created_at.desc(), GitHubInstallation.id.asc())
        )
        .scalars()
        .all()
    )
    items = [GitHubInstallationStatusResponse.model_validate(row) for row in rows]
    return GitHubStatusListResponse(permission_mode="read_only_default", items=items)


@router.post("/webhook", response_model=GitHubWebhookResponse)
async def receive_github_webhook(
    request: Request,
    x_github_event: Annotated[str | None, Header(alias="X-GitHub-Event")] = None,
    x_hub_signature_256: Annotated[str | None, Header(alias="X-Hub-Signature-256")] = None,
    db: Session = Depends(get_db),  # noqa: B008
) -> GitHubWebhookResponse:
    """Receive HMAC-SHA256-verified GitHub App installation webhooks.

    Never executes repository code or guesses cross-tenant organization mappings.
    """
    settings: Settings = request.app.state.settings
    secret = settings.github_webhook_secret
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GitHub webhook secret is not configured.",
        )

    raw_body = await request.body()
    if not _verify_github_signature(secret, raw_body, x_hub_signature_256):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook signature.",
        )

    event_name = (x_github_event or "").strip().lower()[:64]
    if not event_name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing X-GitHub-Event header.",
        )

    try:
        payload_raw = json.loads(raw_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload.",
        ) from exc

    if not isinstance(payload_raw, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook payload must be a JSON object.",
        )

    if event_name == "ping":
        return GitHubWebhookResponse(status="pong", event="ping")

    now_iso = datetime.now(UTC).isoformat()

    if event_name == "installation":
        try:
            event = GitHubInstallationEvent.model_validate(payload_raw)
        except ValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid installation webhook payload.",
            ) from exc

        if event.action not in _INSTALLATION_ACTIONS:
            return GitHubWebhookResponse(
                status="ignored",
                event=event_name,
                action=event.action,
                installation_id=event.installation.id,
            )

        status_label = _status_for_action(event.action)
        perms = _sanitize_permissions(event.installation.permissions)
        account_login = (
            event.installation.account.login if event.installation.account is not None else None
        )
        snapshot_update: dict[str, Any] = {
            "status": status_label,
            "permissions": perms,
            "account_login": account_login,
            "last_event": event_name,
            "last_action": event.action,
            "last_webhook_at": now_iso,
        }

        linked = db.execute(
            select(GitHubInstallation).where(
                GitHubInstallation.installation_id == event.installation.id
            )
        ).scalar_one_or_none()
        if linked is None:
            _upsert_pending_installation(
                db,
                installation_id=event.installation.id,
                account_login=account_login,
                status_label="pending_link" if event.action == "created" else status_label,
                snapshot_update=snapshot_update,
            )
            return GitHubWebhookResponse(
                status="unlinked",
                event=event_name,
                action=event.action,
                installation_id=event.installation.id,
            )

        linked.permissions_snapshot = {**linked.permissions_snapshot, **snapshot_update}
        db.add(
            AuditEvent(
                organization_id=linked.organization_id,
                actor_user_id=None,
                action=f"github.installation.{event.action}",
                resource_type="github_installation",
                resource_id=linked.id,
                event_metadata={
                    "installation_id": linked.installation_id,
                    "status": status_label,
                    "account_login": account_login,
                },
            )
        )
        db.commit()
        return GitHubWebhookResponse(
            status="processed",
            event=event_name,
            action=event.action,
            installation_id=linked.installation_id,
        )

    if event_name == "installation_repositories":
        try:
            repo_event = GitHubInstallationRepositoriesEvent.model_validate(payload_raw)
        except ValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid installation_repositories webhook payload.",
            ) from exc

        if repo_event.action not in _REPO_ACTIONS:
            return GitHubWebhookResponse(
                status="ignored",
                event=event_name,
                action=repo_event.action,
                installation_id=repo_event.installation.id,
            )

        added = [item.full_name for item in repo_event.repositories_added[:_MAX_REPO_NAMES]]
        removed = [item.full_name for item in repo_event.repositories_removed[:_MAX_REPO_NAMES]]
        repo_snapshot_update: dict[str, Any] = {
            "last_event": event_name,
            "last_action": repo_event.action,
            "repositories_added_count": len(repo_event.repositories_added),
            "repositories_removed_count": len(repo_event.repositories_removed),
            "last_repositories_added": added,
            "last_repositories_removed": removed,
            "last_webhook_at": now_iso,
        }

        linked = db.execute(
            select(GitHubInstallation).where(
                GitHubInstallation.installation_id == repo_event.installation.id
            )
        ).scalar_one_or_none()
        if linked is None:
            account_login = (
                repo_event.installation.account.login
                if repo_event.installation.account is not None
                else None
            )
            _upsert_pending_installation(
                db,
                installation_id=repo_event.installation.id,
                account_login=account_login,
                status_label="pending_link",
                snapshot_update=repo_snapshot_update,
            )
            return GitHubWebhookResponse(
                status="unlinked",
                event=event_name,
                action=repo_event.action,
                installation_id=repo_event.installation.id,
            )

        linked.permissions_snapshot = {**linked.permissions_snapshot, **repo_snapshot_update}
        db.add(
            AuditEvent(
                organization_id=linked.organization_id,
                actor_user_id=None,
                action=f"github.installation_repositories.{repo_event.action}",
                resource_type="github_installation",
                resource_id=linked.id,
                event_metadata={
                    "installation_id": linked.installation_id,
                    "added_count": len(repo_event.repositories_added),
                    "removed_count": len(repo_event.repositories_removed),
                },
            )
        )
        db.commit()
        return GitHubWebhookResponse(
            status="processed",
            event=event_name,
            action=repo_event.action,
            installation_id=linked.installation_id,
        )

    return GitHubWebhookResponse(status="ignored", event=event_name)
